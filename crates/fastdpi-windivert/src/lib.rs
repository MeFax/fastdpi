//! Safe, dynamically loaded bindings to WinDivert 2.2.
//!
//! `WinDivert.dll` is loaded at runtime with `libloading`, so fastdpi builds
//! anywhere and can install the driver files on demand
//! ([`driver::install`]). The DLL itself installs/starts the kernel driver
//! service (`WinDivert`) from `WinDivert64.sys` located next to the DLL on the
//! first successful `WinDivertOpen` (requires Administrator).
//!
//! On non-Windows targets everything compiles and [`WinDivert::load`] returns
//! [`Error::Unsupported`].
//!
//! # ABI notes
//!
//! Verified against `include/windivert.h`, `dll/windivert.c` and
//! `sys/windivert.c` of the official v2.2.2 release:
//!
//! * All exports use the C calling convention (`extern "C"`; identical to
//!   `system` on x64). `BOOL` is an `i32`, enums (`WINDIVERT_LAYER`,
//!   `WINDIVERT_PARAM`, `WINDIVERT_SHUTDOWN`) are 32-bit.
//! * `WINDIVERT_ADDRESS` is 80 bytes, 8-byte aligned:
//!   `INT64 Timestamp; UINT32 Layer:8, Event:8, Sniffed:1, Outbound:1,
//!   Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1,
//!   UDPChecksum:1, Reserved1:8; UINT32 Reserved2; union {...}` with the
//!   union at offset 16. MSVC allocates bit-fields from the least
//!   significant bit, so `Layer` is bits 0..8 and `Event` bits 8..16.
//! * Union members: `NETWORK {UINT32 IfIdx; UINT32 SubIfIdx;}`;
//!   `FLOW`/`SOCKET` (identical) `{UINT64 EndpointId @0; UINT64
//!   ParentEndpointId @8; UINT32 ProcessId @16; UINT32 LocalAddr[4] @20;
//!   UINT32 RemoteAddr[4] @36; UINT16 LocalPort @52; UINT16 RemotePort @54;
//!   UINT8 Protocol @56;}`; `REFLECT {INT64 Timestamp @0; UINT32 ProcessId
//!   @8; WINDIVERT_LAYER Layer @12; UINT64 Flags @16; INT16 Priority @24;}`;
//!   `UINT8 Reserved3[64]`.
//! * FLOW/SOCKET addresses are stored as a *little-endian 128-bit integer*:
//!   the driver reverses the 16 network-order IPv6 bytes, so `LocalAddr[0]`
//!   is the least significant host-order word. IPv4 is stored IPv4-mapped
//!   (`::ffff:a.b.c.d`), i.e. `LocalAddr[0] = a.b.c.d` as a host-order
//!   `u32`, `LocalAddr[1] = 0x0000FFFF`, the rest zero. The `IPv6` address
//!   bit tells which family it is. Ports are host order.
//! * `WinDivertOpen` returns `INVALID_HANDLE_VALUE` on failure (and `NULL`
//!   on a few out-of-memory paths; both are treated as failure).
//! * After `WinDivertShutdown(RECV)` and once the queue is drained, pending
//!   and future `WinDivertRecv` calls fail with `ERROR_NO_DATA` (232); after
//!   `WinDivertShutdown(SEND)`, `WinDivertSend` fails with the same code.
//!   Both are reported as [`Error::Shutdown`].
//! * The DLL performs every call as an internally-overlapped
//!   `DeviceIoControl` with a per-thread event, so a single handle may be
//!   used from many threads concurrently.

use std::ffi::{CStr, CString, c_char, c_void};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub mod driver;

/// Highest handle priority accepted by `WinDivertOpen`.
pub const PRIORITY_HIGHEST: i16 = 30000;
/// Lowest handle priority accepted by `WinDivertOpen`.
pub const PRIORITY_LOWEST: i16 = -30000;
/// Maximum number of packets per batched receive/send
/// (`WINDIVERT_BATCH_MAX`).
pub const BATCH_MAX: usize = 0xFF;

/// Win32 error codes this crate interprets.
mod win32 {
    pub const ERROR_FILE_NOT_FOUND: u32 = 2;
    pub const ERROR_PATH_NOT_FOUND: u32 = 3;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_INVALID_HANDLE: u32 = 6;
    pub const ERROR_INVALID_PARAMETER: u32 = 87;
    pub const ERROR_NO_DATA: u32 = 232;
    pub const ERROR_INVALID_IMAGE_HASH: u32 = 577;
    pub const ERROR_DRIVER_FAILED_PRIOR_UNLOAD: u32 = 654;
    pub const ERROR_OPERATION_ABORTED: u32 = 995;
    pub const ERROR_SERVICE_DISABLED: u32 = 1058;
    pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    pub const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
    pub const ERROR_DRIVER_BLOCKED: u32 = 1275;
    pub const EPT_S_NOT_REGISTERED: u32 = 1753;
}
use win32::*;

/// WinDivert layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Layer {
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4,
}

impl Layer {
    /// Decodes a raw `WINDIVERT_LAYER` value.
    pub const fn from_raw(raw: u32) -> Option<Layer> {
        match raw {
            0 => Some(Layer::Network),
            1 => Some(Layer::NetworkForward),
            2 => Some(Layer::Flow),
            3 => Some(Layer::Socket),
            4 => Some(Layer::Reflect),
            _ => None,
        }
    }

    /// Flags `WinDivertOpen` insists on for this layer (FLOW and REFLECT
    /// are sniff-only and receive-only, SOCKET is receive-only).
    pub const fn required_flags(self) -> OpenFlags {
        match self {
            Layer::Flow | Layer::Reflect => OpenFlags::SNIFF.union(OpenFlags::RECV_ONLY),
            Layer::Socket => OpenFlags::RECV_ONLY,
            Layer::Network | Layer::NetworkForward => OpenFlags::NONE,
        }
    }

    /// Whether `WinDivertRecv` returns packet data at this layer (FLOW and
    /// SOCKET only report events, so no buffer is passed for them).
    pub const fn captures_data(self) -> bool {
        !matches!(self, Layer::Flow | Layer::Socket)
    }
}

/// `WinDivertOpen` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OpenFlags(pub u64);

impl OpenFlags {
    pub const NONE: OpenFlags = OpenFlags(0);
    pub const SNIFF: OpenFlags = OpenFlags(0x0001);
    pub const DROP: OpenFlags = OpenFlags(0x0002);
    pub const RECV_ONLY: OpenFlags = OpenFlags(0x0004);
    pub const SEND_ONLY: OpenFlags = OpenFlags(0x0008);
    pub const NO_INSTALL: OpenFlags = OpenFlags(0x0010);
    pub const FRAGMENTS: OpenFlags = OpenFlags(0x0020);

    const NAMED: [(OpenFlags, &'static str); 6] = [
        (OpenFlags::SNIFF, "SNIFF"),
        (OpenFlags::DROP, "DROP"),
        (OpenFlags::RECV_ONLY, "RECV_ONLY"),
        (OpenFlags::SEND_ONLY, "SEND_ONLY"),
        (OpenFlags::NO_INSTALL, "NO_INSTALL"),
        (OpenFlags::FRAGMENTS, "FRAGMENTS"),
    ];

    /// `self | other`, usable in `const` contexts.
    pub const fn union(self, other: OpenFlags) -> OpenFlags {
        OpenFlags(self.0 | other.0)
    }

    /// True when every bit of `other` is set in `self`.
    pub const fn contains(self, other: OpenFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for OpenFlags {
    type Output = OpenFlags;
    fn bitor(self, rhs: Self) -> Self {
        OpenFlags(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for OpenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl fmt::Display for OpenFlags {
    /// Formats as `SNIFF | RECV_ONLY` (`NONE` when empty, unknown bits in hex).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return f.write_str("NONE");
        }
        let mut rest = self.0;
        let mut first = true;
        for (flag, name) in Self::NAMED {
            if self.0 & flag.0 != 0 {
                if !first {
                    f.write_str(" | ")?;
                }
                f.write_str(name)?;
                first = false;
                rest &= !flag.0;
            }
        }
        if rest != 0 {
            if !first {
                f.write_str(" | ")?;
            }
            write!(f, "{rest:#x}")?;
        }
        Ok(())
    }
}

/// Event kinds reported in [`Address::event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    NetworkPacket,
    FlowEstablished,
    FlowDeleted,
    SocketBind,
    SocketConnect,
    SocketListen,
    SocketAccept,
    SocketClose,
    ReflectOpen,
    ReflectClose,
    Unknown(u8),
}

impl Event {
    /// Decodes a raw `WINDIVERT_EVENT` value.
    pub const fn from_raw(raw: u8) -> Event {
        match raw {
            0 => Event::NetworkPacket,
            1 => Event::FlowEstablished,
            2 => Event::FlowDeleted,
            3 => Event::SocketBind,
            4 => Event::SocketConnect,
            5 => Event::SocketListen,
            6 => Event::SocketAccept,
            7 => Event::SocketClose,
            8 => Event::ReflectOpen,
            9 => Event::ReflectClose,
            other => Event::Unknown(other),
        }
    }

    /// The raw `WINDIVERT_EVENT` value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Event::NetworkPacket => 0,
            Event::FlowEstablished => 1,
            Event::FlowDeleted => 2,
            Event::SocketBind => 3,
            Event::SocketConnect => 4,
            Event::SocketListen => 5,
            Event::SocketAccept => 6,
            Event::SocketClose => 7,
            Event::ReflectOpen => 8,
            Event::ReflectClose => 9,
            Event::Unknown(raw) => raw,
        }
    }
}

/// `WinDivertSetParam` / `GetParam` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Param {
    QueueLength = 0,
    QueueTime = 1,
    QueueSize = 2,
    VersionMajor = 3,
    VersionMinor = 4,
}

/// `WinDivertShutdown` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ShutdownHow {
    Recv = 1,
    Send = 2,
    Both = 3,
}

/// Raw `WINDIVERT_ADDRESS` (80 bytes, see crate docs).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct RawAddress {
    pub timestamp: i64,
    pub bits: u32,
    pub reserved2: u32,
    pub union: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<RawAddress>() == 80);
const _: () = assert!(std::mem::align_of::<RawAddress>() == 8);
const _: () = assert!(std::mem::offset_of!(RawAddress, bits) == 8);
const _: () = assert!(std::mem::offset_of!(RawAddress, union) == 16);
const _: () = assert!(std::mem::size_of::<Address>() == 80);

/// Offsets inside the address union (see crate docs).
mod off {
    pub const IF_IDX: usize = 0;
    pub const SUB_IF_IDX: usize = 4;
    pub const ENDPOINT_ID: usize = 0;
    pub const PARENT_ENDPOINT_ID: usize = 8;
    pub const PROCESS_ID: usize = 16;
    pub const LOCAL_ADDR: usize = 20;
    pub const REMOTE_ADDR: usize = 36;
    pub const LOCAL_PORT: usize = 52;
    pub const REMOTE_PORT: usize = 54;
    pub const PROTOCOL: usize = 56;
    pub const REFLECT_TIMESTAMP: usize = 0;
    pub const REFLECT_PROCESS_ID: usize = 8;
    pub const REFLECT_LAYER: usize = 12;
    pub const REFLECT_FLAGS: usize = 16;
    pub const REFLECT_PRIORITY: usize = 24;
}

/// Bit positions inside [`RawAddress::bits`].
mod bit {
    pub const EVENT_SHIFT: u32 = 8;
    pub const SNIFFED: u32 = 16;
    pub const OUTBOUND: u32 = 17;
    pub const LOOPBACK: u32 = 18;
    pub const IMPOSTOR: u32 = 19;
    pub const IPV6: u32 = 20;
    pub const IP_CHECKSUM: u32 = 21;
    pub const TCP_CHECKSUM: u32 = 22;
    pub const UDP_CHECKSUM: u32 = 23;
}

/// Socket/flow layer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketData {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: std::net::IpAddr,
    pub remote_addr: std::net::IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

/// Reflect layer data: the parameters of a WinDivert handle opened (or
/// closed) anywhere on the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReflectData {
    /// When the handle was opened (`QueryPerformanceCounter` clock).
    pub timestamp: i64,
    /// Process that opened the handle.
    pub process_id: u32,
    /// Layer of the handle (`None` for values unknown to this crate).
    pub layer: Option<Layer>,
    /// Open flags of the handle.
    pub flags: OpenFlags,
    /// Priority of the handle.
    pub priority: i16,
}

/// Safe wrapper over [`RawAddress`].
///
/// `#[repr(transparent)]`, so a `[Address]` slice can be handed to the
/// batched WinDivert calls directly.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Address {
    pub raw: RawAddress,
}

impl std::fmt::Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Address")
            .field("layer", &self.layer())
            .field("event", &self.event())
            .field("outbound", &self.outbound())
            .field("loopback", &self.loopback())
            .field("ipv6", &self.ipv6())
            .finish()
    }
}

impl Default for Address {
    fn default() -> Self {
        Self {
            raw: RawAddress {
                timestamp: 0,
                bits: 0,
                reserved2: 0,
                union: [0; 64],
            },
        }
    }
}

impl Address {
    pub fn timestamp(&self) -> i64 {
        self.raw.timestamp
    }
    pub fn layer(&self) -> u8 {
        (self.raw.bits & 0xff) as u8
    }
    /// The event (bits 8..16 of the flag word).
    pub fn event(&self) -> Event {
        Event::from_raw(((self.raw.bits >> bit::EVENT_SHIFT) & 0xff) as u8)
    }
    pub fn sniffed(&self) -> bool {
        self.bit(bit::SNIFFED)
    }
    pub fn outbound(&self) -> bool {
        self.bit(bit::OUTBOUND)
    }
    pub fn loopback(&self) -> bool {
        self.bit(bit::LOOPBACK)
    }
    pub fn impostor(&self) -> bool {
        self.bit(bit::IMPOSTOR)
    }
    pub fn ipv6(&self) -> bool {
        self.bit(bit::IPV6)
    }
    pub fn ip_checksum(&self) -> bool {
        self.bit(bit::IP_CHECKSUM)
    }
    pub fn tcp_checksum(&self) -> bool {
        self.bit(bit::TCP_CHECKSUM)
    }
    pub fn udp_checksum(&self) -> bool {
        self.bit(bit::UDP_CHECKSUM)
    }
    pub fn set_outbound(&mut self, v: bool) {
        self.set_bit(bit::OUTBOUND, v)
    }
    pub fn set_impostor(&mut self, v: bool) {
        self.set_bit(bit::IMPOSTOR, v)
    }
    /// Sets the loopback flag (informational; ignored by `WinDivertSend`).
    pub fn set_loopback(&mut self, v: bool) {
        self.set_bit(bit::LOOPBACK, v)
    }
    /// Sets the IPv6 flag (informational; ignored by `WinDivertSend`).
    pub fn set_ipv6(&mut self, v: bool) {
        self.set_bit(bit::IPV6, v)
    }
    /// Sets the "IPv4 checksum is valid" flag.
    pub fn set_ip_checksum(&mut self, v: bool) {
        self.set_bit(bit::IP_CHECKSUM, v)
    }
    /// Sets the "TCP checksum is valid" flag.
    pub fn set_tcp_checksum(&mut self, v: bool) {
        self.set_bit(bit::TCP_CHECKSUM, v)
    }
    /// Sets the "UDP checksum is valid" flag.
    pub fn set_udp_checksum(&mut self, v: bool) {
        self.set_bit(bit::UDP_CHECKSUM, v)
    }
    /// Marks IP/TCP/UDP checksums as valid (call after computing them in
    /// software so WinDivert/NIC offload does not overwrite them, which is
    /// essential for deliberately broken "badsum" fakes).
    pub fn set_checksums_valid(&mut self) {
        self.set_bit(bit::IP_CHECKSUM, true);
        self.set_bit(bit::TCP_CHECKSUM, true);
        self.set_bit(bit::UDP_CHECKSUM, true);
    }
    /// Network layer: (IfIdx, SubIfIdx).
    ///
    /// Only meaningful at the NETWORK / NETWORK_FORWARD layers (the bytes
    /// are decoded regardless of the layer).
    pub fn network(&self) -> (u32, u32) {
        (
            u32::from_le_bytes(self.field(off::IF_IDX)),
            u32::from_le_bytes(self.field(off::SUB_IF_IDX)),
        )
    }
    /// Sets the interface used when injecting an inbound packet.
    pub fn set_network(&mut self, if_idx: u32, sub_if_idx: u32) {
        self.set_field(off::IF_IDX, if_idx.to_le_bytes());
        self.set_field(off::SUB_IF_IDX, sub_if_idx.to_le_bytes());
    }
    /// Flow/socket layer data (None for other layers).
    ///
    /// Addresses are decoded as IPv4 when the address's IPv6 bit is clear
    /// and as IPv6 otherwise (see the crate docs for the storage format).
    pub fn socket(&self) -> Option<SocketData> {
        if !matches!(
            Layer::from_raw(u32::from(self.layer())),
            Some(Layer::Flow | Layer::Socket)
        ) {
            return None;
        }
        let ipv6 = self.ipv6();
        Some(SocketData {
            endpoint_id: u64::from_le_bytes(self.field(off::ENDPOINT_ID)),
            parent_endpoint_id: u64::from_le_bytes(self.field(off::PARENT_ENDPOINT_ID)),
            process_id: u32::from_le_bytes(self.field(off::PROCESS_ID)),
            local_addr: decode_ip(self.field(off::LOCAL_ADDR), ipv6),
            remote_addr: decode_ip(self.field(off::REMOTE_ADDR), ipv6),
            local_port: u16::from_le_bytes(self.field(off::LOCAL_PORT)),
            remote_port: u16::from_le_bytes(self.field(off::REMOTE_PORT)),
            protocol: u8::from_le_bytes(self.field(off::PROTOCOL)),
        })
    }
    /// Reflect layer data (None for other layers).
    pub fn reflect(&self) -> Option<ReflectData> {
        if Layer::from_raw(u32::from(self.layer())) != Some(Layer::Reflect) {
            return None;
        }
        Some(ReflectData {
            timestamp: i64::from_le_bytes(self.field(off::REFLECT_TIMESTAMP)),
            process_id: u32::from_le_bytes(self.field(off::REFLECT_PROCESS_ID)),
            layer: Layer::from_raw(u32::from_le_bytes(self.field(off::REFLECT_LAYER))),
            flags: OpenFlags(u64::from_le_bytes(self.field(off::REFLECT_FLAGS))),
            priority: i16::from_le_bytes(self.field(off::REFLECT_PRIORITY)),
        })
    }
    fn bit(&self, n: u32) -> bool {
        self.raw.bits & (1 << n) != 0
    }
    fn set_bit(&mut self, n: u32, v: bool) {
        if v {
            self.raw.bits |= 1 << n
        } else {
            self.raw.bits &= !(1 << n)
        }
    }
    /// Copies `N` union bytes starting at `offset` (zeros if out of range,
    /// which cannot happen for the constant offsets used here).
    #[inline]
    fn field<const N: usize>(&self, offset: usize) -> [u8; N] {
        let mut out = [0u8; N];
        if let Some(src) = self.raw.union.get(offset..offset.saturating_add(N)) {
            out.copy_from_slice(src);
        }
        out
    }
    #[inline]
    fn set_field<const N: usize>(&mut self, offset: usize, bytes: [u8; N]) {
        if let Some(dst) = self.raw.union.get_mut(offset..offset.saturating_add(N)) {
            dst.copy_from_slice(&bytes);
        }
    }
}

/// Decodes a FLOW/SOCKET address (little-endian 128-bit integer).
#[inline]
fn decode_ip(raw: [u8; 16], ipv6: bool) -> IpAddr {
    let value = u128::from_le_bytes(raw);
    if ipv6 {
        IpAddr::V6(Ipv6Addr::from_bits(value))
    } else {
        // IPv4-mapped: the IPv4 address is the low 32 bits.
        IpAddr::V4(Ipv4Addr::from_bits(value as u32))
    }
}

/// Errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("WinDivert is only available on Windows")]
    Unsupported,
    #[error("WinDivert.dll not found (searched: {searched}). Run `fastdpi driver install`.")]
    LibraryNotFound { searched: String },
    #[error("failed to load {path}: {message}")]
    Load { path: String, message: String },
    #[error("WinDivert.dll is missing symbol {0}")]
    Symbol(&'static str),
    #[error("invalid filter at position {pos}: {message}")]
    Filter { message: String, pos: u32 },
    #[error("WinDivertOpen failed (code {code}): {hint}")]
    Open { code: u32, hint: String },
    #[error("{op} failed (code {code})")]
    Io { op: &'static str, code: u32 },
    /// The handle was shut down / closed (ERROR_NO_DATA after shutdown).
    #[error("handle shut down")]
    Shutdown,
}

impl Error {
    /// Human hint for a `WinDivertOpen` Win32 error code: 2 driver file
    /// missing, 5 needs Administrator, 87 bad filter/layer/flags, 577 driver
    /// signature rejected (Secure Boot / test mode / outdated Windows), 654
    /// a previous driver instance is unloading (retry or reboot), 1060
    /// service missing, 1275 driver blocked (vulnerable-driver blocklist, an
    /// anti-cheat or security software), 1753 BFE (Base Filtering Engine)
    /// service is not running.
    pub fn open_hint(code: u32) -> String {
        let hint = match code {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
                "the driver file WinDivert64.sys was not found next to WinDivert.dll; \
                 run `fastdpi driver install`"
            }
            ERROR_ACCESS_DENIED => {
                "Administrator privileges are required; run fastdpi from an elevated \
                 terminal or install it as a service"
            }
            ERROR_INVALID_PARAMETER => {
                "invalid filter, layer, priority or flags (FLOW/REFLECT need SNIFF | \
                 RECV_ONLY, SOCKET needs RECV_ONLY, priority must be within -30000..=30000)"
            }
            ERROR_INVALID_IMAGE_HASH => {
                "the WinDivert driver signature was rejected; check Secure Boot / \
                 test-signing settings and make sure Windows is up to date (the driver \
                 needs SHA-256 signature support)"
            }
            ERROR_DRIVER_FAILED_PRIOR_UNLOAD => {
                "an incompatible or still-unloading WinDivert driver instance is loaded \
                 (another tool such as GoodbyeDPI/zapret may be using a different \
                 version); close it, run `sc stop WinDivert`, retry, or reboot"
            }
            ERROR_SERVICE_DISABLED => {
                "the WinDivert driver service is disabled; re-enable it \
                 (`sc config WinDivert start= demand`) or reboot"
            }
            ERROR_SERVICE_DOES_NOT_EXIST => {
                "the WinDivert driver service is not installed (the handle was opened \
                 with NO_INSTALL); open without NO_INSTALL as Administrator"
            }
            ERROR_SERVICE_MARKED_FOR_DELETE => {
                "the WinDivert driver service is marked for deletion; close all programs \
                 using WinDivert and retry, or reboot"
            }
            ERROR_DRIVER_BLOCKED => {
                "the driver was blocked: by the Microsoft vulnerable-driver blocklist / \
                 memory integrity (HVCI), by an anti-cheat or security software, or the \
                 machine is a VM without driver support"
            }
            EPT_S_NOT_REGISTERED => {
                "the Base Filtering Engine (BFE) service is not running; start it with \
                 `sc start BFE`"
            }
            0 => "unknown error (no error code reported)",
            _ => {
                let os = std::io::Error::from_raw_os_error(code as i32);
                return format!("unexpected error: {os}");
            }
        };
        hint.to_owned()
    }
}

// ---------------------------------------------------------------------------
// FFI
// ---------------------------------------------------------------------------

/// Win32 `HANDLE`.
type RawHandle = *mut c_void;
/// Win32 `BOOL`.
type Bool = i32;

/// `INVALID_HANDLE_VALUE` (`(HANDLE)-1`). Also used as the "closed" marker
/// of [`Handle`], since no open handle can have this value.
const INVALID_HANDLE_VALUE: RawHandle = ptr::without_provenance_mut(usize::MAX);

// Prototypes from windivert.h 2.2 (C calling convention).
type OpenFn =
    unsafe extern "C" fn(filter: *const c_char, layer: u32, priority: i16, flags: u64) -> RawHandle;
type RecvFn = unsafe extern "C" fn(
    handle: RawHandle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut RawAddress,
) -> Bool;
type RecvExFn = unsafe extern "C" fn(
    handle: RawHandle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    flags: u64,
    addr: *mut RawAddress,
    addr_len: *mut u32,
    overlapped: *mut c_void,
) -> Bool;
type SendFn = unsafe extern "C" fn(
    handle: RawHandle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const RawAddress,
) -> Bool;
type SendExFn = unsafe extern "C" fn(
    handle: RawHandle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    flags: u64,
    addr: *const RawAddress,
    addr_len: u32,
    overlapped: *mut c_void,
) -> Bool;
type ShutdownFn = unsafe extern "C" fn(handle: RawHandle, how: u32) -> Bool;
type CloseFn = unsafe extern "C" fn(handle: RawHandle) -> Bool;
type SetParamFn = unsafe extern "C" fn(handle: RawHandle, param: u32, value: u64) -> Bool;
type GetParamFn = unsafe extern "C" fn(handle: RawHandle, param: u32, value: *mut u64) -> Bool;
type CompileFilterFn = unsafe extern "C" fn(
    filter: *const c_char,
    layer: u32,
    object: *mut c_char,
    obj_len: u32,
    error_str: *mut *const c_char,
    error_pos: *mut u32,
) -> Bool;

/// Resolved WinDivert entry points.
#[derive(Clone, Copy)]
struct Api {
    open: OpenFn,
    recv: RecvFn,
    recv_ex: Option<RecvExFn>,
    send: SendFn,
    send_ex: Option<SendExFn>,
    shutdown: ShutdownFn,
    close: CloseFn,
    set_param: SetParamFn,
    get_param: GetParamFn,
    compile_filter: CompileFilterFn,
}

impl Api {
    /// Resolves every entry point from `lib`.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn resolve(lib: &libloading::Library) -> Result<Api, Error> {
        macro_rules! sym {
            ($ty:ty, $name:literal) => {
                // SAFETY: `$ty` is the exact prototype of `$name` in
                // windivert.h 2.2 (see the type aliases above). The copied
                // fn pointer is only called while the `Library` is kept
                // alive next to it inside `WinDivert`.
                match unsafe { lib.get::<$ty>(concat!($name, "\0").as_bytes()) } {
                    Ok(symbol) => Some(*symbol),
                    Err(_) => None,
                }
            };
        }
        macro_rules! required {
            ($ty:ty, $name:literal) => {
                sym!($ty, $name).ok_or(Error::Symbol($name))?
            };
        }
        Ok(Api {
            open: required!(OpenFn, "WinDivertOpen"),
            recv: required!(RecvFn, "WinDivertRecv"),
            recv_ex: sym!(RecvExFn, "WinDivertRecvEx"),
            send: required!(SendFn, "WinDivertSend"),
            send_ex: sym!(SendExFn, "WinDivertSendEx"),
            shutdown: required!(ShutdownFn, "WinDivertShutdown"),
            close: required!(CloseFn, "WinDivertClose"),
            set_param: required!(SetParamFn, "WinDivertSetParam"),
            get_param: required!(GetParamFn, "WinDivertGetParam"),
            compile_filter: required!(CompileFilterFn, "WinDivertHelperCompileFilter"),
        })
    }
}

/// `GetLastError()` of the calling thread.
#[inline]
fn last_error() -> u32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .map_or(0, |code| code as u32)
}

/// Converts a filter to a C string, rejecting interior NUL bytes.
fn filter_cstring(filter: &str) -> Result<CString, Error> {
    CString::new(filter).map_err(|e| Error::Filter {
        message: "filter contains a NUL byte".to_owned(),
        pos: u32::try_from(e.nul_position()).unwrap_or(u32::MAX),
    })
}

/// Clamps a buffer length to the 32-bit length WinDivert takes.
#[inline]
fn clamp_len(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------------------
// WinDivert (loaded library)
// ---------------------------------------------------------------------------

/// Loaded WinDivert API (function pointers). Cheap to clone via `Arc`.
pub struct WinDivert {
    api: Api,
    /// Keeps the DLL mapped for as long as any pointer in `api` may be
    /// called (every [`Handle`] holds an `Arc<WinDivert>`). `None` only for
    /// in-process test doubles.
    _lib: Option<libloading::Library>,
    path: PathBuf,
}

impl std::fmt::Debug for WinDivert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinDivert")
            .field("path", &self.path)
            .finish()
    }
}

impl WinDivert {
    /// Directories searched, in order: `$FASTDPI_WINDIVERT_DIR`, the
    /// executable's directory, `<exe dir>/driver`, `extra` (typically
    /// `Paths::driver_dir()`).
    ///
    /// Empty values are skipped and duplicates removed (first occurrence
    /// wins).
    pub fn search_dirs(extra: Option<&Path>) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::with_capacity(4);
        let mut push = |dir: PathBuf| {
            if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        };
        if let Some(env) = std::env::var_os("FASTDPI_WINDIVERT_DIR") {
            push(PathBuf::from(env));
        }
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
        {
            let driver_dir = exe_dir.join("driver");
            push(exe_dir);
            push(driver_dir);
        }
        if let Some(extra) = extra {
            push(extra.to_path_buf());
        }
        dirs
    }

    /// Loads WinDivert.dll from the first search dir that contains both
    /// `WinDivert.dll` and `WinDivert64.sys`.
    pub fn load(extra: Option<&Path>) -> Result<Arc<WinDivert>, Error> {
        if !cfg!(windows) {
            return Err(Error::Unsupported);
        }
        let dirs = Self::search_dirs(extra);
        match dirs.iter().find(|dir| driver::files_present(dir)) {
            Some(dir) => Self::load_from(dir),
            None => Err(Error::LibraryNotFound {
                searched: dirs
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            }),
        }
    }

    /// Loads WinDivert.dll from `dir`.
    pub fn load_from(dir: &Path) -> Result<Arc<WinDivert>, Error> {
        #[cfg(not(windows))]
        {
            let _ = dir;
            Err(Error::Unsupported)
        }
        #[cfg(windows)]
        {
            let dll = dir.join(driver::DLL_NAME);
            if !dll.is_file() {
                return Err(Error::LibraryNotFound {
                    searched: dir.display().to_string(),
                });
            }
            // An absolute path is required by LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
            // and avoids any search-order (DLL planting) surprises.
            let dll = std::path::absolute(&dll).unwrap_or(dll);
            let lib = load_library(&dll)?;
            let api = Api::resolve(&lib)?;
            if !dll.with_file_name(driver::SYS_NAME).is_file() {
                tracing::warn!(dir = %dir.display(), "{} is missing next to {}", driver::SYS_NAME, driver::DLL_NAME);
            }
            tracing::debug!(path = %dll.display(), batch = api.recv_ex.is_some(), "loaded WinDivert");
            Ok(Arc::new(WinDivert {
                api,
                _lib: Some(lib),
                path: dll,
            }))
        }
    }

    /// Path of the loaded DLL.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True when the DLL exports the batched `WinDivertRecvEx` /
    /// `WinDivertSendEx` calls used by [`Handle::recv_batch`] and
    /// [`Handle::send_batch`] (always the case for 2.x).
    pub fn supports_batch(&self) -> bool {
        self.api.recv_ex.is_some() && self.api.send_ex.is_some()
    }

    /// Validates a filter with `WinDivertHelperCompileFilter`.
    ///
    /// Works without Administrator rights and without the driver.
    pub fn check_filter(&self, filter: &str, layer: Layer) -> Result<(), Error> {
        let c_filter = filter_cstring(filter)?;
        let mut error_str: *const c_char = ptr::null();
        let mut error_pos: u32 = 0;
        // SAFETY: `c_filter` is NUL-terminated and outlives the call;
        // `object` is NULL with length 0 (compile only); both out-pointers
        // are valid for writes of their types.
        let ok = unsafe {
            (self.api.compile_filter)(
                c_filter.as_ptr(),
                layer as u32,
                ptr::null_mut(),
                0,
                &mut error_str,
                &mut error_pos,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let message = if error_str.is_null() {
            "invalid filter".to_owned()
        } else {
            // SAFETY: WinDivert documents error strings as global static
            // NUL-terminated C strings that are never freed.
            unsafe { CStr::from_ptr(error_str) }
                .to_string_lossy()
                .into_owned()
        };
        Err(Error::Filter {
            message,
            pos: error_pos,
        })
    }

    /// Opens a handle.
    ///
    /// On `ERROR_INVALID_PARAMETER` the filter is re-checked so a bad filter
    /// is reported as [`Error::Filter`] with its position; missing
    /// layer-mandatory flags are named in the hint.
    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: Layer,
        priority: i16,
        flags: OpenFlags,
    ) -> Result<Handle, Error> {
        let c_filter = filter_cstring(filter)?;
        if !(PRIORITY_LOWEST..=PRIORITY_HIGHEST).contains(&priority) {
            return Err(Error::Open {
                code: ERROR_INVALID_PARAMETER,
                hint: format!(
                    "priority {priority} is outside {PRIORITY_LOWEST}..={PRIORITY_HIGHEST}"
                ),
            });
        }
        // SAFETY: `c_filter` is NUL-terminated and outlives the call; the
        // other arguments are plain integers.
        let raw = unsafe { (self.api.open)(c_filter.as_ptr(), layer as u32, priority, flags.0) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            let code = last_error();
            return Err(self.open_error(code, filter, layer, flags));
        }
        tracing::debug!(?layer, priority, %flags, filter, "opened WinDivert handle");
        Ok(Handle {
            lib: Arc::clone(self),
            raw: AtomicPtr::new(raw),
            in_flight: AtomicUsize::new(0),
            layer,
            flags,
        })
    }

    fn open_error(&self, code: u32, filter: &str, layer: Layer, flags: OpenFlags) -> Error {
        if code == ERROR_INVALID_PARAMETER {
            if let Err(err @ Error::Filter { .. }) = self.check_filter(filter, layer) {
                return err;
            }
            let required = layer.required_flags();
            if !flags.contains(required) {
                return Error::Open {
                    code,
                    hint: format!("the {layer:?} layer requires flags {required} (got {flags})"),
                };
            }
        }
        Error::Open {
            code,
            hint: Error::open_hint(code),
        }
    }
}

/// Loads the DLL with a hardened search path: its own directory for its
/// dependencies plus the system directories, never the current directory.
#[cfg(windows)]
fn load_library(dll: &Path) -> Result<libloading::Library, Error> {
    use libloading::os::windows::{
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, Library,
    };
    // SAFETY: loading a library runs its initialisation routine. WinDivert's
    // `DllMain` only allocates a TLS slot and one event per thread (see
    // dll/windivert.c); it has no other side effects. The path is absolute.
    let lib = unsafe {
        Library::load_with_flags(
            dll,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
    };
    lib.map(libloading::Library::from).map_err(|e| Error::Load {
        path: dll.display().to_string(),
        message: e.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Handle
// ---------------------------------------------------------------------------

/// How long [`Handle::close`] waits for concurrent calls to return after
/// shutting the handle down before closing it regardless (REFLECT handles
/// cannot be unblocked by a shutdown; closing cancels their pending reads).
const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// An open WinDivert handle. `Send + Sync`: `recv` may be called from
/// several threads concurrently, `shutdown` from any thread unblocks them.
/// Dropping closes the handle.
///
/// [`close`](Handle::close) may also be called from any thread: it shuts the
/// handle down (unblocking receivers), waits for in-flight calls to return
/// and only then closes the OS handle, so a concurrent call can never use a
/// stale (possibly reused) handle value.
pub struct Handle {
    lib: Arc<WinDivert>,
    /// The OS handle; [`INVALID_HANDLE_VALUE`] once closed.
    raw: AtomicPtr<c_void>,
    /// Number of calls currently using `raw`.
    in_flight: AtomicUsize,
    layer: Layer,
    flags: OpenFlags,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle")
            .field("layer", &self.layer)
            .field("flags", &format_args!("{}", self.flags))
            .field("closed", &self.is_closed())
            .finish()
    }
}

/// RAII registration of one in-flight call (see [`Handle::begin`]).
struct InFlight<'a> {
    counter: &'a AtomicUsize,
    raw: RawHandle,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

impl Handle {
    /// Blocks until a packet/event arrives. Returns the length written into
    /// `buf` (0 for socket/flow events) and the address. After `shutdown`
    /// returns `Err(Error::Shutdown)`.
    ///
    /// A packet larger than `buf` fails with `Error::Io { code: 122, .. }`
    /// (`ERROR_INSUFFICIENT_BUFFER`); use [`MAX_PACKET`] bytes to avoid it.
    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, Address), Error> {
        let call = self.begin()?;
        let (data, cap) = self.packet_buffer(buf);
        let mut len: u32 = 0;
        let mut addr = Address::default();
        // SAFETY: `call.raw` is an open handle that cannot be closed while
        // `call` is alive; `data`/`cap` describe writable memory inside `buf`
        // (or are NULL/0); `len` and `addr.raw` are valid for writes and
        // `RawAddress` has the exact WINDIVERT_ADDRESS layout.
        let ok = unsafe { (self.api().recv)(call.raw, data, cap, &mut len, &mut addr.raw) };
        if ok == 0 {
            return Err(self.last_failure("WinDivertRecv"));
        }
        Ok(((len as usize).min(buf.len()), addr))
    }

    /// Receives up to `addrs.len()` (at most [`BATCH_MAX`]) packets with a
    /// single `WinDivertRecvEx` call. Returns `(bytes, count)`: the packets
    /// are packed back to back into `buf[..bytes]` (split them with
    /// [`split_batch`]) and their addresses are `addrs[..count]`.
    ///
    /// Falls back to a single [`recv`](Handle::recv) when the DLL lacks
    /// `WinDivertRecvEx`. Socket/flow layers report events only (`bytes` is
    /// 0).
    pub fn recv_batch(
        &self,
        buf: &mut [u8],
        addrs: &mut [Address],
    ) -> Result<(usize, usize), Error> {
        let slots = addrs.len().min(BATCH_MAX);
        let Some(recv_ex) = self.api().recv_ex.filter(|_| slots > 1) else {
            let Some(first) = addrs.first_mut() else {
                return Err(Error::Io {
                    op: "WinDivertRecvEx",
                    code: ERROR_INVALID_PARAMETER,
                });
            };
            let (len, addr) = self.recv(buf)?;
            *first = addr;
            return Ok((len, 1));
        };
        let call = self.begin()?;
        let (data, cap) = self.packet_buffer(buf);
        let mut len: u32 = 0;
        // `slots <= 255`, so this cannot overflow.
        let mut addr_len = (slots * std::mem::size_of::<Address>()) as u32;
        // SAFETY: as in `recv`; additionally `addrs` provides `addr_len`
        // writable bytes of `#[repr(transparent)]` WINDIVERT_ADDRESS values,
        // `flags` is the reserved 0 and no OVERLAPPED is used (blocking).
        let ok = unsafe {
            recv_ex(
                call.raw,
                data,
                cap,
                &mut len,
                0,
                addrs.as_mut_ptr().cast::<RawAddress>(),
                &mut addr_len,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(self.last_failure("WinDivertRecvEx"));
        }
        let count = (addr_len as usize / std::mem::size_of::<Address>()).min(slots);
        Ok(((len as usize).min(buf.len()), count))
    }

    /// Injects a packet.
    pub fn send(&self, packet: &[u8], addr: &Address) -> Result<usize, Error> {
        let len = u32::try_from(packet.len()).map_err(|_| Error::Io {
            op: "WinDivertSend",
            code: ERROR_INVALID_PARAMETER,
        })?;
        let call = self.begin()?;
        let mut sent: u32 = 0;
        // SAFETY: `call.raw` is open while `call` lives; `packet` is readable
        // for `len` bytes; `sent` is writable; `addr.raw` is a valid
        // WINDIVERT_ADDRESS that the DLL only reads.
        let ok = unsafe {
            (self.api().send)(call.raw, packet.as_ptr().cast(), len, &mut sent, &addr.raw)
        };
        if ok == 0 {
            return Err(self.last_failure("WinDivertSend"));
        }
        Ok(sent as usize)
    }

    /// Injects several packets packed back to back in `packets` (one
    /// address each, at most [`BATCH_MAX`]) with a single `WinDivertSendEx`
    /// call. Returns the number of bytes injected.
    ///
    /// Falls back to one [`send`](Handle::send) per packet (split with
    /// [`split_batch`]) when the DLL lacks `WinDivertSendEx`.
    pub fn send_batch(&self, packets: &[u8], addrs: &[Address]) -> Result<usize, Error> {
        if addrs.is_empty() || addrs.len() > BATCH_MAX {
            return Err(Error::Io {
                op: "WinDivertSendEx",
                code: ERROR_INVALID_PARAMETER,
            });
        }
        let Some(send_ex) = self.api().send_ex else {
            let mut total = 0;
            for (packet, addr) in split_batch(packets).zip(addrs) {
                total += self.send(packet, addr)?;
            }
            return Ok(total);
        };
        let len = u32::try_from(packets.len()).map_err(|_| Error::Io {
            op: "WinDivertSendEx",
            code: ERROR_INVALID_PARAMETER,
        })?;
        // `addrs.len() <= 255`, so this cannot overflow.
        let addr_len = std::mem::size_of_val(addrs) as u32;
        let call = self.begin()?;
        let mut sent: u32 = 0;
        // SAFETY: as in `send`; `addrs` provides `addr_len` readable bytes of
        // `#[repr(transparent)]` WINDIVERT_ADDRESS values; reserved flags 0;
        // no OVERLAPPED (blocking).
        let ok = unsafe {
            send_ex(
                call.raw,
                packets.as_ptr().cast(),
                len,
                &mut sent,
                0,
                addrs.as_ptr().cast::<RawAddress>(),
                addr_len,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(self.last_failure("WinDivertSendEx"));
        }
        Ok(sent as usize)
    }

    pub fn set_param(&self, param: Param, value: u64) -> Result<(), Error> {
        let call = self.begin()?;
        // SAFETY: `call.raw` is open while `call` lives; plain integer args.
        let ok = unsafe { (self.api().set_param)(call.raw, param as u32, value) };
        if ok == 0 {
            return Err(self.last_failure("WinDivertSetParam"));
        }
        Ok(())
    }

    pub fn get_param(&self, param: Param) -> Result<u64, Error> {
        let call = self.begin()?;
        let mut value: u64 = 0;
        // SAFETY: `call.raw` is open while `call` lives; `value` is writable.
        let ok = unsafe { (self.api().get_param)(call.raw, param as u32, &mut value) };
        if ok == 0 {
            return Err(self.last_failure("WinDivertGetParam"));
        }
        Ok(value)
    }

    pub fn shutdown(&self, how: ShutdownHow) -> Result<(), Error> {
        let call = self.begin()?;
        // SAFETY: `call.raw` is open while `call` lives; plain integer arg.
        let ok = unsafe { (self.api().shutdown)(call.raw, how as u32) };
        if ok == 0 {
            // Not mapped to `Shutdown`: shutting down twice is not an error.
            return Err(Error::Io {
                op: "WinDivertShutdown",
                code: last_error(),
            });
        }
        Ok(())
    }

    /// Explicit close (also done on drop). Idempotent.
    ///
    /// Safe to call while other threads are blocked in [`recv`](Handle::recv):
    /// they return [`Error::Shutdown`].
    pub fn close(&self) -> Result<(), Error> {
        let raw = self.raw.swap(INVALID_HANDLE_VALUE, Ordering::SeqCst);
        if raw == INVALID_HANDLE_VALUE {
            return Ok(());
        }
        if self.in_flight.load(Ordering::SeqCst) != 0 {
            // Wake blocked receivers: once the queue is drained the driver
            // completes their reads with ERROR_NO_DATA.
            // SAFETY: `raw` is still open; only this call can close it now.
            unsafe { (self.api().shutdown)(raw, ShutdownHow::Both as u32) };
            self.wait_idle();
        }
        // SAFETY: `raw` was swapped out exactly once, so it is closed exactly
        // once; new calls observe the closed marker and in-flight calls
        // have drained (or are blocked inside the driver after the grace
        // period, where closing cancels their I/O).
        let ok = unsafe { (self.api().close)(raw) };
        if ok == 0 {
            return Err(Error::Io {
                op: "WinDivertClose",
                code: last_error(),
            });
        }
        tracing::trace!(layer = ?self.layer, "closed WinDivert handle");
        Ok(())
    }

    /// True once [`close`](Handle::close) has been called (or the handle was
    /// dropped).
    pub fn is_closed(&self) -> bool {
        self.raw.load(Ordering::Acquire) == INVALID_HANDLE_VALUE
    }

    /// Layer the handle was opened at.
    pub fn layer(&self) -> Layer {
        self.layer
    }

    /// Flags the handle was opened with.
    pub fn flags(&self) -> OpenFlags {
        self.flags
    }

    /// The library this handle belongs to.
    pub fn library(&self) -> &Arc<WinDivert> {
        &self.lib
    }

    #[inline]
    fn api(&self) -> &Api {
        &self.lib.api
    }

    /// Registers an in-flight call and returns the handle to use, or
    /// `Error::Shutdown` when closed.
    ///
    /// The counter is incremented *before* the handle is loaded and `close`
    /// swaps the handle *before* reading the counter (all `SeqCst`), so
    /// `close` either sees this call or this call sees the closed marker.
    #[inline]
    fn begin(&self) -> Result<InFlight<'_>, Error> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let call = InFlight {
            counter: &self.in_flight,
            raw: self.raw.load(Ordering::SeqCst),
        };
        if call.raw == INVALID_HANDLE_VALUE {
            return Err(Error::Shutdown);
        }
        Ok(call)
    }

    /// Buffer arguments for a receive at this handle's layer.
    #[inline]
    fn packet_buffer(&self, buf: &mut [u8]) -> (*mut c_void, u32) {
        if self.layer.captures_data() && !buf.is_empty() {
            (buf.as_mut_ptr().cast(), clamp_len(buf.len()))
        } else {
            (ptr::null_mut(), 0)
        }
    }

    /// Maps the calling thread's last error after a failed call.
    #[cold]
    fn last_failure(&self, op: &'static str) -> Error {
        let code = last_error();
        self.map_error(op, code)
    }

    fn map_error(&self, op: &'static str, code: u32) -> Error {
        match code {
            ERROR_NO_DATA => Error::Shutdown,
            ERROR_INVALID_HANDLE | ERROR_OPERATION_ABORTED if self.is_closed() => Error::Shutdown,
            _ => Error::Io { op, code },
        }
    }

    /// Waits (bounded by [`CLOSE_GRACE`]) for in-flight calls to return.
    fn wait_idle(&self) {
        let start = Instant::now();
        let mut spins = 0u32;
        loop {
            let in_flight = self.in_flight.load(Ordering::SeqCst);
            if in_flight == 0 {
                return;
            }
            if start.elapsed() >= CLOSE_GRACE {
                tracing::warn!(in_flight, layer = ?self.layer, "closing WinDivert handle with calls still blocked");
                return;
            }
            if spins < 64 {
                spins += 1;
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Err(err) = self.close() {
            tracing::debug!(%err, "closing WinDivert handle on drop failed");
        }
    }
}

// ---------------------------------------------------------------------------
// Batches
// ---------------------------------------------------------------------------

/// Splits a buffer of back-to-back IPv4/IPv6 packets (as produced by
/// [`Handle::recv_batch`]) into individual packets using their IP length
/// fields.
///
/// Iteration stops at the first truncated or non-IP packet; such a remainder
/// is yielded once as-is so no bytes are silently dropped. Never panics.
pub fn split_batch(data: &[u8]) -> BatchIter<'_> {
    BatchIter { rest: data }
}

/// Iterator returned by [`split_batch`].
#[derive(Debug, Clone)]
pub struct BatchIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for BatchIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let len = ip_packet_len(self.rest)
            .filter(|&len| len > 0 && len <= self.rest.len())
            .unwrap_or(self.rest.len());
        let (packet, rest) = self.rest.split_at(len);
        self.rest = rest;
        Some(packet)
    }
}

impl std::iter::FusedIterator for BatchIter<'_> {}

/// Total length of the IP packet at the start of `data`, from its header.
fn ip_packet_len(data: &[u8]) -> Option<usize> {
    let first = *data.first()?;
    match first >> 4 {
        4 => {
            let total = u16::from_be_bytes([*data.get(2)?, *data.get(3)?]) as usize;
            let header = usize::from(first & 0x0f) * 4;
            (total >= header && header >= 20).then_some(total)
        }
        6 => {
            let payload = u16::from_be_bytes([*data.get(4)?, *data.get(5)?]) as usize;
            Some(40 + payload)
        }
        _ => None,
    }
}

/// Recommended receive buffer size (max IP packet + slack).
pub const MAX_PACKET: usize = 0xFFFF + 40;

#[cfg(test)]
mod tests;
