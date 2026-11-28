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
//! ABI notes (windivert.h, 2.2): `WINDIVERT_ADDRESS` is 80 bytes:
//! `INT64 Timestamp; UINT32 Layer:8, Event:8, Sniffed:1, Outbound:1,
//! Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1,
//! UDPChecksum:1, Reserved1:8; UINT32 Reserved2; union { NETWORK {UINT32
//! IfIdx; UINT32 SubIfIdx;} FLOW/SOCKET {UINT64 EndpointId; UINT64
//! ParentEndpointId; UINT32 ProcessId; UINT32 LocalAddr[4]; UINT32
//! RemoteAddr[4]; UINT16 LocalPort; UINT16 RemotePort; UINT8 Protocol;}
//! REFLECT {...}; UINT8 Reserved3[64]; }`. Addresses in FLOW/SOCKET data are
//! stored as host-order 32-bit words with IPv4 mapped as `::ffff:a.b.c.d`
//! (verify against the header shipped in the official release zip).

use std::path::{Path, PathBuf};
use std::sync::Arc;

pub mod driver;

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
}

impl std::ops::BitOr for OpenFlags {
    type Output = OpenFlags;
    fn bitor(self, rhs: Self) -> Self {
        OpenFlags(self.0 | rhs.0)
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

/// Safe wrapper over [`RawAddress`].
#[derive(Clone, Copy)]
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
        Self { raw: RawAddress { timestamp: 0, bits: 0, reserved2: 0, union: [0; 64] } }
    }
}

impl Address {
    pub fn timestamp(&self) -> i64 {
        self.raw.timestamp
    }
    pub fn layer(&self) -> u8 {
        (self.raw.bits & 0xff) as u8
    }
    pub fn event(&self) -> Event {
        todo!("fastdpi-windivert: Address::event")
    }
    pub fn sniffed(&self) -> bool {
        self.bit(16)
    }
    pub fn outbound(&self) -> bool {
        self.bit(17)
    }
    pub fn loopback(&self) -> bool {
        self.bit(18)
    }
    pub fn impostor(&self) -> bool {
        self.bit(19)
    }
    pub fn ipv6(&self) -> bool {
        self.bit(20)
    }
    pub fn ip_checksum(&self) -> bool {
        self.bit(21)
    }
    pub fn tcp_checksum(&self) -> bool {
        self.bit(22)
    }
    pub fn udp_checksum(&self) -> bool {
        self.bit(23)
    }
    pub fn set_outbound(&mut self, v: bool) {
        self.set_bit(17, v)
    }
    pub fn set_impostor(&mut self, v: bool) {
        self.set_bit(19, v)
    }
    /// Marks IP/TCP/UDP checksums as valid (call after computing them in
    /// software so WinDivert/NIC offload does not overwrite them, which is
    /// essential for deliberately broken "badsum" fakes).
    pub fn set_checksums_valid(&mut self) {
        self.set_bit(21, true);
        self.set_bit(22, true);
        self.set_bit(23, true);
    }
    /// Network layer: (IfIdx, SubIfIdx).
    pub fn network(&self) -> (u32, u32) {
        todo!("fastdpi-windivert: Address::network")
    }
    /// Flow/socket layer data (None for other layers).
    pub fn socket(&self) -> Option<SocketData> {
        todo!("fastdpi-windivert: Address::socket")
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
        let _ = code;
        todo!("fastdpi-windivert: Error::open_hint")
    }
}

/// Loaded WinDivert API (function pointers). Cheap to clone via `Arc`.
pub struct WinDivert {
    // implementation-defined: libloading::Library + fn pointers
    _private: (),
    path: PathBuf,
}

impl std::fmt::Debug for WinDivert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinDivert").field("path", &self.path).finish()
    }
}

impl WinDivert {
    /// Directories searched, in order: `$FASTDPI_WINDIVERT_DIR`, the
    /// executable's directory, `<exe dir>/driver`, `extra` (typically
    /// `Paths::driver_dir()`).
    pub fn search_dirs(extra: Option<&Path>) -> Vec<PathBuf> {
        let _ = extra;
        todo!("fastdpi-windivert: WinDivert::search_dirs")
    }

    /// Loads WinDivert.dll from the first search dir that contains both
    /// `WinDivert.dll` and `WinDivert64.sys`.
    pub fn load(extra: Option<&Path>) -> Result<Arc<WinDivert>, Error> {
        let _ = extra;
        todo!("fastdpi-windivert: WinDivert::load")
    }

    /// Loads WinDivert.dll from `dir`.
    pub fn load_from(dir: &Path) -> Result<Arc<WinDivert>, Error> {
        let _ = dir;
        todo!("fastdpi-windivert: WinDivert::load_from")
    }

    /// Path of the loaded DLL.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validates a filter with `WinDivertHelperCompileFilter`.
    pub fn check_filter(&self, filter: &str, layer: Layer) -> Result<(), Error> {
        let _ = (filter, layer);
        todo!("fastdpi-windivert: check_filter")
    }

    /// Opens a handle.
    pub fn open(self: &Arc<Self>, filter: &str, layer: Layer, priority: i16, flags: OpenFlags) -> Result<Handle, Error> {
        let _ = (filter, layer, priority, flags);
        todo!("fastdpi-windivert: open")
    }
}

/// An open WinDivert handle. `Send + Sync`: `recv` may be called from
/// several threads concurrently, `shutdown` from any thread unblocks them.
/// Dropping closes the handle.
pub struct Handle {
    // implementation-defined: Arc<WinDivert> + raw HANDLE
    _private: (),
}

impl Handle {
    /// Blocks until a packet/event arrives. Returns the length written into
    /// `buf` (0 for socket/flow events) and the address. After `shutdown`
    /// returns `Err(Error::Shutdown)`.
    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, Address), Error> {
        let _ = buf;
        todo!("fastdpi-windivert: Handle::recv")
    }

    /// Injects a packet.
    pub fn send(&self, packet: &[u8], addr: &Address) -> Result<usize, Error> {
        let _ = (packet, addr);
        todo!("fastdpi-windivert: Handle::send")
    }

    pub fn set_param(&self, param: Param, value: u64) -> Result<(), Error> {
        let _ = (param, value);
        todo!("fastdpi-windivert: Handle::set_param")
    }

    pub fn get_param(&self, param: Param) -> Result<u64, Error> {
        let _ = param;
        todo!("fastdpi-windivert: Handle::get_param")
    }

    pub fn shutdown(&self, how: ShutdownHow) -> Result<(), Error> {
        let _ = how;
        todo!("fastdpi-windivert: Handle::shutdown")
    }

    /// Explicit close (also done on drop). Idempotent.
    pub fn close(&self) -> Result<(), Error> {
        todo!("fastdpi-windivert: Handle::close")
    }
}

/// Recommended receive buffer size (max IP packet + slack).
pub const MAX_PACKET: usize = 0xFFFF + 40;
