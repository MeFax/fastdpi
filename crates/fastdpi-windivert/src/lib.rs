//! Safe, dynamically loaded bindings to WinDivert 2.2.
//!
//! `WinDivert.dll` is loaded at runtime with `libloading`, so fastdpi builds
//! anywhere and can install the driver files on demand
//! ([`driver::install`]). The DLL itself installs/starts the kernel driver
//! service (`WinDivert`) from `WinDivert64.sys` located next to the DLL on the
//! first successful `WinDivertOpen` (requires Administrator).
//!
//! Nothing is loaded unverified: both files must match the hashes pinned in
//! [`driver`], and an elevated process only loads them from a folder that
//! non-administrators cannot change ([`driver::Trust`]). See
//! [`WinDivert::load`]. Nor is a driver service registered for any other
//! file started: [`WinDivert::open`] checks it first
//! ([`driver::check_service`]).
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
//!
//! Verified against `include/windivert.h` and the driver sources of the
//! 2.2.2 release: the union starts at offset 16 and `Protocol` sits at
//! offset 56 of it (the DLL asserts both). Ports are host order. An address
//! is a little-endian 128-bit integer: IPv4 is stored as the words
//! `[a.b.c.d as u32, 0x0000ffff, 0, 0]`, IPv6 as its 16 bytes reversed. The
//! `IPv6` flag is set for flow and socket events too, and decides the
//! family (unbound IPv4 addresses are all zeros, not `::ffff:0.0.0.0`).
//!
//! # Threads and blocking
//!
//! [`Handle::recv`] blocks the calling thread; any number of threads may
//! receive and send on one handle at once. [`Handle::shutdown`] wakes them:
//! once the queue is drained they get [`Error::Shutdown`].

use std::ffi::{CStr, CString, c_char};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

pub mod driver;
mod ffi;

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

    /// Every flag WinDivert 2.2 knows.
    const ALL: OpenFlags = OpenFlags(0x003f);

    /// True when every flag in `other` is set.
    pub fn contains(self, other: OpenFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for OpenFlags {
    type Output = OpenFlags;
    fn bitor(self, rhs: Self) -> Self {
        OpenFlags(self.0 | rhs.0)
    }
}

/// Highest handle priority (`WINDIVERT_PRIORITY_HIGHEST`).
pub const PRIORITY_HIGHEST: i16 = 30000;
/// Lowest handle priority (`WINDIVERT_PRIORITY_LOWEST`).
pub const PRIORITY_LOWEST: i16 = -30000;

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

impl From<u8> for Event {
    /// Decodes a `WINDIVERT_EVENT` value.
    fn from(code: u8) -> Self {
        match code {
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
}

impl From<Event> for u8 {
    /// Encodes as a `WINDIVERT_EVENT` value.
    fn from(event: Event) -> u8 {
        match event {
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
            Event::Unknown(code) => code,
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

/// Byte offsets inside the FLOW/SOCKET variant of the address union.
mod socket_offsets {
    pub const ENDPOINT_ID: usize = 0;
    pub const PARENT_ENDPOINT_ID: usize = 8;
    pub const PROCESS_ID: usize = 16;
    pub const LOCAL_ADDR: usize = 20;
    pub const REMOTE_ADDR: usize = 36;
    pub const LOCAL_PORT: usize = 52;
    pub const REMOTE_PORT: usize = 54;
    pub const PROTOCOL: usize = 56;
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
        Event::from((self.raw.bits >> 8) as u8)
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
    /// Sets the layer field.
    pub fn set_layer(&mut self, layer: Layer) {
        self.raw.bits = (self.raw.bits & !0xff) | layer as u32;
    }
    /// Sets the event field.
    pub fn set_event(&mut self, event: Event) {
        self.raw.bits = (self.raw.bits & !0xff00) | u32::from(u8::from(event)) << 8;
    }
    pub fn set_loopback(&mut self, v: bool) {
        self.set_bit(18, v)
    }
    pub fn set_ipv6(&mut self, v: bool) {
        self.set_bit(20, v)
    }
    /// Network layer: (IfIdx, SubIfIdx).
    pub fn network(&self) -> (u32, u32) {
        (u32::from_le_bytes(self.field(0)), u32::from_le_bytes(self.field(4)))
    }
    /// Sets the network layer data (IfIdx, SubIfIdx).
    pub fn set_network(&mut self, if_idx: u32, sub_if_idx: u32) {
        self.set_field(0, if_idx.to_le_bytes());
        self.set_field(4, sub_if_idx.to_le_bytes());
    }
    /// Flow/socket layer data (None for other layers).
    pub fn socket(&self) -> Option<SocketData> {
        use socket_offsets::*;
        if self.layer() != Layer::Flow as u8 && self.layer() != Layer::Socket as u8 {
            return None;
        }
        Some(SocketData {
            endpoint_id: u64::from_le_bytes(self.field(ENDPOINT_ID)),
            parent_endpoint_id: u64::from_le_bytes(self.field(PARENT_ENDPOINT_ID)),
            process_id: u32::from_le_bytes(self.field(PROCESS_ID)),
            local_addr: self.ip(LOCAL_ADDR),
            remote_addr: self.ip(REMOTE_ADDR),
            local_port: u16::from_le_bytes(self.field(LOCAL_PORT)),
            remote_port: u16::from_le_bytes(self.field(REMOTE_PORT)),
            protocol: self.raw.union[PROTOCOL],
        })
    }
    /// Writes flow/socket data the way the driver does. The `IPv6` flag
    /// follows `local_addr`'s family; the layer and event are left alone.
    pub fn set_socket(&mut self, data: &SocketData) {
        use socket_offsets::*;
        self.set_ipv6(data.local_addr.is_ipv6());
        self.raw.union = [0; 64];
        self.set_field(ENDPOINT_ID, data.endpoint_id.to_le_bytes());
        self.set_field(PARENT_ENDPOINT_ID, data.parent_endpoint_id.to_le_bytes());
        self.set_field(PROCESS_ID, data.process_id.to_le_bytes());
        self.set_field(LOCAL_ADDR, encode_ip(data.local_addr).to_le_bytes());
        self.set_field(REMOTE_ADDR, encode_ip(data.remote_addr).to_le_bytes());
        self.set_field(LOCAL_PORT, data.local_port.to_le_bytes());
        self.set_field(REMOTE_PORT, data.remote_port.to_le_bytes());
        self.raw.union[PROTOCOL] = data.protocol;
    }
    fn bit(&self, n: u32) -> bool {
        self.raw.bits & (1 << n) != 0
    }
    fn set_bit(&mut self, n: u32, v: bool) {
        if v { self.raw.bits |= 1 << n } else { self.raw.bits &= !(1 << n) }
    }
    /// `N` bytes of the union at `offset`. Windows is little-endian on every
    /// architecture it runs on, so the C fields are decoded as such.
    fn field<const N: usize>(&self, offset: usize) -> [u8; N] {
        *self.raw.union[offset..].first_chunk().expect("field inside the address union")
    }
    fn set_field<const N: usize>(&mut self, offset: usize, bytes: [u8; N]) {
        self.raw.union[offset..offset + N].copy_from_slice(&bytes);
    }
    fn ip(&self, offset: usize) -> IpAddr {
        let value = u128::from_le_bytes(self.field(offset));
        if self.ipv6() { IpAddr::V6(Ipv6Addr::from(value)) } else { IpAddr::V4(Ipv4Addr::from(value as u32)) }
    }
}

/// An address as the driver stores it (see the crate docs).
fn encode_ip(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// Errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("WinDivert is only available on Windows")]
    Unsupported,
    /// No search directory holds files that may be loaded; `searched` lists
    /// each directory with the reason it was passed over.
    #[error("no usable WinDivert files (searched: {searched}). Run `fastdpi driver install`.")]
    LibraryNotFound { searched: String },
    /// The files in an explicitly chosen directory fail verification
    /// ([`WinDivert::load_from`]).
    #[error("refusing to load WinDivert from {dir}: {reason}")]
    Untrusted { dir: String, reason: String },
    #[error("failed to load {path}: {message}")]
    Load { path: String, message: String },
    #[error("WinDivert.dll is missing symbol {0}")]
    Symbol(&'static str),
    #[error("invalid filter at position {pos}: {message}")]
    Filter { message: String, pos: u32 },
    #[error("WinDivertOpen failed (code {code}): {hint}")]
    Open { code: u32, hint: String },
    /// The registered driver service names a file other than the verified
    /// driver, which `WinDivertOpen` would start ([`driver::check_service`]).
    #[error(
        "{problem}; close the program that installed it (GoodbyeDPI, zapret, ...) and run `fastdpi driver remove`, \
         or restart Windows"
    )]
    ForeignDriver { problem: driver::ServiceProblem },
    #[error("{op} failed (code {code})")]
    Io { op: &'static str, code: u32 },
    /// The handle was shut down / closed (ERROR_NO_DATA after shutdown).
    #[error("handle shut down")]
    Shutdown,
}

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NO_DATA: u32 = 232;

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
            2 | 3 => "WinDivert64.sys was not found next to WinDivert.dll; run `fastdpi driver install`",
            5 => "administrator privileges are required",
            87 => "invalid filter, layer, priority or flags",
            577 => {
                "Windows rejected the driver signature (Secure Boot policy, test-signing mode, \
                 or an outdated Windows without SHA-2 code signing support)"
            }
            654 => {
                "a previous instance of the WinDivert driver is still unloading (or a different \
                 WinDivert version is loaded); retry in a moment or reboot"
            }
            1058 => "the WinDivert driver service is disabled",
            1060 => "the WinDivert driver service is not installed",
            1072 => "the WinDivert driver service is marked for deletion; close programs using WinDivert or reboot",
            1275 => {
                "Windows blocked the driver (Microsoft vulnerable driver blocklist, an anti-cheat, \
                 or security software)"
            }
            1753 => "the Base Filtering Engine (BFE) service is not running",
            _ => return format!("unexpected error: {}", std::io::Error::from_raw_os_error(code as i32)),
        };
        hint.to_owned()
    }
}

/// The calling thread's last OS error code (`GetLastError` on Windows).
fn last_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// Rejects up front what `WinDivertOpen` would refuse with
/// `ERROR_INVALID_PARAMETER`, with a precise reason.
fn validate_open(layer: Layer, priority: i16, flags: OpenFlags) -> Result<(), Error> {
    let invalid = |hint: String| Err(Error::Open { code: ERROR_INVALID_PARAMETER, hint });
    if !(PRIORITY_LOWEST..=PRIORITY_HIGHEST).contains(&priority) {
        return invalid(format!("priority {priority} is outside {PRIORITY_LOWEST}..={PRIORITY_HIGHEST}"));
    }
    let unknown = flags.0 & !OpenFlags::ALL.0;
    if unknown != 0 {
        return invalid(format!("unknown flags {unknown:#x}"));
    }
    if flags.contains(OpenFlags::SNIFF | OpenFlags::DROP) {
        return invalid("SNIFF and DROP cannot be combined".into());
    }
    if flags.contains(OpenFlags::RECV_ONLY | OpenFlags::SEND_ONLY) {
        return invalid("RECV_ONLY and SEND_ONLY cannot be combined".into());
    }
    let required = match layer {
        Layer::Flow | Layer::Reflect => OpenFlags::SNIFF | OpenFlags::RECV_ONLY,
        Layer::Socket => OpenFlags::RECV_ONLY,
        Layer::Network | Layer::NetworkForward => OpenFlags::NONE,
    };
    if !flags.contains(required) {
        return invalid(format!("the {layer:?} layer requires {}", flag_names(required)));
    }
    Ok(())
}

/// `SNIFF | RECV_ONLY` style rendering for messages.
fn flag_names(flags: OpenFlags) -> String {
    const NAMES: [(OpenFlags, &str); 6] = [
        (OpenFlags::SNIFF, "SNIFF"),
        (OpenFlags::DROP, "DROP"),
        (OpenFlags::RECV_ONLY, "RECV_ONLY"),
        (OpenFlags::SEND_ONLY, "SEND_ONLY"),
        (OpenFlags::NO_INSTALL, "NO_INSTALL"),
        (OpenFlags::FRAGMENTS, "FRAGMENTS"),
    ];
    let names: Vec<_> = NAMES.iter().filter(|(flag, _)| flags.contains(*flag)).map(|(_, name)| *name).collect();
    if names.is_empty() { "NONE".to_owned() } else { names.join(" | ") }
}

fn filter_cstring(filter: &str) -> Result<CString, Error> {
    CString::new(filter)
        .map_err(|err| Error::Filter { message: "filter contains a NUL byte".into(), pos: err.nul_position() as u32 })
}

/// Environment variable naming a directory with the driver files; searched
/// first by [`WinDivert::search_dirs`], but only by a process without
/// administrator rights that does not look on behalf of one
/// ([`driver::Trust::Verified`]). Any program of the user can set it in the
/// user's environment, which reaches the programs they elevate: it must not
/// decide where an elevated process loads code from, nor send it to look at
/// a folder on another computer.
pub const DIR_ENV: &str = "FASTDPI_WINDIVERT_DIR";

/// Loaded WinDivert API (function pointers). Cheap to clone via `Arc`.
pub struct WinDivert {
    api: ffi::Api,
    path: PathBuf,
    /// The verified DLL and driver file, open without write or delete
    /// sharing for as long as the DLL is loaded (the DLL installs the kernel
    /// driver from the `.sys` file on the first `WinDivertOpen`).
    _pinned: Vec<std::fs::File>,
    /// The verified driver file (canonical path).
    sys: PathBuf,
    /// How far files were trusted when they were loaded, for the driver
    /// service's file too.
    trust: driver::Trust,
}

impl std::fmt::Debug for WinDivert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinDivert").field("path", &self.path).finish()
    }
}

impl WinDivert {
    /// [`search_dirs_for`](Self::search_dirs_for) this process
    /// ([`driver::Trust::current`]).
    pub fn search_dirs(extra: Option<&Path>) -> Vec<PathBuf> {
        Self::search_dirs_for(extra, driver::Trust::current())
    }

    /// Directories searched under `trust`, in order: `$FASTDPI_WINDIVERT_DIR`
    /// (only with [`driver::Trust::Verified`] in a process without
    /// administrator rights, see [`DIR_ENV`]), the executable's directory,
    /// `<exe dir>/driver`, `extra` (typically `Paths::driver_dir()`).
    pub fn search_dirs_for(extra: Option<&Path>, trust: driver::Trust) -> Vec<PathBuf> {
        let env_dir = dir_from_env(std::env::var_os(DIR_ENV), trust, fastdpi_sys::admin::is_elevated());
        let exe_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
        search_order(env_dir, exe_dir, extra)
    }

    /// Loads WinDivert.dll from the first search dir whose files pass
    /// [`driver::check_dir`] for this process: both files must match the
    /// pinned hashes, and when the process is elevated they must also be in
    /// a folder non-administrators cannot change ([`driver::Trust::current`]).
    /// Directories that fail are skipped with a warning; the error lists
    /// each one with its reason.
    pub fn load(extra: Option<&Path>) -> Result<Arc<WinDivert>, Error> {
        Self::load_with(extra, driver::Trust::current())
    }

    /// [`load`](Self::load) with an explicit trust level.
    /// [`driver::Trust::Verified`] in an elevated process would load code
    /// that other users may have planted; it exists for tools that inspect
    /// the files without elevation.
    pub fn load_with(extra: Option<&Path>, trust: driver::Trust) -> Result<Arc<WinDivert>, Error> {
        if !cfg!(windows) {
            return Err(Error::Unsupported);
        }
        let mut searched = Vec::new();
        for dir in Self::search_dirs_for(extra, trust) {
            match driver::pin(&dir, trust) {
                Ok(pinned) => return Self::load_pinned(pinned, trust),
                Err(rejection) => {
                    if rejection != driver::Rejection::Missing {
                        tracing::warn!("not loading WinDivert from {}: {rejection}", dir.display());
                    }
                    searched.push(format!("{} ({rejection})", dir.display()));
                }
            }
        }
        Err(Error::LibraryNotFound { searched: searched.join("; ") })
    }

    /// Loads WinDivert.dll from `dir`, after the same checks as
    /// [`load`](Self::load) ([`Error::Untrusted`] when they fail).
    pub fn load_from(dir: &Path) -> Result<Arc<WinDivert>, Error> {
        if !cfg!(windows) {
            return Err(Error::Unsupported);
        }
        let trust = driver::Trust::current();
        match driver::pin(dir, trust) {
            Ok(pinned) => Self::load_pinned(pinned, trust),
            Err(driver::Rejection::Missing) => Err(Error::LibraryNotFound { searched: dir.display().to_string() }),
            Err(rejection) => Err(Error::Untrusted { dir: dir.display().to_string(), reason: rejection.to_string() }),
        }
    }

    /// Maps the checked DLL by the path the hashed file really has (no
    /// search) and keeps the files pinned. Nobody can write, rename or
    /// delete the held file, and with [`driver::Trust::Protected`] only
    /// administrators can change the (local) folders on that path, so the
    /// loader opens that very file.
    fn load_pinned(pinned: driver::Pinned, trust: driver::Trust) -> Result<Arc<WinDivert>, Error> {
        let api = ffi::Api::load(&pinned.dll)?;
        Ok(Arc::new(WinDivert { api, path: pinned.dll, _pinned: pinned.files, sys: pinned.sys, trust }))
    }

    /// Path of the loaded DLL.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validates a filter with `WinDivertHelperCompileFilter`.
    pub fn check_filter(&self, filter: &str, layer: Layer) -> Result<(), Error> {
        let filter = filter_cstring(filter)?;
        let mut message: *const c_char = ptr::null();
        let mut pos = 0u32;
        // SAFETY: `filter` is NUL-terminated; no compiled object is requested
        // (null buffer, length 0); both out-pointers are valid.
        let ok = unsafe {
            (self.api.compile_filter)(filter.as_ptr(), layer as u32, ptr::null_mut(), 0, &mut message, &mut pos)
        };
        if ok != 0 {
            return Ok(());
        }
        let message = if message.is_null() {
            "invalid filter".to_owned()
        } else {
            // SAFETY: WinDivert returns a pointer to one of its static,
            // NUL-terminated error strings.
            unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
        };
        Err(Error::Filter { message, pos })
    }

    /// Opens a handle.
    ///
    /// Invalid filters are reported as [`Error::Filter`], a driver service
    /// registered for a file other than the verified driver as
    /// [`Error::ForeignDriver`], everything else as [`Error::Open`] with a
    /// hint ([`Error::open_hint`]).
    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: Layer,
        priority: i16,
        flags: OpenFlags,
    ) -> Result<Handle, Error> {
        validate_open(layer, priority, flags)?;
        let filter_c = filter_cstring(filter)?;
        // Held until the service has started from it (if it is not the
        // pinned file itself).
        let _driver =
            driver::check_service(&self.sys, self.trust).map_err(|problem| Error::ForeignDriver { problem })?;
        // SAFETY: `filter_c` is NUL-terminated; layer, priority and flags
        // were validated above.
        let raw = unsafe { (self.api.open)(filter_c.as_ptr(), layer as u32, priority, flags.0) };
        // Failure is INVALID_HANDLE_VALUE, except one path that returns NULL.
        if raw.is_null() || raw.addr() == usize::MAX {
            let code = last_error();
            if code == ERROR_INVALID_PARAMETER {
                self.check_filter(filter, layer)?;
            }
            return Err(Error::Open { code, hint: Error::open_hint(code) });
        }
        Ok(Handle { lib: Arc::clone(self), raw: RwLock::new(Some(OpenHandle(raw))) })
    }
}

/// The folder `FASTDPI_WINDIVERT_DIR` names (`value`), when it may be
/// searched: never under [`driver::Trust::Protected`] or in an `elevated`
/// process (see [`DIR_ENV`]).
fn dir_from_env(value: Option<std::ffi::OsString>, trust: driver::Trust, elevated: bool) -> Option<PathBuf> {
    let value = value.filter(|dir| !dir.is_empty())?;
    if trust == driver::Trust::Protected || elevated {
        tracing::debug!("ignoring {DIR_ENV}={}: not with administrator rights", value.display());
        return None;
    }
    Some(PathBuf::from(value))
}

/// The search order, deduplicated.
fn search_order(env_dir: Option<PathBuf>, exe_dir: Option<PathBuf>, extra: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(4);
    candidates.extend(env_dir);
    if let Some(exe_dir) = exe_dir {
        let driver_dir = exe_dir.join("driver");
        candidates.push(exe_dir);
        candidates.push(driver_dir);
    }
    candidates.extend(extra.map(Path::to_path_buf));
    let mut dirs: Vec<PathBuf> = Vec::with_capacity(candidates.len());
    for dir in candidates {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// A live WinDivert `HANDLE`.
#[derive(Clone, Copy)]
struct OpenHandle(ffi::RawHandle);

// SAFETY: a WinDivert handle is a kernel file handle, valid on every thread
// of the process. The DLL keeps its per-call state (the overlapped event) in
// thread-local storage, so concurrent calls on one handle are supported.
unsafe impl Send for OpenHandle {}
// SAFETY: see `Send`; the wrapper itself is immutable.
unsafe impl Sync for OpenHandle {}

/// An open WinDivert handle. `Send + Sync`: `recv` may be called from
/// several threads concurrently, `shutdown` from any thread unblocks them.
/// Dropping closes the handle.
pub struct Handle {
    lib: Arc<WinDivert>,
    /// `None` once closed. Calls hold the read lock for their whole
    /// duration, so `close` (write lock) never frees a handle that another
    /// thread is still using.
    raw: RwLock<Option<OpenHandle>>,
}

impl Handle {
    /// Blocks until a packet/event arrives. Returns the length written into
    /// `buf` (0 for socket/flow events) and the address. After `shutdown`
    /// returns `Err(Error::Shutdown)`.
    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, Address), Error> {
        let raw = self.lock();
        let handle = raw.ok_or(Error::Shutdown)?;
        let mut addr = Address::default();
        let mut len = 0u32;
        // An empty buffer goes in as NULL, which is what the docs ask for at
        // the layers that carry no packet data (flow, socket).
        let (data, cap) = if buf.is_empty() {
            (ptr::null_mut(), 0)
        } else {
            (buf.as_mut_ptr().cast(), u32::try_from(buf.len()).unwrap_or(u32::MAX))
        };
        // SAFETY: `data`/`cap` describe `buf` (or are null/0), `addr.raw` is
        // a full 80-byte WINDIVERT_ADDRESS, and the read lock keeps the
        // handle open for the duration of the call.
        let ok = unsafe { (self.lib.api.recv)(handle.0, data, cap, &mut len, &mut addr.raw) };
        if ok == 0 {
            return Err(io_error("WinDivertRecv"));
        }
        Ok((len as usize, addr))
    }

    /// Injects a packet.
    pub fn send(&self, packet: &[u8], addr: &Address) -> Result<usize, Error> {
        let len = u32::try_from(packet.len())
            .map_err(|_| Error::Io { op: "WinDivertSend", code: ERROR_INVALID_PARAMETER })?;
        let raw = self.lock();
        let handle = raw.ok_or(Error::Shutdown)?;
        let mut sent = 0u32;
        // SAFETY: `packet` holds `len` bytes, `addr.raw` is a full
        // WINDIVERT_ADDRESS, and the read lock keeps the handle open.
        let ok = unsafe { (self.lib.api.send)(handle.0, packet.as_ptr().cast(), len, &mut sent, &addr.raw) };
        if ok == 0 {
            return Err(io_error("WinDivertSend"));
        }
        Ok(sent as usize)
    }

    pub fn set_param(&self, param: Param, value: u64) -> Result<(), Error> {
        let raw = self.lock();
        let handle = raw.ok_or(Error::Shutdown)?;
        // SAFETY: plain values; the read lock keeps the handle open.
        if unsafe { (self.lib.api.set_param)(handle.0, param as u32, value) } == 0 {
            return Err(io_error("WinDivertSetParam"));
        }
        Ok(())
    }

    pub fn get_param(&self, param: Param) -> Result<u64, Error> {
        let raw = self.lock();
        let handle = raw.ok_or(Error::Shutdown)?;
        let mut value = 0u64;
        // SAFETY: valid out-pointer; the read lock keeps the handle open.
        if unsafe { (self.lib.api.get_param)(handle.0, param as u32, &mut value) } == 0 {
            return Err(io_error("WinDivertGetParam"));
        }
        Ok(value)
    }

    /// Stops receiving and/or sending; blocked `recv` calls return
    /// [`Error::Shutdown`] once the queue is drained. A no-op once closed.
    pub fn shutdown(&self, how: ShutdownHow) -> Result<(), Error> {
        let raw = self.lock();
        let Some(handle) = *raw else {
            return Ok(());
        };
        // SAFETY: plain value; the read lock keeps the handle open.
        if unsafe { (self.lib.api.shutdown)(handle.0, how as u32) } == 0 {
            return Err(io_error("WinDivertShutdown"));
        }
        Ok(())
    }

    /// Explicit close (also done on drop). Idempotent.
    ///
    /// Shuts the handle down first, so threads blocked in `recv` return and
    /// release it; packets still queued are dropped by the driver.
    pub fn close(&self) -> Result<(), Error> {
        // Best effort: if this fails, `recv` callers are only woken by the
        // next packet, and the close below simply waits for them.
        let _ = self.shutdown(ShutdownHow::Both);
        let mut raw = self.raw.write().unwrap_or_else(PoisonError::into_inner);
        let Some(handle) = raw.take() else {
            return Ok(());
        };
        // SAFETY: no call is using the handle (we hold the write lock) and
        // it is removed from `raw`, so it is closed exactly once.
        if unsafe { (self.lib.api.close)(handle.0) } == 0 {
            return Err(Error::Io { op: "WinDivertClose", code: last_error() });
        }
        Ok(())
    }

    fn lock(&self) -> RwLockReadGuard<'_, Option<OpenHandle>> {
        // The guarded value is a plain handle; a panic elsewhere cannot leave
        // it inconsistent.
        self.raw.read().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Err(err) = self.close() {
            tracing::warn!("closing WinDivert handle: {err}");
        }
    }
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let open = self.lock().is_some();
        f.debug_struct("Handle").field("dll", &self.lib.path).field("open", &open).finish()
    }
}

/// Maps the last error of a failed handle call.
fn io_error(op: &'static str) -> Error {
    match last_error() {
        // Reported by recv once a shut-down queue is empty, and by send after
        // a send shutdown (STATUS_PIPE_EMPTY).
        ERROR_NO_DATA => Error::Shutdown,
        code => Error::Io { op, code },
    }
}

/// Recommended receive buffer size (max IP packet + slack).
pub const MAX_PACKET: usize = 0xFFFF + 40;

#[cfg(test)]
mod tests;
