//! Unit tests that need no DLL: ABI layout, address encoding, open-time
//! validation and the search order.

use super::*;
use std::mem::{align_of, offset_of, size_of};

/// Bit positions from windivert.h: `Layer:8, Event:8, Sniffed:1, Outbound:1,
/// Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1,
/// UDPChecksum:1, Reserved1:8`, allocated from the least significant bit
/// (MSVC).
const SNIFFED: u32 = 1 << 16;
const OUTBOUND: u32 = 1 << 17;
const LOOPBACK: u32 = 1 << 18;
const IMPOSTOR: u32 = 1 << 19;
const IPV6: u32 = 1 << 20;
const IP_CHECKSUM: u32 = 1 << 21;
const TCP_CHECKSUM: u32 = 1 << 22;
const UDP_CHECKSUM: u32 = 1 << 23;

/// The FLOW/SOCKET union as `windivert.sys` 2.2.2 fills it, built from the
/// driver's own logic rather than from `Address::set_socket`:
/// `windivert_get_ipv4_addr` stores `{value.uint32, 0x0000FFFF, 0, 0}` with
/// the FWP value in host order, `windivert_get_ipv6_addr` copies the 16
/// address bytes in reverse.
struct DriverSocket {
    endpoint: u64,
    parent: u64,
    pid: u32,
    local: [u8; 16],
    remote: [u8; 16],
    local_port: u16,
    remote_port: u16,
    protocol: u8,
}

impl DriverSocket {
    fn ipv4(octets: [u8; 4]) -> [u8; 16] {
        let mut words = [0u8; 16];
        words[0..4].copy_from_slice(&u32::from_be_bytes(octets).to_le_bytes());
        words[4..8].copy_from_slice(&0x0000_ffffu32.to_le_bytes());
        words
    }

    fn ipv6(octets: [u8; 16]) -> [u8; 16] {
        let mut reversed = octets;
        reversed.reverse();
        reversed
    }

    fn union(&self) -> [u8; 64] {
        let mut union = [0u8; 64];
        union[0..8].copy_from_slice(&self.endpoint.to_le_bytes());
        union[8..16].copy_from_slice(&self.parent.to_le_bytes());
        union[16..20].copy_from_slice(&self.pid.to_le_bytes());
        union[20..36].copy_from_slice(&self.local);
        union[36..52].copy_from_slice(&self.remote);
        union[52..54].copy_from_slice(&self.local_port.to_le_bytes());
        union[54..56].copy_from_slice(&self.remote_port.to_le_bytes());
        union[56] = self.protocol;
        union
    }
}

fn address(layer: Layer, event: Event, flags: u32, union: [u8; 64]) -> Address {
    let bits = layer as u32 | u32::from(u8::from(event)) << 8 | flags;
    Address { raw: RawAddress { timestamp: 1234, bits, reserved2: 0, union } }
}

#[test]
fn raw_address_matches_the_c_layout() {
    assert_eq!(size_of::<RawAddress>(), 80);
    assert_eq!(align_of::<RawAddress>(), 8);
    assert_eq!(offset_of!(RawAddress, timestamp), 0);
    assert_eq!(offset_of!(RawAddress, bits), 8);
    assert_eq!(offset_of!(RawAddress, reserved2), 12);
    // The DLL itself checks offsetof(WINDIVERT_ADDRESS, Reserved3) == 16 and
    // offsetof(WINDIVERT_DATA_FLOW, Protocol) == 56.
    assert_eq!(offset_of!(RawAddress, union), 16);
    assert_eq!(socket_offsets::PROTOCOL, 56);
}

#[test]
fn each_flag_reads_its_own_bit() {
    type Getter = fn(&Address) -> bool;
    let getters: [(u32, Getter); 8] = [
        (SNIFFED, Address::sniffed),
        (OUTBOUND, Address::outbound),
        (LOOPBACK, Address::loopback),
        (IMPOSTOR, Address::impostor),
        (IPV6, Address::ipv6),
        (IP_CHECKSUM, Address::ip_checksum),
        (TCP_CHECKSUM, Address::tcp_checksum),
        (UDP_CHECKSUM, Address::udp_checksum),
    ];
    for (bit, _) in getters {
        let addr = Address { raw: RawAddress { bits: bit, ..Address::default().raw } };
        for (other, getter) in getters {
            assert_eq!(getter(&addr), bit == other, "bit {bit:#x} vs getter for {other:#x}");
        }
        assert_eq!(addr.layer(), 0);
        assert_eq!(addr.event(), Event::NetworkPacket);
    }
}

#[test]
fn layer_and_event_occupy_the_low_bytes() {
    let addr = address(Layer::Socket, Event::SocketConnect, OUTBOUND, [0; 64]);
    assert_eq!(addr.raw.bits, 0x0002_0403);
    assert_eq!(addr.layer(), Layer::Socket as u8);
    assert_eq!(addr.event(), Event::SocketConnect);
    assert!(addr.outbound());
    assert_eq!(addr.timestamp(), 1234);
}

#[test]
fn setters_touch_only_their_bits() {
    let mut addr = Address { raw: RawAddress { bits: u32::MAX, ..Address::default().raw } };
    addr.set_layer(Layer::Network);
    assert_eq!(addr.raw.bits, 0xffff_ff00);
    addr.set_event(Event::FlowDeleted);
    assert_eq!(addr.raw.bits, 0xffff_0200);
    addr.set_outbound(false);
    addr.set_impostor(false);
    addr.set_loopback(false);
    addr.set_ipv6(false);
    assert_eq!(addr.raw.bits, 0xffff_0200 & !(OUTBOUND | IMPOSTOR | LOOPBACK | IPV6));
    // Reserved1 (bits 24..32) is never touched.
    assert_eq!(addr.raw.bits >> 24, 0xff);

    let mut addr = Address::default();
    addr.set_outbound(true);
    addr.set_impostor(true);
    addr.set_checksums_valid();
    assert_eq!(addr.raw.bits, OUTBOUND | IMPOSTOR | IP_CHECKSUM | TCP_CHECKSUM | UDP_CHECKSUM);
    assert!(addr.ip_checksum() && addr.tcp_checksum() && addr.udp_checksum());
}

#[test]
fn event_codes_round_trip() {
    let named = [
        Event::NetworkPacket,
        Event::FlowEstablished,
        Event::FlowDeleted,
        Event::SocketBind,
        Event::SocketConnect,
        Event::SocketListen,
        Event::SocketAccept,
        Event::SocketClose,
        Event::ReflectOpen,
        Event::ReflectClose,
    ];
    for (code, event) in named.into_iter().enumerate() {
        assert_eq!(Event::from(code as u8), event);
    }
    for code in 0..=u8::MAX {
        let event = Event::from(code);
        assert_eq!(u8::from(event), code);
        assert_eq!(matches!(event, Event::Unknown(_)), code > 9);
    }
}

#[test]
fn network_data_is_read_and_written() {
    let mut union = [0u8; 64];
    union[0..4].copy_from_slice(&7u32.to_le_bytes());
    union[4..8].copy_from_slice(&3u32.to_le_bytes());
    let addr = address(Layer::Network, Event::NetworkPacket, 0, union);
    assert_eq!(addr.network(), (7, 3));
    assert_eq!(addr.socket(), None);

    let mut built = Address::default();
    built.set_network(7, 3);
    assert_eq!(built.raw.union, union);
}

#[test]
fn decodes_ipv4_socket_events_from_driver_bytes() {
    let driver = DriverSocket {
        endpoint: 0x1122_3344_5566_7788,
        parent: 0x99,
        pid: 4321,
        local: DriverSocket::ipv4([192, 168, 1, 10]),
        remote: DriverSocket::ipv4([93, 184, 216, 34]),
        local_port: 51000,
        remote_port: 443,
        protocol: 6,
    };
    let addr = address(Layer::Socket, Event::SocketConnect, OUTBOUND, driver.union());
    let data = addr.socket().expect("socket layer data");
    assert_eq!(data.endpoint_id, 0x1122_3344_5566_7788);
    assert_eq!(data.parent_endpoint_id, 0x99);
    assert_eq!(data.process_id, 4321);
    assert_eq!(data.local_addr, IpAddr::from([192, 168, 1, 10]));
    assert_eq!(data.remote_addr, IpAddr::from([93, 184, 216, 34]));
    assert_eq!(data.local_port, 51000);
    assert_eq!(data.remote_port, 443);
    assert_eq!(data.protocol, 6);
}

#[test]
fn decodes_ipv6_flow_events_from_driver_bytes() {
    let local: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let remote: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let driver = DriverSocket {
        endpoint: 1,
        parent: 2,
        pid: 3,
        local: DriverSocket::ipv6(local.octets()),
        remote: DriverSocket::ipv6(remote.octets()),
        local_port: 50000,
        remote_port: 853,
        protocol: 17,
    };
    let addr = address(Layer::Flow, Event::FlowEstablished, IPV6, driver.union());
    let data = addr.socket().expect("flow layer data");
    assert_eq!(data.local_addr, IpAddr::V6(local));
    assert_eq!(data.remote_addr, IpAddr::V6(remote));
    assert_eq!((data.local_port, data.remote_port, data.protocol), (50000, 853, 17));
}

#[test]
fn unbound_ipv4_addresses_decode_as_unspecified() {
    // BIND events zero the remote address entirely (no ::ffff: prefix).
    let driver = DriverSocket {
        endpoint: 1,
        parent: 0,
        pid: 3,
        local: DriverSocket::ipv4([0, 0, 0, 0]),
        remote: [0; 16],
        local_port: 5353,
        remote_port: 0,
        protocol: 17,
    };
    let data = address(Layer::Socket, Event::SocketBind, 0, driver.union()).socket().unwrap();
    assert_eq!(data.local_addr, IpAddr::from([0, 0, 0, 0]));
    assert_eq!(data.remote_addr, IpAddr::from([0, 0, 0, 0]));
}

#[test]
fn set_socket_writes_what_the_driver_writes() {
    let v4 = SocketData {
        endpoint_id: 0x1122_3344_5566_7788,
        parent_endpoint_id: 0x99,
        process_id: 4321,
        local_addr: IpAddr::from([192, 168, 1, 10]),
        remote_addr: IpAddr::from([93, 184, 216, 34]),
        local_port: 51000,
        remote_port: 443,
        protocol: 6,
    };
    let mut addr = Address::default();
    addr.set_layer(Layer::Socket);
    addr.set_event(Event::SocketConnect);
    addr.set_socket(&v4);
    let driver = DriverSocket {
        endpoint: v4.endpoint_id,
        parent: v4.parent_endpoint_id,
        pid: v4.process_id,
        local: DriverSocket::ipv4([192, 168, 1, 10]),
        remote: DriverSocket::ipv4([93, 184, 216, 34]),
        local_port: v4.local_port,
        remote_port: v4.remote_port,
        protocol: v4.protocol,
    };
    assert_eq!(addr.raw.union, driver.union());
    assert!(!addr.ipv6());
    assert_eq!(addr.socket(), Some(v4));

    let local: Ipv6Addr = "fe80::1:2:3:4".parse().unwrap();
    let v6 = SocketData { local_addr: local.into(), remote_addr: Ipv6Addr::LOCALHOST.into(), ..v4 };
    addr.set_socket(&v6);
    assert!(addr.ipv6());
    assert_eq!(&addr.raw.union[20..36], &DriverSocket::ipv6(local.octets()));
    assert_eq!(addr.socket(), Some(v6));
}

#[test]
fn only_flow_and_socket_layers_have_socket_data() {
    for layer in [Layer::Network, Layer::NetworkForward, Layer::Reflect] {
        assert_eq!(address(layer, Event::NetworkPacket, 0, [1; 64]).socket(), None);
    }
    for layer in [Layer::Flow, Layer::Socket] {
        assert!(address(layer, Event::NetworkPacket, 0, [0; 64]).socket().is_some());
    }
}

#[test]
fn debug_shows_the_decoded_fields() {
    let text = format!("{:?}", address(Layer::Network, Event::NetworkPacket, OUTBOUND, [0; 64]));
    assert!(text.contains("outbound: true") && text.contains("NetworkPacket"), "{text}");
}

#[test]
fn open_flags_combine() {
    let flags = OpenFlags::SNIFF | OpenFlags::RECV_ONLY;
    assert_eq!(flags, OpenFlags(0x5));
    assert!(flags.contains(OpenFlags::SNIFF));
    assert!(!flags.contains(OpenFlags::SNIFF | OpenFlags::DROP));
    assert!(flags.contains(OpenFlags::NONE));
    assert_eq!(flag_names(flags), "SNIFF | RECV_ONLY");
    assert_eq!(flag_names(OpenFlags::NONE), "NONE");
}

fn open_rejection(layer: Layer, priority: i16, flags: OpenFlags) -> String {
    match validate_open(layer, priority, flags) {
        Err(Error::Open { code: 87, hint }) => hint,
        other => panic!("expected an invalid-parameter error, got {other:?}"),
    }
}

#[test]
fn open_validation_accepts_what_the_driver_accepts() {
    let ok = [
        (Layer::Network, 0, OpenFlags::NONE),
        (Layer::Network, PRIORITY_HIGHEST, OpenFlags::SNIFF | OpenFlags::RECV_ONLY),
        (Layer::NetworkForward, PRIORITY_LOWEST, OpenFlags::DROP | OpenFlags::FRAGMENTS),
        (Layer::Network, 0, OpenFlags::SEND_ONLY | OpenFlags::NO_INSTALL),
        (Layer::Flow, 0, OpenFlags::SNIFF | OpenFlags::RECV_ONLY),
        (Layer::Socket, 0, OpenFlags::RECV_ONLY),
        (Layer::Socket, 0, OpenFlags::SNIFF | OpenFlags::RECV_ONLY),
        (Layer::Reflect, 0, OpenFlags::SNIFF | OpenFlags::RECV_ONLY | OpenFlags::NO_INSTALL),
    ];
    for (layer, priority, flags) in ok {
        validate_open(layer, priority, flags).unwrap_or_else(|err| panic!("{layer:?} {flags:?}: {err}"));
    }
}

#[test]
fn open_validation_rejects_what_the_driver_rejects() {
    assert!(open_rejection(Layer::Network, 30001, OpenFlags::NONE).contains("priority"));
    assert!(open_rejection(Layer::Network, -30001, OpenFlags::NONE).contains("priority"));
    assert!(open_rejection(Layer::Network, 0, OpenFlags(0x40)).contains("0x40"));
    assert!(open_rejection(Layer::Network, 0, OpenFlags::SNIFF | OpenFlags::DROP).contains("SNIFF and DROP"));
    assert!(open_rejection(Layer::Network, 0, OpenFlags::RECV_ONLY | OpenFlags::SEND_ONLY).contains("RECV_ONLY and"));
    assert!(open_rejection(Layer::Flow, 0, OpenFlags::SNIFF).contains("Flow layer requires SNIFF | RECV_ONLY"));
    assert!(open_rejection(Layer::Reflect, 0, OpenFlags::RECV_ONLY).contains("SNIFF | RECV_ONLY"));
    assert!(open_rejection(Layer::Socket, 0, OpenFlags::SNIFF).contains("Socket layer requires RECV_ONLY"));
}

#[test]
fn filters_with_nul_bytes_are_rejected_before_ffi() {
    match filter_cstring("tcp and \0udp") {
        Err(Error::Filter { pos, message }) => {
            assert_eq!(pos, 8);
            assert!(message.contains("NUL"));
        }
        other => panic!("expected a filter error, got {other:?}"),
    }
    assert_eq!(filter_cstring("tcp.DstPort == 443").unwrap().as_bytes(), b"tcp.DstPort == 443");
}

#[test]
fn open_hints_cover_the_documented_codes() {
    let expectations = [
        (2, "fastdpi driver install"),
        (5, "administrator"),
        (87, "filter"),
        (577, "signature"),
        (654, "unloading"),
        (1060, "not installed"),
        (1275, "blocked"),
        (1753, "Base Filtering Engine"),
    ];
    for (code, needle) in expectations {
        let hint = Error::open_hint(code);
        assert!(hint.contains(needle), "{code}: {hint}");
        assert!(!hint.starts_with("unexpected"), "{code}: {hint}");
    }
    assert!(Error::open_hint(12345).starts_with("unexpected error"));
    let err = Error::Open { code: 5, hint: Error::open_hint(5) };
    assert_eq!(err.to_string(), "WinDivertOpen failed (code 5): administrator privileges are required");
}

#[test]
fn search_order_is_env_exe_driver_extra_without_duplicates() {
    let exe = PathBuf::from(r"C:\fastdpi");
    let extra = PathBuf::from(r"C:\ProgramData\fastdpi\driver");
    assert_eq!(
        search_order(Some(PathBuf::from(r"D:\wd")), Some(exe.clone()), Some(&extra)),
        [PathBuf::from(r"D:\wd"), exe.clone(), exe.join("driver"), extra.clone()]
    );
    assert_eq!(search_order(None, Some(exe.clone()), Some(&exe)), [exe.clone(), exe.join("driver")]);
    assert_eq!(search_order(None, None, Some(&extra)), [extra]);
    assert!(search_order(None, None, None).is_empty());
}

/// `FASTDPI_WINDIVERT_DIR` comes from the user's environment (an elevated
/// program gets it from HKCU), which any program of the user can set: it
/// never decides where an elevated process, or one preparing the elevated
/// engine, looks for the driver.
#[test]
fn the_driver_folder_variable_is_ignored_with_administrator_rights() {
    let set = || Some(std::ffi::OsString::from(r"\\attacker.invalid\share\driver"));
    assert_eq!(dir_from_env(set(), driver::Trust::Protected, false), None);
    assert_eq!(dir_from_env(set(), driver::Trust::Verified, true), None);
    assert_eq!(dir_from_env(set(), driver::Trust::Protected, true), None);
    assert_eq!(
        dir_from_env(set(), driver::Trust::Verified, false),
        Some(PathBuf::from(r"\\attacker.invalid\share\driver"))
    );
    assert_eq!(dir_from_env(Some("".into()), driver::Trust::Verified, false), None);
    assert_eq!(dir_from_env(None, driver::Trust::Verified, false), None);
    // What the engine searches has no folder from the variable.
    let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    assert_eq!(WinDivert::search_dirs_for(None, driver::Trust::Protected), [exe_dir.clone(), exe_dir.join("driver")]);
}

#[test]
fn search_dirs_include_the_executable_directory() {
    let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let dirs = WinDivert::search_dirs(None);
    assert!(dirs.contains(&exe_dir));
    assert!(dirs.contains(&exe_dir.join("driver")));
}

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("fastdpi-windivert-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn loading_from_a_directory_without_the_dll_fails_cleanly() {
    let dir = TempDir::new("empty");
    match WinDivert::load_from(&dir.0) {
        Err(Error::LibraryNotFound { searched }) if cfg!(windows) => assert_eq!(searched, dir.0.display().to_string()),
        // With administrator rights (CI) a folder other accounts can change
        // is refused before anything in it is looked at.
        Err(Error::Untrusted { .. }) if cfg!(windows) && fastdpi_sys::admin::is_elevated() => {}
        Err(Error::Unsupported) if !cfg!(windows) => {}
        other => panic!("unexpected result: {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn files_that_differ_from_the_pinned_release_are_never_loaded() {
    let dir = TempDir::new("garbage");
    // Not even a PE image: loading it would fail, but it must not get that
    // far.
    std::fs::write(dir.0.join(driver::DLL_NAME), b"this is not a PE image").unwrap();
    std::fs::write(dir.0.join(driver::SYS_NAME), b"nor is this a driver").unwrap();
    match WinDivert::load_from(&dir.0) {
        Err(Error::Untrusted { dir: reported, reason }) => {
            assert_eq!(reported, dir.0.display().to_string());
            // Elevated runs reject the user-writable temp folder first.
            assert!(reason.contains(driver::DLL_NAME) || reason.contains("administrators"), "{reason}");
        }
        other => panic!("expected an untrusted error, got {other:?}"),
    }

    match WinDivert::load_with(Some(&dir.0), driver::Trust::Verified) {
        Err(Error::LibraryNotFound { searched }) => {
            let entry = format!("{} ({} is not the pinned", dir.0.display(), driver::DLL_NAME);
            assert!(searched.contains(&entry), "{searched}");
        }
        // A machine with the real files next to the test binary or in the
        // usual places loads those instead.
        Ok(loaded) => assert_ne!(loaded.path().parent(), Some(dir.0.as_path())),
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn errors_explain_the_refusal() {
    let err = Error::Untrusted { dir: r"C:\x".into(), reason: "WinDivert.dll is not the pinned release".into() };
    assert_eq!(err.to_string(), r"refusing to load WinDivert from C:\x: WinDivert.dll is not the pinned release");
    let err = Error::LibraryNotFound { searched: r"C:\x (WinDivert.dll or WinDivert64.sys is missing)".into() };
    assert!(err.to_string().contains("fastdpi driver install"), "{err}");
}

#[test]
fn handles_are_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Handle>();
    assert_send_sync::<WinDivert>();
    assert_send_sync::<Arc<WinDivert>>();
    assert_send_sync::<Address>();
}

/// Loads the real DLL from the usual places or `$FASTDPI_WINDIVERT_DIR`,
/// passed explicitly: an elevated process ignores the variable.
#[cfg(windows)]
fn real_dll() -> Arc<WinDivert> {
    let dir = std::env::var_os(DIR_ENV).filter(|dir| !dir.is_empty()).map(PathBuf::from);
    WinDivert::load(dir.as_deref()).expect("set FASTDPI_WINDIVERT_DIR to a directory with the WinDivert 2.2 files")
}

#[cfg(windows)]
#[test]
#[ignore = "needs WinDivert.dll (set FASTDPI_WINDIVERT_DIR)"]
fn real_dll_compiles_filters() {
    let wd = real_dll();
    wd.check_filter("outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0", Layer::Network).unwrap();
    wd.check_filter("event == CONNECT and processId == 4", Layer::Socket).unwrap();
    match wd.check_filter("tcp.DstPort == ", Layer::Network) {
        Err(Error::Filter { pos, message }) => assert!(pos > 0 && !message.is_empty(), "{pos} {message}"),
        other => panic!("expected a filter error, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
#[ignore = "requires Administrator and the driver files; loads the WinDivert kernel driver"]
fn real_handle_opens_receives_and_shuts_down() {
    let wd = real_dll();
    // Sniffing loopback ICMP keeps the test from interfering with traffic.
    let handle = Arc::new(wd.open("icmp and loopback", Layer::Network, 0, OpenFlags::SNIFF).unwrap());
    assert_eq!(handle.get_param(Param::VersionMajor).unwrap(), 2);
    handle.set_param(Param::QueueLength, 1024).unwrap();
    assert_eq!(handle.get_param(Param::QueueLength).unwrap(), 1024);

    let receiver = {
        let handle = handle.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_PACKET];
            handle.recv(&mut buf).map(|_| ())
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    handle.shutdown(ShutdownHow::Both).unwrap();
    assert!(matches!(receiver.join().unwrap(), Err(Error::Shutdown) | Ok(())));
    handle.close().unwrap();
    handle.close().unwrap();
    assert!(matches!(handle.recv(&mut [0u8; 64]), Err(Error::Shutdown)));

    match wd.open("tcp.DstPort == ", Layer::Network, 0, OpenFlags::SNIFF) {
        Err(Error::Filter { .. }) => {}
        other => panic!("expected a filter error, got {other:?}"),
    }
}
