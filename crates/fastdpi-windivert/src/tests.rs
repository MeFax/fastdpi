//! Unit tests: ABI layout, address decoding, error hints, batching helpers
//! and (on Windows) the handle life cycle against an in-process test double
//! of the WinDivert DLL.

use super::*;
use std::mem::offset_of;

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn handle_and_library_are_send_sync() {
    assert_send_sync::<Handle>();
    assert_send_sync::<WinDivert>();
    assert_send_sync::<Arc<WinDivert>>();
    assert_send_sync::<Address>();
}

#[test]
fn raw_address_layout_matches_windivert_h() {
    assert_eq!(size_of::<RawAddress>(), 80);
    assert_eq!(align_of::<RawAddress>(), 8);
    assert_eq!(offset_of!(RawAddress, timestamp), 0);
    assert_eq!(offset_of!(RawAddress, bits), 8);
    assert_eq!(offset_of!(RawAddress, reserved2), 12);
    assert_eq!(offset_of!(RawAddress, union), 16);
    assert_eq!(size_of::<Address>(), 80);
    assert_eq!(align_of::<Address>(), 8);
    // FLOW/SOCKET data ends at Protocol (offset 56) and fits the union.
    const { assert!(off::PROTOCOL < 64 && off::REFLECT_PRIORITY + 2 <= 64) };
}

#[test]
fn default_address_is_zeroed() {
    let a = Address::default();
    assert_eq!(a.timestamp(), 0);
    assert_eq!(a.layer(), 0);
    assert_eq!(a.event(), Event::NetworkPacket);
    assert_eq!(a.network(), (0, 0));
    assert!(!a.outbound() && !a.loopback() && !a.impostor() && !a.ipv6() && !a.sniffed());
}

type Getter = fn(&Address) -> bool;

const FLAG_BITS: [(u32, Getter); 8] = [
    (16, Address::sniffed),
    (17, Address::outbound),
    (18, Address::loopback),
    (19, Address::impostor),
    (20, Address::ipv6),
    (21, Address::ip_checksum),
    (22, Address::tcp_checksum),
    (23, Address::udp_checksum),
];

#[test]
fn bit_accessors_read_exactly_their_bit() {
    for (bit, _) in FLAG_BITS {
        let mut a = Address::default();
        a.raw.bits = 1 << bit;
        for (other, getter) in FLAG_BITS {
            assert_eq!(
                getter(&a),
                other == bit,
                "bit {bit} vs accessor for {other}"
            );
        }
        assert_eq!(a.layer(), 0);
        assert_eq!(a.event(), Event::NetworkPacket);
    }
    let mut a = Address::default();
    a.raw.bits = u32::MAX;
    assert!(FLAG_BITS.iter().all(|(_, g)| g(&a)));
    assert_eq!(a.layer(), 0xff);
    assert_eq!(a.event(), Event::Unknown(0xff));
}

#[test]
fn setters_touch_only_their_bit() {
    type Setter = fn(&mut Address, bool);
    let setters: [(u32, Setter); 7] = [
        (17, Address::set_outbound),
        (18, Address::set_loopback),
        (19, Address::set_impostor),
        (20, Address::set_ipv6),
        (21, Address::set_ip_checksum),
        (22, Address::set_tcp_checksum),
        (23, Address::set_udp_checksum),
    ];
    for (bit, set) in setters {
        let base = 0xA5A5_0003u32 & !(1 << bit);
        let mut a = Address::default();
        a.raw.bits = base;
        set(&mut a, true);
        assert_eq!(a.raw.bits, base | (1 << bit), "set bit {bit}");
        set(&mut a, true);
        assert_eq!(a.raw.bits, base | (1 << bit), "set bit {bit} twice");
        set(&mut a, false);
        assert_eq!(a.raw.bits, base, "clear bit {bit}");
    }

    let mut a = Address::default();
    a.raw.bits = 0x0000_0402; // layer 2, event 4
    a.set_checksums_valid();
    assert!(a.ip_checksum() && a.tcp_checksum() && a.udp_checksum());
    assert_eq!(a.raw.bits, 0x0000_0402 | 0b111 << 21);
    assert_eq!(a.layer(), 2);
    assert_eq!(a.event(), Event::SocketConnect);
}

#[test]
fn event_decoding_uses_bits_8_to_16() {
    let expected = [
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
    for (raw, want) in expected.iter().enumerate() {
        let mut a = Address::default();
        // Surround the event byte with set bits to catch shift/mask errors.
        a.raw.bits = 0xffff_00ff | ((raw as u32) << 8);
        assert_eq!(a.event(), *want);
        assert_eq!(a.layer(), 0xff);
    }
    for raw in [10u8, 11, 0x7f, 0x80, 0xff] {
        let mut a = Address::default();
        a.raw.bits = u32::from(raw) << 8;
        assert_eq!(a.event(), Event::Unknown(raw));
    }
    for raw in 0..=u8::MAX {
        assert_eq!(Event::from_raw(raw).as_raw(), raw);
    }
}

#[test]
fn layer_round_trip_and_required_flags() {
    for layer in [
        Layer::Network,
        Layer::NetworkForward,
        Layer::Flow,
        Layer::Socket,
        Layer::Reflect,
    ] {
        assert_eq!(Layer::from_raw(layer as u32), Some(layer));
    }
    assert_eq!(Layer::from_raw(5), None);
    assert_eq!(
        Layer::Flow.required_flags(),
        OpenFlags::SNIFF | OpenFlags::RECV_ONLY
    );
    assert_eq!(
        Layer::Reflect.required_flags(),
        OpenFlags::SNIFF | OpenFlags::RECV_ONLY
    );
    assert_eq!(Layer::Socket.required_flags(), OpenFlags::RECV_ONLY);
    assert_eq!(Layer::Network.required_flags(), OpenFlags::NONE);
    assert!(Layer::Network.captures_data() && Layer::Reflect.captures_data());
    assert!(!Layer::Flow.captures_data() && !Layer::Socket.captures_data());
}

#[test]
fn open_flags_helpers() {
    let f = OpenFlags::SNIFF | OpenFlags::RECV_ONLY;
    assert_eq!(f.0, 0x5);
    assert!(
        f.contains(OpenFlags::SNIFF) && f.contains(OpenFlags::NONE) && !f.contains(OpenFlags::DROP)
    );
    assert_eq!(OpenFlags::SNIFF.union(OpenFlags::FRAGMENTS).0, 0x21);
    let mut g = OpenFlags::NONE;
    g |= OpenFlags::NO_INSTALL;
    assert_eq!(g, OpenFlags::NO_INSTALL);
    assert_eq!(OpenFlags::NONE.to_string(), "NONE");
    assert_eq!(f.to_string(), "SNIFF | RECV_ONLY");
    assert_eq!(OpenFlags(0x1 | 0x100).to_string(), "SNIFF | 0x100");
    assert_eq!(OpenFlags(0x400).to_string(), "0x400");
}

#[test]
fn network_data_round_trip() {
    let mut a = Address::default();
    a.raw.union[..8].copy_from_slice(&[0x0c, 0, 0, 0, 0x01, 0x02, 0, 0]);
    assert_eq!(a.network(), (12, 0x0201));
    a.set_network(7, 0xdead_beef);
    assert_eq!(a.network(), (7, 0xdead_beef));
    assert_eq!(&a.raw.union[..8], &[7, 0, 0, 0, 0xef, 0xbe, 0xad, 0xde]);
    assert!(a.raw.union[8..].iter().all(|&b| b == 0));
}

/// Builds FLOW/SOCKET address data exactly like sys/windivert.c does.
struct SocketBytes {
    endpoint: u64,
    parent: u64,
    pid: u32,
    local: [u8; 16],
    remote: [u8; 16],
    lport: u16,
    rport: u16,
    proto: u8,
}

impl SocketBytes {
    /// `windivert_get_ipv4_addr`: addr[0] = host-order IPv4, addr[1] = 0xFFFF.
    fn v4(ip: [u8; 4]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&u32::from_be_bytes(ip).to_le_bytes());
        out[4..8].copy_from_slice(&0x0000_FFFFu32.to_le_bytes());
        out
    }

    /// `windivert_get_ipv6_addr`: addr8[15 - i] = network_bytes[i].
    fn v6(ip: Ipv6Addr) -> [u8; 16] {
        let mut out = ip.octets();
        out.reverse();
        out
    }

    fn address(&self, layer: Layer, event: Event, ipv6: bool) -> Address {
        let mut a = Address::default();
        a.raw.bits =
            layer as u32 | (u32::from(event.as_raw()) << 8) | (u32::from(ipv6) << 20) | (1 << 17);
        let u = &mut a.raw.union;
        u[0..8].copy_from_slice(&self.endpoint.to_le_bytes());
        u[8..16].copy_from_slice(&self.parent.to_le_bytes());
        u[16..20].copy_from_slice(&self.pid.to_le_bytes());
        u[20..36].copy_from_slice(&self.local);
        u[36..52].copy_from_slice(&self.remote);
        u[52..54].copy_from_slice(&self.lport.to_le_bytes());
        u[54..56].copy_from_slice(&self.rport.to_le_bytes());
        u[56] = self.proto;
        // Trailing padding garbage must be ignored.
        u[57..64].fill(0xcc);
        a
    }
}

#[test]
fn socket_data_ipv4() {
    let bytes = SocketBytes {
        endpoint: 0x1122_3344_5566_7788,
        parent: 0x99,
        pid: 4242,
        local: SocketBytes::v4([192, 168, 1, 10]),
        remote: SocketBytes::v4([1, 1, 1, 1]),
        lport: 50_000,
        rport: 443,
        proto: 6,
    };
    let a = bytes.address(Layer::Socket, Event::SocketConnect, false);
    // Raw bytes as they appear in memory: 0a 01 a8 c0 ff ff 00 00 ...
    assert_eq!(&a.raw.union[20..28], &[10, 1, 168, 192, 0xff, 0xff, 0, 0]);
    assert_eq!(a.event(), Event::SocketConnect);
    let s = a.socket().expect("socket layer");
    assert_eq!(
        s,
        SocketData {
            endpoint_id: 0x1122_3344_5566_7788,
            parent_endpoint_id: 0x99,
            process_id: 4242,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            local_port: 50_000,
            remote_port: 443,
            protocol: 6,
        }
    );
    // Bind events carry a zero remote address.
    let bind = SocketBytes {
        remote: [0; 16],
        rport: 0,
        ..bytes
    };
    let s = bind
        .address(Layer::Socket, Event::SocketBind, false)
        .socket()
        .unwrap();
    assert_eq!(s.remote_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(s.remote_port, 0);
}

#[test]
fn socket_data_ipv6() {
    let local: Ipv6Addr = "2001:db8:85a3::8a2e:370:7334".parse().unwrap();
    let remote: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let bytes = SocketBytes {
        endpoint: 1,
        parent: 2,
        pid: 7,
        local: SocketBytes::v6(local),
        remote: SocketBytes::v6(remote),
        lport: 61_000,
        rport: 443,
        proto: 17,
    };
    let a = bytes.address(Layer::Flow, Event::FlowEstablished, true);
    // Least significant byte first: the last network-order byte (0x34).
    assert_eq!(a.raw.union[20], 0x34);
    assert_eq!(a.raw.union[35], 0x20);
    let s = a.socket().expect("flow layer");
    assert_eq!(s.local_addr, IpAddr::V6(local));
    assert_eq!(s.remote_addr, IpAddr::V6(remote));
    assert_eq!(
        (s.local_port, s.remote_port, s.protocol, s.process_id),
        (61_000, 443, 17, 7)
    );
    assert_eq!((s.endpoint_id, s.parent_endpoint_id), (1, 2));
}

#[test]
fn socket_data_only_for_flow_and_socket_layers() {
    let bytes = SocketBytes {
        endpoint: 1,
        parent: 0,
        pid: 1,
        local: SocketBytes::v4([10, 0, 0, 1]),
        remote: SocketBytes::v4([10, 0, 0, 2]),
        lport: 1,
        rport: 2,
        proto: 6,
    };
    assert!(
        bytes
            .address(Layer::Network, Event::NetworkPacket, false)
            .socket()
            .is_none()
    );
    assert!(
        bytes
            .address(Layer::NetworkForward, Event::NetworkPacket, false)
            .socket()
            .is_none()
    );
    assert!(
        bytes
            .address(Layer::Reflect, Event::ReflectOpen, false)
            .socket()
            .is_none()
    );
    assert!(
        bytes
            .address(Layer::Flow, Event::FlowDeleted, false)
            .socket()
            .is_some()
    );
    let mut unknown = bytes.address(Layer::Socket, Event::SocketClose, false);
    unknown.raw.bits = (unknown.raw.bits & !0xff) | 9;
    assert!(unknown.socket().is_none());
}

#[test]
fn reflect_data_decoding() {
    let mut a = Address::default();
    a.raw.bits = Layer::Reflect as u32 | (u32::from(Event::ReflectOpen.as_raw()) << 8);
    let u = &mut a.raw.union;
    u[0..8].copy_from_slice(&123_456_789i64.to_le_bytes());
    u[8..12].copy_from_slice(&999u32.to_le_bytes());
    u[12..16].copy_from_slice(&(Layer::Socket as u32).to_le_bytes());
    u[16..24].copy_from_slice(&(OpenFlags::RECV_ONLY.0).to_le_bytes());
    u[24..26].copy_from_slice(&(-1234i16).to_le_bytes());
    let r = a.reflect().expect("reflect layer");
    assert_eq!(
        r,
        ReflectData {
            timestamp: 123_456_789,
            process_id: 999,
            layer: Some(Layer::Socket),
            flags: OpenFlags::RECV_ONLY,
            priority: -1234,
        }
    );
    assert!(a.socket().is_none());
    assert!(Address::default().reflect().is_none());
}

#[test]
fn open_hint_covers_documented_codes() {
    let cases: [(u32, &str); 12] = [
        (2, "driver install"),
        (3, "driver install"),
        (5, "Administrator"),
        (87, "filter"),
        (577, "signature"),
        (654, "reboot"),
        (1058, "disabled"),
        (1060, "NO_INSTALL"),
        (1072, "deletion"),
        (1275, "anti-cheat"),
        (1753, "BFE"),
        (0, "unknown"),
    ];
    let mut seen = std::collections::HashSet::new();
    for (code, needle) in cases {
        let hint = Error::open_hint(code);
        assert!(
            hint.contains(needle),
            "hint for {code} lacks {needle:?}: {hint}"
        );
        if code != 3 {
            assert!(seen.insert(hint), "duplicate hint for {code}");
        }
    }
    assert!(Error::open_hint(1275).contains("blocklist"));
    assert!(Error::open_hint(577).contains("Secure Boot"));
    let other = Error::open_hint(31);
    assert!(other.starts_with("unexpected error: "), "{other}");
    assert!(!seen.contains(&other));
}

#[test]
fn error_messages() {
    let open = Error::Open {
        code: 5,
        hint: Error::open_hint(5),
    };
    assert!(
        open.to_string()
            .starts_with("WinDivertOpen failed (code 5): Administrator")
    );
    assert_eq!(
        Error::Filter {
            message: "Unexpected token".into(),
            pos: 4
        }
        .to_string(),
        "invalid filter at position 4: Unexpected token"
    );
    assert_eq!(
        Error::Io {
            op: "WinDivertRecv",
            code: 122
        }
        .to_string(),
        "WinDivertRecv failed (code 122)"
    );
    assert_eq!(
        Error::Symbol("WinDivertOpen").to_string(),
        "WinDivert.dll is missing symbol WinDivertOpen"
    );
    assert!(
        Error::LibraryNotFound {
            searched: "a, b".into()
        }
        .to_string()
        .contains("fastdpi driver install")
    );
}

#[test]
fn filter_with_nul_is_rejected_with_position() {
    match filter_cstring("tcp\0 and udp") {
        Err(Error::Filter { pos, .. }) => assert_eq!(pos, 3),
        other => panic!("unexpected {other:?}"),
    }
    assert!(filter_cstring("tcp and udp").is_ok());
}

#[test]
fn search_dirs_order_and_dedup() {
    let exe_dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let extra = Path::new("C:/fastdpi-extra-dir");
    let dirs = WinDivert::search_dirs(Some(extra));
    let pos = |p: &Path| dirs.iter().position(|d| d == p);
    let exe = pos(&exe_dir).expect("exe dir");
    let driver = pos(&exe_dir.join("driver")).expect("exe dir/driver");
    assert!(exe < driver);
    assert_eq!(dirs.last().map(PathBuf::as_path), Some(extra));
    if let Some(env) = std::env::var_os("FASTDPI_WINDIVERT_DIR").filter(|v| !v.is_empty()) {
        assert_eq!(dirs[0], PathBuf::from(env));
    }
    // `extra` equal to the exe dir is not listed twice.
    let dirs = WinDivert::search_dirs(Some(&exe_dir));
    assert_eq!(dirs.iter().filter(|d| **d == exe_dir).count(), 1);
    assert!(WinDivert::search_dirs(None).len() >= 2);
}

#[test]
fn load_from_missing_dir() {
    let dir = std::env::temp_dir().join(format!("fastdpi-windivert-none-{}", std::process::id()));
    match (WinDivert::load_from(&dir), cfg!(windows)) {
        (Err(Error::LibraryNotFound { searched }), true) => {
            assert!(searched.contains("fastdpi-windivert-none"));
        }
        (Err(Error::Unsupported), false) => {}
        (other, _) => panic!("unexpected {other:?}"),
    }
}

#[test]
fn load_reports_searched_dirs() {
    if std::env::var_os("FASTDPI_WINDIVERT_DIR").is_some() {
        eprintln!("skipping: FASTDPI_WINDIVERT_DIR is set");
        return;
    }
    let extra =
        std::env::temp_dir().join(format!("fastdpi-windivert-empty-{}", std::process::id()));
    match (WinDivert::load(Some(&extra)), cfg!(windows)) {
        (Err(Error::LibraryNotFound { searched }), true) => {
            assert!(searched.contains("fastdpi-windivert-empty"), "{searched}");
            assert!(searched.contains(", "));
        }
        (Err(Error::Unsupported), false) => {}
        // A developer may have the driver next to the test binary.
        (Ok(wd), true) => eprintln!("WinDivert found at {}", wd.path().display()),
        (other, _) => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// split_batch
// ---------------------------------------------------------------------------

fn ipv4_packet(payload: usize, tag: u8) -> Vec<u8> {
    let total = 20 + payload;
    let mut p = vec![tag; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p
}

fn ipv6_packet(payload: usize, tag: u8) -> Vec<u8> {
    let mut p = vec![tag; 40 + payload];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    p
}

#[test]
fn split_batch_splits_mixed_packets() {
    let packets = [
        ipv4_packet(0, 1),
        ipv6_packet(13, 2),
        ipv4_packet(1400, 3),
        ipv6_packet(0, 4),
    ];
    let joined: Vec<u8> = packets.concat();
    let split: Vec<&[u8]> = split_batch(&joined).collect();
    assert_eq!(split.len(), packets.len());
    for (got, want) in split.iter().zip(&packets) {
        assert_eq!(*got, want.as_slice());
    }
}

#[test]
fn split_batch_never_panics_on_garbage() {
    assert_eq!(split_batch(&[]).count(), 0);
    // Truncated IPv4 header claims more than available: remainder yielded once.
    let mut truncated = ipv4_packet(100, 9);
    truncated.truncate(50);
    assert_eq!(
        split_batch(&truncated).collect::<Vec<_>>(),
        vec![truncated.as_slice()]
    );
    // Bad IHL / zero length / unknown version / 1-byte input.
    for bad in [
        vec![0x41u8, 0, 0, 20, 0],
        vec![0x45, 0, 0, 0],
        vec![0x00; 8],
        vec![0x45],
        vec![0x60, 0, 0],
    ] {
        let parts: Vec<&[u8]> = split_batch(&bad).collect();
        assert_eq!(parts, vec![bad.as_slice()]);
    }
    // A valid packet followed by junk.
    let mut data = ipv4_packet(4, 1);
    data.extend_from_slice(&[0xff, 0xee]);
    let parts: Vec<&[u8]> = split_batch(&data).collect();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[1], &[0xff, 0xee]);
    // Exhaustive small inputs.
    for len in 0..64usize {
        for first in [0x45u8, 0x46, 0x4f, 0x60, 0x6f, 0x00, 0xff] {
            let mut buf = vec![0u8; len];
            if let Some(b) = buf.first_mut() {
                *b = first;
            }
            let total: usize = split_batch(&buf).map(<[u8]>::len).sum();
            assert_eq!(total, len);
        }
    }
}

// ---------------------------------------------------------------------------
// Handle life cycle against an in-process WinDivert double (Windows only:
// it relies on SetLastError/GetLastError).
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod mock {
    use crate::*;
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};

    /// State of one fake handle.
    #[derive(Default)]
    pub struct Chan {
        pub layer: u32,
        pub queue: VecDeque<Vec<u8>>,
        pub shutdown_recv: bool,
        pub shutdown_send: bool,
        pub closed: bool,
        pub closes: u32,
        pub waiting: u32,
        pub sent: Vec<Vec<u8>>,
        pub sent_addrs: Vec<usize>,
        pub params: HashMap<u32, u64>,
    }

    pub struct World {
        chans: Mutex<HashMap<usize, Chan>>,
        cv: Condvar,
    }

    pub fn world() -> &'static World {
        static WORLD: OnceLock<World> = OnceLock::new();
        WORLD.get_or_init(|| World {
            chans: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
        })
    }

    fn lock() -> MutexGuard<'static, HashMap<usize, Chan>> {
        world().chans.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` on the fake handle `id` and wakes waiters.
    pub fn with<R>(id: usize, f: impl FnOnce(&mut Chan) -> R) -> R {
        let r = f(lock().get_mut(&id).expect("unknown fake handle"));
        world().cv.notify_all();
        r
    }

    /// Waits until `n` receivers are blocked on `id`.
    pub fn wait_waiting(id: usize, n: u32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while with(id, |c| c.waiting) < n {
            assert!(
                std::time::Instant::now() < deadline,
                "receivers never blocked"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    fn fail(code: u32) -> Bool {
        // SAFETY: SetLastError has no preconditions.
        unsafe { windows_sys::Win32::Foundation::SetLastError(code) };
        0
    }

    /// Blocks until up to `max` items can be popped (at least one) or the
    /// handle reports an error.
    fn pop(handle: RawHandle, max: usize) -> Result<(u32, Vec<Vec<u8>>), u32> {
        let mut chans = lock();
        loop {
            let Some(chan) = chans.get_mut(&handle.addr()) else {
                return Err(ERROR_INVALID_HANDLE);
            };
            if chan.closed {
                return Err(ERROR_OPERATION_ABORTED);
            }
            if !chan.queue.is_empty() {
                let n = max.min(chan.queue.len());
                return Ok((chan.layer, chan.queue.drain(..n).collect()));
            }
            if chan.shutdown_recv {
                return Err(ERROR_NO_DATA);
            }
            chan.waiting += 1;
            chans = world().cv.wait(chans).unwrap_or_else(|e| e.into_inner());
            if let Some(chan) = chans.get_mut(&handle.addr()) {
                chan.waiting -= 1;
            }
        }
    }

    fn address_for(layer: u32) -> RawAddress {
        let mut a = Address::default();
        let event = match layer {
            2 => Event::FlowEstablished,
            3 => Event::SocketConnect,
            _ => Event::NetworkPacket,
        };
        a.raw.bits = layer | (u32::from(event.as_raw()) << 8);
        a.set_outbound(true);
        a.raw
    }

    unsafe extern "C" fn open(
        filter: *const c_char,
        layer: u32,
        _priority: i16,
        flags: u64,
    ) -> RawHandle {
        // SAFETY: the wrapper always passes a NUL-terminated string.
        let filter = unsafe { CStr::from_ptr(filter) }
            .to_str()
            .unwrap_or_default();
        let required = Layer::from_raw(layer).map_or(OpenFlags::NONE, Layer::required_flags);
        let error = match filter {
            "deny" => Some((ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE)),
            "null" => Some((8, ptr::null_mut())),
            f if f.contains("garbage") || !OpenFlags(flags).contains(required) => {
                Some((ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE))
            }
            _ => None,
        };
        if let Some((code, handle)) = error {
            fail(code);
            return handle;
        }
        static NEXT: AtomicUsize = AtomicUsize::new(0x1000);
        let id = NEXT.fetch_add(4, Ordering::Relaxed);
        lock().insert(
            id,
            Chan {
                layer,
                ..Chan::default()
            },
        );
        ptr::without_provenance_mut(id)
    }

    unsafe extern "C" fn recv(
        handle: RawHandle,
        packet: *mut c_void,
        packet_len: u32,
        recv_len: *mut u32,
        addr: *mut RawAddress,
    ) -> Bool {
        let mut addr_len = size_of::<RawAddress>() as u32;
        // SAFETY: forwarded verbatim from the caller.
        unsafe {
            recv_ex(
                handle,
                packet,
                packet_len,
                recv_len,
                0,
                addr,
                &mut addr_len,
                ptr::null_mut(),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe extern "C" fn recv_ex(
        handle: RawHandle,
        packet: *mut c_void,
        packet_len: u32,
        recv_len: *mut u32,
        _flags: u64,
        addr: *mut RawAddress,
        addr_len: *mut u32,
        _overlapped: *mut c_void,
    ) -> Bool {
        // SAFETY: the wrapper passes a valid `addr_len`.
        let slots = unsafe { *addr_len } as usize / size_of::<RawAddress>();
        let (layer, items) = match pop(handle, slots.max(1)) {
            Ok(v) => v,
            Err(code) => return fail(code),
        };
        let event_only = layer == 2 || layer == 3;
        if event_only && (!packet.is_null() || packet_len != 0) {
            return fail(ERROR_INVALID_PARAMETER);
        }
        let mut written = 0usize;
        for (i, item) in items.iter().enumerate() {
            if !event_only {
                if written + item.len() > packet_len as usize {
                    return fail(122);
                }
                // SAFETY: bounds checked against `packet_len` above.
                unsafe {
                    ptr::copy_nonoverlapping(
                        item.as_ptr(),
                        packet.cast::<u8>().add(written),
                        item.len(),
                    )
                };
                written += item.len();
            }
            // SAFETY: `i < slots` and the caller provided `slots` addresses.
            unsafe { addr.add(i).write(address_for(layer)) };
        }
        // SAFETY: valid out-pointers from the wrapper.
        unsafe {
            *recv_len = written as u32;
            *addr_len = (items.len() * size_of::<RawAddress>()) as u32;
        }
        1
    }

    unsafe extern "C" fn send(
        handle: RawHandle,
        packet: *const c_void,
        packet_len: u32,
        send_len: *mut u32,
        addr: *const RawAddress,
    ) -> Bool {
        // SAFETY: forwarded verbatim from the caller.
        unsafe {
            send_ex(
                handle,
                packet,
                packet_len,
                send_len,
                0,
                addr,
                size_of::<RawAddress>() as u32,
                ptr::null_mut(),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe extern "C" fn send_ex(
        handle: RawHandle,
        packet: *const c_void,
        packet_len: u32,
        send_len: *mut u32,
        _flags: u64,
        _addr: *const RawAddress,
        addr_len: u32,
        _overlapped: *mut c_void,
    ) -> Bool {
        let mut chans = lock();
        let Some(chan) = chans.get_mut(&handle.addr()) else {
            return fail(ERROR_INVALID_HANDLE);
        };
        if chan.shutdown_send {
            drop(chans);
            return fail(ERROR_NO_DATA);
        }
        // SAFETY: the wrapper passes `packet_len` readable bytes.
        let data = unsafe { std::slice::from_raw_parts(packet.cast::<u8>(), packet_len as usize) };
        chan.sent.push(data.to_vec());
        chan.sent_addrs
            .push(addr_len as usize / size_of::<RawAddress>());
        // SAFETY: valid out-pointer from the wrapper.
        unsafe { *send_len = packet_len };
        1
    }

    unsafe extern "C" fn shutdown(handle: RawHandle, how: u32) -> Bool {
        let mut chans = lock();
        let Some(chan) = chans.get_mut(&handle.addr()) else {
            return fail(ERROR_INVALID_HANDLE);
        };
        chan.shutdown_recv |= how & 1 != 0;
        chan.shutdown_send |= how & 2 != 0;
        world().cv.notify_all();
        1
    }

    unsafe extern "C" fn close(handle: RawHandle) -> Bool {
        let mut chans = lock();
        let Some(chan) = chans.get_mut(&handle.addr()) else {
            return fail(ERROR_INVALID_HANDLE);
        };
        chan.closes += 1;
        chan.closed = true;
        world().cv.notify_all();
        1
    }

    unsafe extern "C" fn set_param(handle: RawHandle, param: u32, value: u64) -> Bool {
        let mut chans = lock();
        let Some(chan) = chans.get_mut(&handle.addr()) else {
            return fail(ERROR_INVALID_HANDLE);
        };
        if param > Param::QueueSize as u32 {
            drop(chans);
            return fail(ERROR_INVALID_PARAMETER);
        }
        chan.params.insert(param, value);
        1
    }

    unsafe extern "C" fn get_param(handle: RawHandle, param: u32, value: *mut u64) -> Bool {
        let chans = lock();
        let Some(chan) = chans.get(&handle.addr()) else {
            return fail(ERROR_INVALID_HANDLE);
        };
        let v = match param {
            3 => 2,
            4 => 2,
            p => chan.params.get(&p).copied().unwrap_or(4096),
        };
        // SAFETY: valid out-pointer from the wrapper.
        unsafe { *value = v };
        1
    }

    unsafe extern "C" fn compile_filter(
        filter: *const c_char,
        _layer: u32,
        _object: *mut c_char,
        _obj_len: u32,
        error_str: *mut *const c_char,
        error_pos: *mut u32,
    ) -> Bool {
        // SAFETY: the wrapper always passes a NUL-terminated string.
        let filter = unsafe { CStr::from_ptr(filter) }
            .to_str()
            .unwrap_or_default();
        match filter.find("garbage") {
            Some(pos) => {
                // SAFETY: valid out-pointers from the wrapper; the message
                // is a static C string like WinDivert's own.
                unsafe {
                    *error_str = c"Unexpected token".as_ptr();
                    *error_pos = pos as u32;
                }
                0
            }
            None => 1,
        }
    }

    /// A `WinDivert` backed by the double (`batch` controls whether the Ex
    /// entry points are "exported").
    pub fn library(batch: bool) -> Arc<WinDivert> {
        Arc::new(WinDivert {
            api: Api {
                open,
                recv,
                recv_ex: batch.then_some(recv_ex as RecvExFn),
                send,
                send_ex: batch.then_some(send_ex as SendExFn),
                shutdown,
                close,
                set_param,
                get_param,
                compile_filter,
            },
            _lib: None,
            path: PathBuf::from("mock/WinDivert.dll"),
        })
    }

    pub fn id(handle: &Handle) -> usize {
        handle.raw.load(Ordering::SeqCst).addr()
    }
}

#[cfg(windows)]
mod handle_tests {
    use super::mock::{self, library, with};
    use super::{ipv4_packet, ipv6_packet};
    use crate::*;
    use std::sync::Barrier;
    use std::thread;

    fn open_network(wd: &Arc<WinDivert>) -> Handle {
        wd.open("outbound and tcp", Layer::Network, 0, OpenFlags::NONE)
            .expect("open")
    }

    #[test]
    fn recv_and_send_round_trip() {
        let wd = library(true);
        let h = open_network(&wd);
        assert_eq!(h.layer(), Layer::Network);
        assert_eq!(h.flags(), OpenFlags::NONE);
        assert!(!h.is_closed());
        assert!(Arc::ptr_eq(h.library(), &wd));
        let id = mock::id(&h);
        let pkt = ipv4_packet(32, 7);
        with(id, |c| c.queue.push_back(pkt.clone()));
        let mut buf = vec![0u8; MAX_PACKET];
        let (len, addr) = h.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], pkt.as_slice());
        assert!(addr.outbound());
        assert_eq!(addr.event(), Event::NetworkPacket);
        assert_eq!(h.send(&buf[..len], &addr).unwrap(), len);
        assert_eq!(with(id, |c| c.sent.clone()), vec![pkt]);
    }

    #[test]
    fn close_is_idempotent_and_drop_does_not_double_close() {
        let wd = library(true);
        let h = open_network(&wd);
        let id = mock::id(&h);
        h.close().unwrap();
        h.close().unwrap();
        assert!(h.is_closed());
        let mut buf = [0u8; 64];
        assert!(matches!(h.recv(&mut buf), Err(Error::Shutdown)));
        assert!(matches!(
            h.send(&buf, &Address::default()),
            Err(Error::Shutdown)
        ));
        assert!(matches!(
            h.set_param(Param::QueueLength, 64),
            Err(Error::Shutdown)
        ));
        assert!(matches!(
            h.get_param(Param::QueueLength),
            Err(Error::Shutdown)
        ));
        assert!(matches!(
            h.shutdown(ShutdownHow::Both),
            Err(Error::Shutdown)
        ));
        drop(h);
        assert_eq!(with(id, |c| c.closes), 1);
    }

    #[test]
    fn drop_closes_once() {
        let wd = library(false);
        let h = open_network(&wd);
        let id = mock::id(&h);
        drop(h);
        assert_eq!(
            with(id, |c| (c.closes, c.shutdown_recv)),
            (1, false),
            "idle close skips shutdown"
        );
    }

    #[test]
    fn shutdown_drains_queue_then_reports_shutdown() {
        let wd = library(true);
        let h = open_network(&wd);
        let id = mock::id(&h);
        with(id, |c| {
            c.queue.push_back(ipv4_packet(1, 1));
            c.queue.push_back(ipv4_packet(2, 2));
        });
        h.shutdown(ShutdownHow::Recv).unwrap();
        let mut buf = vec![0u8; MAX_PACKET];
        assert_eq!(h.recv(&mut buf).unwrap().0, 21);
        assert_eq!(h.recv(&mut buf).unwrap().0, 22);
        assert!(matches!(h.recv(&mut buf), Err(Error::Shutdown)));
        // Sending still works until the send side is shut down.
        let pkt = ipv4_packet(0, 0);
        assert_eq!(h.send(&pkt, &Address::default()).unwrap(), 20);
        h.shutdown(ShutdownHow::Send).unwrap();
        assert!(matches!(
            h.send(&pkt, &Address::default()),
            Err(Error::Shutdown)
        ));
        assert!(!h.is_closed());
    }

    #[test]
    fn shutdown_unblocks_concurrent_receivers() {
        let wd = library(true);
        let h = Arc::new(open_network(&wd));
        let id = mock::id(&h);
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let h = Arc::clone(&h);
                thread::spawn(move || {
                    let mut buf = vec![0u8; MAX_PACKET];
                    h.recv(&mut buf).map(|(n, _)| n)
                })
            })
            .collect();
        mock::wait_waiting(id, 4);
        h.shutdown(ShutdownHow::Both).unwrap();
        for t in threads {
            assert!(matches!(t.join().unwrap(), Err(Error::Shutdown)));
        }
    }

    #[test]
    fn close_from_another_thread_unblocks_receivers_and_closes_once() {
        let wd = library(true);
        let h = Arc::new(open_network(&wd));
        let id = mock::id(&h);
        let start = Arc::new(Barrier::new(5));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let h = Arc::clone(&h);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    let mut buf = vec![0u8; MAX_PACKET];
                    let mut received = 0;
                    loop {
                        match h.recv(&mut buf) {
                            Ok(_) => received += 1,
                            Err(Error::Shutdown) => return received,
                            Err(other) => panic!("unexpected {other:?}"),
                        }
                    }
                })
            })
            .collect();
        start.wait();
        with(id, |c| c.queue.push_back(ipv6_packet(8, 1)));
        mock::wait_waiting(id, 4);
        let began = std::time::Instant::now();
        h.close().unwrap();
        assert!(
            began.elapsed() < CLOSE_GRACE,
            "close must not wait for the grace period"
        );
        let received: i32 = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(received, 1);
        assert_eq!(with(id, |c| c.closes), 1);
        drop(h);
        assert_eq!(with(id, |c| c.closes), 1);
    }

    #[test]
    fn concurrent_close_calls_close_exactly_once() {
        let wd = library(true);
        let h = Arc::new(open_network(&wd));
        let id = mock::id(&h);
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let h = Arc::clone(&h);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    if i % 2 == 0 {
                        h.close().unwrap();
                    } else {
                        let _ = h.send(&ipv4_packet(0, 0), &Address::default());
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(h.is_closed());
        assert_eq!(with(id, |c| c.closes), 1);
    }

    #[test]
    fn open_errors_are_diagnosed() {
        let wd = library(true);
        match wd.open("deny", Layer::Network, 0, OpenFlags::NONE) {
            Err(Error::Open { code: 5, hint }) => assert!(hint.contains("Administrator")),
            other => panic!("unexpected {other:?}"),
        }
        match wd.open("null", Layer::Network, 0, OpenFlags::NONE) {
            Err(Error::Open { code: 8, hint }) => assert!(hint.starts_with("unexpected error")),
            other => panic!("unexpected {other:?}"),
        }
        match wd.open("tcp and garbage", Layer::Network, 0, OpenFlags::NONE) {
            Err(Error::Filter { message, pos }) => {
                assert_eq!(message, "Unexpected token");
                assert_eq!(pos, 8);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            wd.open("tcp\0", Layer::Network, 0, OpenFlags::NONE),
            Err(Error::Filter { pos: 3, .. })
        ));
        for priority in [
            PRIORITY_HIGHEST + 1,
            PRIORITY_LOWEST - 1,
            i16::MIN,
            i16::MAX,
        ] {
            assert!(matches!(
                wd.open("true", Layer::Network, priority, OpenFlags::NONE),
                Err(Error::Open { code: 87, .. })
            ));
        }
        match wd.open("true", Layer::Flow, 0, OpenFlags::SNIFF) {
            Err(Error::Open { code: 87, hint }) => {
                assert!(hint.contains("requires flags SNIFF | RECV_ONLY"), "{hint}");
                assert!(hint.contains("got SNIFF"), "{hint}");
            }
            other => panic!("unexpected {other:?}"),
        }
        let flow = wd
            .open(
                "true",
                Layer::Flow,
                PRIORITY_LOWEST,
                Layer::Flow.required_flags(),
            )
            .unwrap();
        assert_eq!(flow.layer(), Layer::Flow);
        assert!(format!("{flow:?}").contains("SNIFF | RECV_ONLY"));
    }

    #[test]
    fn check_filter_reports_message_and_position() {
        let wd = library(true);
        wd.check_filter("tcp", Layer::Network).unwrap();
        match wd.check_filter("garbage", Layer::Socket) {
            Err(Error::Filter { message, pos }) => {
                assert_eq!((message.as_str(), pos), ("Unexpected token", 0))
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn event_layers_pass_no_buffer() {
        let wd = library(true);
        let h = wd
            .open("true", Layer::Socket, 0, OpenFlags::RECV_ONLY)
            .unwrap();
        let id = mock::id(&h);
        with(id, |c| c.queue.push_back(Vec::new()));
        // The double fails with ERROR_INVALID_PARAMETER if a buffer is passed.
        let mut buf = [0u8; 256];
        let (len, addr) = h.recv(&mut buf).unwrap();
        assert_eq!(len, 0);
        assert_eq!(addr.layer(), Layer::Socket as u8);
        assert_eq!(addr.event(), Event::SocketConnect);
        assert!(addr.socket().is_some());
    }

    #[test]
    fn small_buffer_is_an_io_error() {
        let wd = library(true);
        let h = open_network(&wd);
        with(mock::id(&h), |c| c.queue.push_back(ipv4_packet(100, 1)));
        let mut small = [0u8; 40];
        assert!(matches!(
            h.recv(&mut small),
            Err(Error::Io {
                op: "WinDivertRecv",
                code: 122
            })
        ));
    }

    #[test]
    fn params_round_trip() {
        let wd = library(true);
        let h = open_network(&wd);
        assert_eq!(h.get_param(Param::VersionMajor).unwrap(), 2);
        h.set_param(Param::QueueLength, 8192).unwrap();
        assert_eq!(h.get_param(Param::QueueLength).unwrap(), 8192);
        assert!(matches!(
            h.set_param(Param::VersionMinor, 1),
            Err(Error::Io {
                op: "WinDivertSetParam",
                code: 87
            })
        ));
    }

    #[test]
    fn recv_batch_with_and_without_recv_ex() {
        let packets = [ipv4_packet(10, 1), ipv6_packet(20, 2), ipv4_packet(30, 3)];
        for batch in [true, false] {
            let wd = library(batch);
            assert_eq!(wd.supports_batch(), batch);
            let h = open_network(&wd);
            let id = mock::id(&h);
            with(id, |c| c.queue.extend(packets.iter().cloned()));
            let mut buf = vec![0u8; 4 * MAX_PACKET];
            let mut addrs = [Address::default(); 8];
            let (bytes, count) = h.recv_batch(&mut buf, &mut addrs).unwrap();
            let expected = if batch { packets.len() } else { 1 };
            assert_eq!(count, expected);
            let got: Vec<&[u8]> = split_batch(&buf[..bytes]).collect();
            assert_eq!(got.len(), expected);
            for (g, want) in got.iter().zip(&packets) {
                assert_eq!(*g, want.as_slice());
            }
            assert!(addrs[..count].iter().all(Address::outbound));
            assert!(matches!(
                h.recv_batch(&mut buf, &mut []),
                Err(Error::Io { code: 87, .. })
            ));
        }
    }

    #[test]
    fn send_batch_with_and_without_send_ex() {
        let packets = [ipv4_packet(5, 1), ipv6_packet(6, 2)];
        let joined = packets.concat();
        let addrs = [Address::default(); 2];
        for batch in [true, false] {
            let wd = library(batch);
            let h = open_network(&wd);
            let id = mock::id(&h);
            assert_eq!(h.send_batch(&joined, &addrs).unwrap(), joined.len());
            let (sent, sent_addrs) = with(id, |c| (c.sent.clone(), c.sent_addrs.clone()));
            if batch {
                assert_eq!(sent, vec![joined.clone()]);
                assert_eq!(sent_addrs, vec![2]);
            } else {
                assert_eq!(sent, packets.to_vec());
                assert_eq!(sent_addrs, vec![1, 1]);
            }
            assert!(matches!(
                h.send_batch(&joined, &[]),
                Err(Error::Io { code: 87, .. })
            ));
            let too_many = vec![Address::default(); BATCH_MAX + 1];
            assert!(matches!(
                h.send_batch(&joined, &too_many),
                Err(Error::Io { code: 87, .. })
            ));
        }
    }
}
