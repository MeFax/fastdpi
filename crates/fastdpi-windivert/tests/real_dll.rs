//! Tests against the real WinDivert.dll.
//!
//! The DLL is located via `$FASTDPI_WINDIVERT_DIR` or the release extracted
//! for this crate's tests (`target-fastdpi-windivert/wd/WinDivert-2.2.2-A/x64`).
//! Tests return early (with a note on stderr) when it is absent.
//! `WinDivertHelperCompileFilter` needs no Administrator rights; opening
//! handles does, so those tests are `#[ignore]`d.

use fastdpi_windivert::{
    Address, Error, Event, Layer, OpenFlags, Param, ShutdownHow, WinDivert, driver,
};
use std::path::PathBuf;
use std::sync::Arc;

fn dll_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("FASTDPI_WINDIVERT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target-fastdpi-windivert/wd/WinDivert-2.2.2-A/x64")
        });
    dir.join(driver::DLL_NAME).is_file().then_some(dir)
}

fn load() -> Option<Arc<WinDivert>> {
    if !cfg!(windows) {
        eprintln!("skipping: WinDivert is Windows-only");
        return None;
    }
    let Some(dir) = dll_dir() else {
        eprintln!("skipping: WinDivert.dll not found (set FASTDPI_WINDIVERT_DIR)");
        return None;
    };
    match WinDivert::load_from(&dir) {
        Ok(wd) => Some(wd),
        // e.g. quarantined by antivirus between the check and the load.
        Err(Error::Load { path, message }) => {
            eprintln!("skipping: cannot load {path}: {message}");
            None
        }
        Err(err) => panic!("loading {} failed: {err}", dir.display()),
    }
}

#[test]
fn check_filter_accepts_valid_filters() {
    let Some(wd) = load() else { return };
    assert!(wd.path().ends_with(driver::DLL_NAME));
    assert!(wd.supports_batch());
    let network = [
        "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16",
        "outbound and !loopback and (tcp.DstPort == 80 or udp.DstPort == 443)",
        "inbound and tcp.SrcPort == 443 and tcp.Rst",
        "outbound and ip.DstAddr >= 1.1.1.0 and ip.DstAddr <= 1.1.1.255",
        "outbound and ipv6 and tcp.DstPort == 443",
        "true",
    ];
    for filter in network {
        wd.check_filter(filter, Layer::Network)
            .unwrap_or_else(|e| panic!("{filter:?}: {e}"));
    }
    wd.check_filter(
        "!loopback and (event == CONNECT or event == BIND) and (tcp or udp)",
        Layer::Socket,
    )
    .expect("socket filter");
    wd.check_filter("tcp and event == ESTABLISHED", Layer::Flow)
        .expect("flow filter");
}

#[test]
fn check_filter_rejects_garbage_with_position() {
    let Some(wd) = load() else { return };
    for (filter, layer) in [
        ("outbound and tcp.DstPort ==", Layer::Network),
        ("this is not a filter", Layer::Network),
        ("tcp.DstPort == 443 and (", Layer::Network),
        ("outbound and tcp.Payload[0] == 0x16", Layer::Socket),
        ("event == CONNECT", Layer::Network),
    ] {
        match wd.check_filter(filter, layer) {
            Err(Error::Filter { message, pos }) => {
                assert!(!message.is_empty(), "{filter:?}");
                assert!(pos as usize <= filter.len(), "{filter:?}: pos {pos}");
                eprintln!("{filter:?} @ {layer:?}: {message} (pos {pos})");
            }
            other => panic!("{filter:?} should be rejected, got {other:?}"),
        }
    }
    match wd.check_filter("tcp and garbage", Layer::Network) {
        Err(Error::Filter { pos, .. }) => assert!(pos >= 4, "pos {pos}"),
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(
        wd.check_filter("tcp\0udp", Layer::Network),
        Err(Error::Filter { pos: 3, .. })
    ));
}

#[test]
#[ignore = "requires Administrator and installs/starts the WinDivert driver"]
fn admin_open_sniff_shutdown_close() {
    let Some(wd) = load() else { return };
    // A filter that matches nothing: harmless even without SNIFF.
    let handle = wd
        .open("false", Layer::Network, 0, OpenFlags::SNIFF)
        .expect("open (run elevated)");
    assert_eq!(handle.get_param(Param::VersionMajor).unwrap(), 2);
    handle.set_param(Param::QueueLength, 8192).unwrap();
    assert_eq!(handle.get_param(Param::QueueLength).unwrap(), 8192);
    let handle = Arc::new(handle);
    let receiver = {
        let handle = Arc::clone(&handle);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; fastdpi_windivert::MAX_PACKET];
            handle.recv(&mut buf).map(|(n, _)| n)
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    handle.shutdown(ShutdownHow::Both).unwrap();
    assert!(matches!(receiver.join().unwrap(), Err(Error::Shutdown)));
    handle.close().unwrap();
    handle.close().unwrap();
    let mut buf = [0u8; 16];
    assert!(matches!(handle.recv(&mut buf), Err(Error::Shutdown)));
}

#[test]
#[ignore = "requires Administrator; observes real socket events"]
fn admin_socket_layer_reports_connect_events() {
    let Some(wd) = load() else { return };
    let handle = wd
        .open(
            "event == CONNECT and tcp and remoteAddr == 127.0.0.1",
            Layer::Socket,
            0,
            OpenFlags::SNIFF | OpenFlags::RECV_ONLY,
        )
        .expect("open (run elevated)");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 0];
    let (len, addr): (usize, Address) = handle.recv(&mut buf).unwrap();
    assert_eq!(len, 0);
    assert_eq!(addr.event(), Event::SocketConnect);
    let socket = addr.socket().unwrap();
    assert_eq!(socket.remote_port, port);
    assert_eq!(socket.remote_addr, std::net::IpAddr::from([127, 0, 0, 1]));
    assert_eq!(socket.process_id, std::process::id());
}
