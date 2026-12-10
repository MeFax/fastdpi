//! Live test of the WinDivert path, end to end on loopback.
//!
//! A client sends a real ClientHello (Chrome's, 2015 bytes, recorded for
//! `fastdpi-proto`'s tests) to a local TLS server (rustls). A WinDivert
//! handle diverts the client's data segments; the first one is planned with
//! `fastdpi_desync::apply`, as the engine plans a hello, and the parts are
//! re-injected the way the engine sends them (`set_checksums_valid`), every
//! other segment unchanged. The test passes when the strategy really split
//! the hello, the server received exactly the bytes the client sent and
//! nothing else, rustls read the server name from them, and the client got
//! a ServerHello that echoes its session id.
//!
//! Only segmentation strategies are used: a fake fooled by TTL or checksum
//! could reach a server zero hops away, which says nothing about the path
//! to a real one.
//!
//! # Running it
//!
//! Ignored by default: it needs administrator rights and the WinDivert
//! driver. From an elevated shell, in the repository:
//!
//! ```text
//! cargo test -p fastdpi-windivert --test live -- --ignored --nocapture
//! ```
//!
//! The driver files are found as the engine finds them ([`WinDivert::load`]):
//! the test binary's folder and its `driver` subfolder, then
//! `%FASTDPI_WINDIVERT_DIR%` when it is set, else `<data dir>\driver`
//! (`%FASTDPI_HOME%\driver`, by default `%ProgramData%\fastdpi\driver`,
//! where `fastdpi driver install` puts them). The elevated engine ignores
//! both variables (any program of the user can set them); the test reads
//! them itself and passes the folder as the engine's data directory would
//! be. An elevated process only loads the files from a folder that only
//! administrators can change, so `target\debug\deps` is skipped.
//!
//! The test only diverts the client's segments to its own ephemeral
//! loopback port, and a running fastdpi engine never diverts loopback, so
//! nothing else on the machine is affected. Opening the handle starts the
//! WinDivert driver service if it is not running, as `fastdpi on` does;
//! `fastdpi driver unload` stops it again. Every wait is bounded by
//! [`STEP`]; a broken path fails within a minute with the diverter's report.
//!
//! `live_test_harness_works_without_the_driver` runs everything but the
//! diversion on every `cargo test`, so a failure of the live test points at
//! the WinDivert path, not at the harness.

#![cfg(windows)]

use fastdpi_desync::{DesyncContext, FlowPosition, Strategy, Verdict};
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder};
use fastdpi_proto::tls;
use fastdpi_windivert::{Error, Handle, Layer, MAX_PACKET, OpenFlags, ShutdownHow, WinDivert};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Chrome's post-quantum ClientHello for discord.com: SNI at byte 133.
const HELLO: &[u8] = include_bytes!("../../fastdpi-proto/tests/data/captures/tls_chrome_discord_com.bin");

/// Bound on every wait: accepting, each read and write.
const STEP: Duration = Duration::from_secs(10);

/// Segmentation strategies, as profiles use them.
const STRATEGIES: [&str; 3] = ["split(1)", "disorder(1, midsni)", "split(2, sniext+1, midsld, endsni)"];

#[test]
#[ignore = "needs administrator rights and the WinDivert driver"]
fn desynced_hello_reaches_a_loopback_tls_server_intact() {
    assert!(
        fastdpi_sys::admin::is_elevated(),
        "run this test from an elevated shell: cargo test -p fastdpi-windivert --test live -- --ignored"
    );
    let windivert = load();
    let config = tls_server();
    for text in STRATEGIES {
        let strategy: Strategy = text.parse().expect("the test strategies parse");
        run_case(&windivert, &config, text, &strategy);
        eprintln!("live: {text}: ok");
    }
}

/// The parts of the live test that need no driver, so they are known to
/// work before it is run elevated: every strategy splits the hello, and
/// client and server complete the exchange over plain loopback.
#[test]
fn live_test_harness_works_without_the_driver() {
    let packet = TcpPacketBuilder::new("127.0.0.1:50000".parse().unwrap(), "127.0.0.1:443".parse().unwrap())
        .flags(TcpFlags(TcpFlags::ACK | TcpFlags::PSH))
        .payload(HELLO.to_vec())
        .build();
    let l7 = fastdpi_proto::inspect(6, 443, HELLO);
    for text in STRATEGIES {
        let strategy: Strategy = text.parse().expect("the test strategies parse");
        let verdict = fastdpi_desync::apply(&strategy, &packet, &l7, &planning_context());
        assert!(matches!(&verdict, Verdict::Replace(parts) if parts.len() >= 2), "{text}: {verdict:?}");
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
    let addr = listener.local_addr().unwrap();
    let config = tls_server();
    let server = thread::spawn(move || serve(listener, config));
    let answer = exchange(addr);
    let served = server.join().expect("the server thread panicked");
    check_exchange("[no diversion]", answer, served);
}

/// The context hellos are planned with: the first flight of a connection,
/// hop count unknown.
fn planning_context() -> DesyncContext {
    DesyncContext {
        fallback_ttl: 5,
        seed: 1,
        position: Some(FlowPosition { data_packet: 1, rel_seq: 1 }),
        ..DesyncContext::default()
    }
}

/// The driver, from the folders the engine searches.
fn load() -> Arc<WinDivert> {
    let env = |key: &str| std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from);
    let data_dir = env("FASTDPI_HOME")
        .unwrap_or_else(|| env("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("fastdpi"));
    // Searched by elevated processes only when passed like this.
    let driver_dir = env(fastdpi_windivert::DIR_ENV).unwrap_or_else(|| data_dir.join("driver"));
    WinDivert::load(Some(&driver_dir)).unwrap_or_else(|e| {
        panic!(
            "cannot load WinDivert: {e}\nInstall the driver with `fastdpi driver install` from an elevated shell, \
             or set FASTDPI_WINDIVERT_DIR to a folder only administrators can change that holds \
             WinDivert.dll and WinDivert64.sys 2.2.2."
        )
    })
}

/// What the diverter thread saw and did.
#[derive(Debug, Default, Clone)]
struct Report {
    /// Packets received from the handle.
    diverted: usize,
    /// The planner's verdict on the first one (the hello).
    verdict: Option<String>,
    /// Packets sent in place of the hello.
    parts: usize,
    errors: Vec<String>,
}

/// Shuts the handle down when the case ends, also on a failed assert, so
/// the diverter thread returns.
struct StopOnDrop(Arc<Handle>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        let _ = self.0.shutdown(ShutdownHow::Both);
    }
}

fn run_case(windivert: &Arc<WinDivert>, config: &Arc<rustls::ServerConfig>, text: &str, strategy: &Strategy) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
    let server_addr = listener.local_addr().unwrap();
    // The client's data segments to this listener only: its handshake, its
    // bare ACKs and everything the server sends stay on the normal path.
    let filter = format!(
        "outbound and loopback and !impostor and tcp and tcp.DstPort == {} and tcp.PayloadLength > 0",
        server_addr.port()
    );
    let handle = windivert
        .open(&filter, Layer::Network, 0, OpenFlags::NONE)
        .unwrap_or_else(|e| panic!("[{text}] WinDivertOpen failed: {e}"));
    let handle = Arc::new(handle);
    let _stop = StopOnDrop(handle.clone());

    let report = Arc::new(Mutex::new(Report::default()));
    let diverter = {
        let (handle, report, strategy) = (handle.clone(), report.clone(), strategy.clone());
        thread::spawn(move || divert(&handle, &strategy, &report))
    };
    let server = {
        let config = config.clone();
        thread::spawn(move || serve(listener, config))
    };

    let answer = exchange(server_addr);
    let served = server.join().expect("the server thread panicked");
    // Wakes the diverter once its queue is drained.
    handle.shutdown(ShutdownHow::Recv).unwrap_or_else(|e| panic!("[{text}] WinDivertShutdown failed: {e}"));
    diverter.join().expect("the diverter thread panicked");
    let report = report.lock().unwrap().clone();
    let context = format!("[{text}] diverter report: {report:?}");

    assert!(report.errors.is_empty(), "{context}\nWinDivert calls failed");
    assert!(report.parts >= 2, "{context}\nthe strategy did not split the hello, so nothing was tested");
    check_exchange(&context, answer, served);
}

/// The server got exactly the hello, rustls read its name, and the client
/// got a ServerHello for it.
fn check_exchange(context: &str, answer: Result<Vec<u8>, String>, served: Result<Served, String>) {
    let answer = answer.unwrap_or_else(|e| panic!("{context}\nclient: {e}"));
    let served = served.unwrap_or_else(|e| panic!("{context}\nserver: {e}"));
    let mut received = served.hello;
    received.extend_from_slice(&served.after);
    if received != HELLO {
        let at = received.iter().zip(HELLO).position(|(a, b)| a != b).unwrap_or(received.len().min(HELLO.len()));
        panic!(
            "{context}\nthe server received {} bytes, the client sent {}; first difference at byte {at}",
            received.len(),
            HELLO.len()
        );
    }
    assert_eq!(served.sni.as_deref(), Some("discord.com"), "{context}\nrustls read another server name");

    let server_hello = tls::parse_server_hello(&answer).unwrap_or_else(|e| {
        panic!("{context}\nthe client got no ServerHello ({e}): {:02x?}", &answer[..answer.len().min(16)])
    });
    let sent = tls::parse_client_hello(HELLO).unwrap().session_id.expect("the capture has a session id");
    assert_eq!(server_hello.session_id, sent, "{context}\nthe ServerHello answers another hello");
}

/// The diverter: plans the first packet (the hello) with `strategy` and
/// sends the parts, re-injects every other packet unchanged.
fn divert(handle: &Handle, strategy: &Strategy, report: &Mutex<Report>) {
    let ctx = planning_context();
    let mut buf = vec![0u8; MAX_PACKET];
    loop {
        let (len, addr) = match handle.recv(&mut buf) {
            Ok(received) => received,
            Err(Error::Shutdown) => return,
            Err(e) => {
                report.lock().unwrap().errors.push(format!("recv: {e}"));
                return;
            }
        };
        let bytes = &buf[..len];
        let mut seen = report.lock().unwrap();
        seen.diverted += 1;
        let mut parts = None;
        if seen.verdict.is_none() {
            match Packet::from_slice(bytes) {
                Ok(packet) => {
                    let info = packet.info();
                    let l7 = fastdpi_proto::inspect(info.protocol, info.dst_port, packet.payload());
                    let verdict = fastdpi_desync::apply(strategy, &packet, &l7, &ctx);
                    seen.verdict = Some(match &verdict {
                        Verdict::Replace(packets) => format!("Replace({} packets)", packets.len()),
                        other => format!("{other:?}"),
                    });
                    if let Verdict::Replace(packets) = verdict {
                        parts = Some(packets);
                    }
                }
                Err(e) => seen.verdict = Some(format!("unparsable packet: {e}")),
            }
        }
        let sent = match parts {
            Some(packets) => {
                seen.parts = packets.len();
                packets.iter().try_for_each(|p| {
                    // Checksums were computed in software, as the engine's are.
                    let mut out = addr;
                    out.set_checksums_valid();
                    handle.send(p.as_bytes(), &out).map(drop)
                })
            }
            None => handle.send(bytes, &addr).map(drop),
        };
        if let Err(e) = sent {
            seen.errors.push(format!("send: {e}"));
        }
    }
}

/// What the server received.
struct Served {
    /// The first `HELLO.len()` bytes.
    hello: Vec<u8>,
    /// Anything after them until the client closed (must be nothing).
    after: Vec<u8>,
    /// The server name rustls read.
    sni: Option<String>,
}

/// Accepts one connection, reads the hello, answers it with rustls' first
/// flight and reads until the client closes.
fn serve(listener: TcpListener, config: Arc<rustls::ServerConfig>) -> Result<Served, String> {
    listener.set_nonblocking(true).map_err(|e| format!("listener: {e}"))?;
    let deadline = Instant::now() + STEP;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("no connection within {STEP:?}: {e}")),
        }
    };
    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(STEP)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(STEP)).map_err(|e| e.to_string())?;

    let mut hello = vec![0u8; HELLO.len()];
    let mut got = 0;
    while got < hello.len() {
        match stream.read(&mut hello[got..]) {
            Ok(0) => return Err(format!("the client closed after {got} of {} bytes", HELLO.len())),
            Ok(n) => got += n,
            Err(e) => return Err(format!("{got} of {} hello bytes arrived, then: {e}", HELLO.len())),
        }
    }

    let mut conn = rustls::ServerConnection::new(config).map_err(|e| e.to_string())?;
    let mut reader = &hello[..];
    while !reader.is_empty() {
        if conn.read_tls(&mut reader).map_err(|e| format!("rustls: {e}"))? == 0 {
            break;
        }
    }
    conn.process_new_packets().map_err(|e| format!("rustls refused the hello: {e}"))?;
    let sni = conn.server_name().map(str::to_owned);
    let mut flight = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut flight).map_err(|e| format!("rustls: {e}"))?;
    }
    stream.write_all(&flight).map_err(|e| format!("sending the ServerHello: {e}"))?;

    let mut after = Vec::new();
    stream.read_to_end(&mut after).map_err(|e| format!("waiting for the client to close: {e}"))?;
    Ok(Served { hello, after, sni })
}

/// The client: sends the hello, reads the ServerHello record, closes its
/// side and reads the rest of the server's flight until the server closes.
fn exchange(server: SocketAddr) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect_timeout(&server, STEP).map_err(|e| format!("connect: {e}"))?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(STEP)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(STEP)).map_err(|e| e.to_string())?;
    stream.write_all(HELLO).map_err(|e| format!("sending the hello: {e}"))?;

    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    let first_record = |a: &[u8]| a.len() >= 5 && a.len() >= 5 + usize::from(u16::from_be_bytes([a[3], a[4]]));
    while !first_record(&answer) {
        match stream.read(&mut buf) {
            Ok(0) => return Err(format!("the server closed after {} bytes of answer", answer.len())),
            Ok(n) => answer.extend_from_slice(&buf[..n]),
            Err(e) => return Err(format!("{} bytes of answer, then: {e}", answer.len())),
        }
    }
    stream.shutdown(Shutdown::Write).map_err(|e| format!("closing: {e}"))?;
    stream.read_to_end(&mut answer).map_err(|e| format!("reading the rest of the answer: {e}"))?;
    Ok(answer)
}

/// A TLS 1.3/1.2 server built on rustls that accepts any server name. Its
/// certificate is a placeholder: the client never gets as far as checking it.
fn tls_server() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;

    #[derive(Debug)]
    struct AnyName(Arc<CertifiedKey>);
    impl rustls::server::ResolvesServerCert for AnyName {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate a P-256 key");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).expect("rustls takes the key");
    let certified = CertifiedKey::new(vec![CertificateDer::from(vec![0x30, 0x00])], signer);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AnyName(Arc::new(certified))));
    Arc::new(config)
}
