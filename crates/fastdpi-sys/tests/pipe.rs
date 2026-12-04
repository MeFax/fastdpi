//! In-process round trips over real named pipes (Windows only).
#![cfg(windows)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fastdpi_sys::pipe::{PipeListener, PipeStream};

/// A pipe name no other test (or process) uses.
fn unique_name(tag: &str) -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!(
        r"\\.\pipe\fastdpi-test-{tag}-{}-{n}-{nanos}",
        std::process::id()
    )
}

const TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn line_round_trip_and_peer_pids() {
    let name = unique_name("roundtrip");
    let listener = Arc::new(PipeListener::bind(&name).expect("bind"));

    let server = {
        let listener = Arc::clone(&listener);
        thread::spawn(move || -> io::Result<Option<u32>> {
            let stream = listener.accept()?;
            let peer = stream.peer_pid();
            let mut writer = stream.try_clone()?;
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while reader.read_line(&mut line)? > 0 {
                writer.write_all(format!("echo:{line}").as_bytes())?;
                writer.flush()?;
                line.clear();
            }
            Ok(peer)
        })
    };

    let client = PipeStream::connect(&name, TIMEOUT).expect("connect");
    assert_eq!(
        client.peer_pid(),
        Some(std::process::id()),
        "server pid seen by client"
    );
    let mut writer = client.try_clone().expect("clone");
    let mut reader = BufReader::new(client);

    for msg in ["hello", "{\"cmd\":\"status\"}", "ünïcödé ✓"] {
        writeln!(writer, "{msg}").unwrap();
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        assert_eq!(reply, format!("echo:{msg}\n"));
    }

    // Closing every client handle ends the server's read loop (EOF).
    drop(writer);
    drop(reader);
    let peer = server.join().unwrap().expect("server io");
    assert_eq!(peer, Some(std::process::id()), "client pid seen by server");
}

#[test]
fn large_payload_in_both_directions() {
    let name = unique_name("large");
    let listener = PipeListener::bind(&name).unwrap();
    // Larger than the 64 KiB pipe buffers, so writes must block and resume.
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let client = thread::spawn(move || {
        let mut stream = PipeStream::connect(&name, TIMEOUT).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let sender = thread::spawn(move || writer.write_all(&payload).unwrap());
        let mut echoed = vec![0u8; expected.len()];
        stream.read_exact(&mut echoed).unwrap();
        sender.join().unwrap();
        assert!(echoed == expected, "echoed payload differs");
    });

    let mut server = listener.accept().unwrap();
    let mut buf = vec![0u8; 32 * 1024];
    let mut total = 0;
    while total < 1_000_000 {
        let n = server.read(&mut buf).unwrap();
        assert!(n > 0);
        server.write_all(&buf[..n]).unwrap();
        total += n;
    }
    client.join().unwrap();
}

#[test]
fn data_written_before_drop_is_still_delivered() {
    let name = unique_name("drop");
    let listener = PipeListener::bind(&name).unwrap();
    let client = thread::spawn({
        let name = name.clone();
        move || {
            let mut stream = PipeStream::connect(&name, TIMEOUT).unwrap();
            let mut all = String::new();
            stream.read_to_string(&mut all).unwrap();
            all
        }
    });
    let mut server = listener.accept().unwrap();
    server.write_all(b"goodbye\n").unwrap();
    drop(server);
    assert_eq!(client.join().unwrap(), "goodbye\n");
}

#[test]
fn read_returns_eof_and_write_fails_after_peer_disconnects() {
    let name = unique_name("eof");
    let listener = PipeListener::bind(&name).unwrap();
    let client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut server = listener.accept().unwrap();
    drop(client);

    let mut buf = [0u8; 16];
    assert_eq!(server.read(&mut buf).unwrap(), 0);
    let err = server.write_all(b"anyone there?").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{err}");
}

#[test]
fn close_unblocks_pending_accept() {
    let name = unique_name("close");
    let listener = Arc::new(PipeListener::bind(&name).unwrap());
    let acceptor = {
        let listener = Arc::clone(&listener);
        thread::spawn(move || listener.accept().map(|_| ()))
    };
    // Give the thread time to block inside ConnectNamedPipe.
    thread::sleep(Duration::from_millis(200));
    assert!(!listener.is_closed());

    let started = Instant::now();
    listener.close();
    let result = acceptor.join().unwrap();
    assert!(
        started.elapsed() < TIMEOUT,
        "accept did not return promptly"
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);

    // Closed for good: later accepts fail at once, clients find no server.
    assert!(listener.is_closed());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    let err = PipeStream::connect(&name, Duration::from_millis(200)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
    listener.close(); // idempotent
}

#[test]
fn close_unblocks_multiple_acceptors() {
    let name = unique_name("close-many");
    let listener = Arc::new(PipeListener::bind(&name).unwrap());
    let acceptors: Vec<_> = (0..3)
        .map(|_| {
            let listener = Arc::clone(&listener);
            thread::spawn(move || listener.accept().map(|_| ()))
        })
        .collect();
    thread::sleep(Duration::from_millis(200));
    listener.close();
    for acceptor in acceptors {
        assert!(acceptor.join().unwrap().is_err());
    }
}

#[test]
fn second_bind_fails_with_addr_in_use() {
    let name = unique_name("inuse");
    let first = PipeListener::bind(&name).unwrap();
    let err = PipeListener::bind(&name).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");

    // Once the first server is gone the name is free again.
    drop(first);
    let again = PipeListener::bind(&name).expect("rebind after drop");
    drop(again);
}

#[test]
fn connect_without_server_is_not_found() {
    let started = Instant::now();
    let err = PipeStream::connect(&unique_name("nobody"), Duration::from_secs(10)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
    // Must not sit out the timeout when there is no server at all.
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn busy_server_times_out_then_serves_waiting_client() {
    let name = unique_name("busy");
    let listener = PipeListener::bind(&name).unwrap();
    // Occupies the only idle instance (nobody has called accept yet).
    let first = PipeStream::connect(&name, TIMEOUT).unwrap();

    let started = Instant::now();
    let err = PipeStream::connect(&name, Duration::from_millis(300)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(started.elapsed() >= Duration::from_millis(250));

    // A client waiting with a generous timeout gets in as soon as accept
    // hands the first connection off and a new instance is listening.
    let waiter = thread::spawn({
        let name = name.clone();
        move || PipeStream::connect(&name, TIMEOUT)
    });
    thread::sleep(Duration::from_millis(100));
    let mut s1 = listener.accept().expect("accept already-connected client");
    let mut s2 = listener.accept().expect("accept waiting client");
    let mut c2 = waiter.join().unwrap().expect("waiting client connects");

    let mut c1 = first;
    c1.write_all(b"1").unwrap();
    c2.write_all(b"2").unwrap();
    let mut b = [0u8; 1];
    s1.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"1");
    s2.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"2");
}

#[test]
fn sequential_clients_are_all_served() {
    let name = unique_name("serial");
    let listener = Arc::new(PipeListener::bind(&name).unwrap());
    let server = {
        let listener = Arc::clone(&listener);
        thread::spawn(move || {
            let mut served = 0;
            while let Ok(mut stream) = listener.accept() {
                let mut byte = [0u8; 1];
                if stream.read_exact(&mut byte).is_ok() {
                    let _ = stream.write_all(&[byte[0] + 1]);
                }
                served += 1;
            }
            served
        })
    };
    for i in 0..20u8 {
        let mut client = PipeStream::connect(&name, TIMEOUT).expect("connect");
        client.write_all(&[i]).unwrap();
        let mut reply = [0u8; 1];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], i + 1);
    }
    listener.close();
    assert_eq!(server.join().unwrap(), 20);
}

#[test]
fn custom_sddl_and_invalid_sddl() {
    let name = unique_name("sddl");
    // Owner-rights only: the creating process keeps full access.
    let listener = PipeListener::bind_with_sddl(&name, "D:(A;;GA;;;OW)(A;;GA;;;SY)").expect("bind");
    let client = PipeStream::connect(&name, TIMEOUT).expect("connect");
    let server = listener.accept().unwrap();
    assert_eq!(server.peer_pid(), Some(std::process::id()));
    drop(client);

    let err = PipeListener::bind_with_sddl(&unique_name("bad-sddl"), "not sddl").unwrap_err();
    assert_ne!(err.kind(), io::ErrorKind::AddrInUse);
}

#[test]
fn nul_in_name_is_rejected() {
    assert_eq!(
        PipeListener::bind("\\\\.\\pipe\\a\0b").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        PipeStream::connect("\\\\.\\pipe\\a\0b", TIMEOUT)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}
