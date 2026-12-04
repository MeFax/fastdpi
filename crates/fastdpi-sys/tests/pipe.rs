//! End-to-end tests of the CLI ↔ daemon pipe transport. They need no
//! elevation: the server is this (non-elevated) test process.
#![cfg(windows)]

use fastdpi_sys::pipe::{PipeListener, PipeStream};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);

/// A pipe name no other test (or test run) uses.
fn unique_name() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    format!(r"\\.\pipe\fastdpi-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

#[test]
fn request_response_round_trip() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();

    let server = thread::spawn(move || {
        let stream = listener.accept().unwrap();
        assert_eq!(stream.peer_pid(), Some(std::process::id()));
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "{\"cmd\":\"status\"}\n");
        writer.write_all(b"{\"type\":\"ok\"}\n").unwrap();
        writer.flush().unwrap();
        // The client hangs up after the response: end of stream.
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 0);
    });

    let mut client = PipeStream::connect(&name, TIMEOUT).unwrap();
    assert_eq!(client.peer_pid(), Some(std::process::id()));
    client.write_all(b"{\"cmd\":\"status\"}\n").unwrap();
    let mut response = String::new();
    BufReader::new(client.try_clone().unwrap()).read_line(&mut response).unwrap();
    assert_eq!(response, "{\"type\":\"ok\"}\n");
    drop(client);
    server.join().unwrap();
}

#[test]
fn serves_several_clients_in_turn_and_concurrently() {
    let name = unique_name();
    let listener = Arc::new(PipeListener::bind(&name).unwrap());
    let server = {
        let listener = listener.clone();
        thread::spawn(move || {
            let mut handlers = Vec::new();
            while let Ok(mut stream) = listener.accept() {
                handlers.push(thread::spawn(move || {
                    let mut buf = [0u8; 1];
                    while stream.read(&mut buf).unwrap() == 1 {
                        stream.write_all(&[buf[0] + 1]).unwrap();
                    }
                }));
            }
            for handler in handlers {
                handler.join().unwrap();
            }
        })
    };

    let clients: Vec<_> = (0..4u8)
        .map(|i| {
            let name = name.clone();
            thread::spawn(move || {
                let mut client = PipeStream::connect(&name, TIMEOUT).unwrap();
                for _ in 0..10 {
                    client.write_all(&[i]).unwrap();
                    let mut reply = [0u8; 1];
                    client.read_exact(&mut reply).unwrap();
                    assert_eq!(reply[0], i + 1);
                }
            })
        })
        .collect();
    for client in clients {
        client.join().unwrap();
    }
    // A later client still finds the server.
    let mut late = PipeStream::connect(&name, TIMEOUT).unwrap();
    late.write_all(&[41]).unwrap();
    let mut reply = [0u8; 1];
    late.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 42);
    drop(late);

    listener.close();
    server.join().unwrap();
}

#[test]
fn second_server_on_the_same_name_is_rejected() {
    let name = unique_name();
    let _first = PipeListener::bind(&name).unwrap();
    let err = PipeListener::bind(&name).err().expect("second bind must fail");
    assert_eq!(err.kind(), ErrorKind::AddrInUse);
}

#[test]
fn name_is_released_after_close() {
    let name = unique_name();
    let first = PipeListener::bind(&name).unwrap();
    first.close();
    drop(first);
    PipeListener::bind(&name).unwrap();
}

#[test]
fn connecting_without_a_server_is_not_found() {
    let err = PipeStream::connect(&unique_name(), TIMEOUT).err().expect("no server");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[test]
fn bare_names_work() {
    let full = unique_name();
    let bare = full.trim_start_matches(r"\\.\pipe\").to_owned();
    let listener = PipeListener::bind(&bare).unwrap();
    let server = thread::spawn(move || listener.accept().map(|_| ()));
    let _client = PipeStream::connect(&full, TIMEOUT).unwrap();
    server.join().unwrap().unwrap();
}

#[test]
fn client_that_already_left_is_still_accepted() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    drop(PipeStream::connect(&name, TIMEOUT).unwrap());
    let mut stream = listener.accept().unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(stream.read(&mut buf).unwrap(), 0);
}

#[test]
fn close_unblocks_a_pending_accept() {
    let listener = Arc::new(PipeListener::bind(&unique_name()).unwrap());
    let acceptor = {
        let listener = listener.clone();
        thread::spawn(move || listener.accept().map(|_| ()))
    };
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    listener.close();
    let err = acceptor.join().unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionAborted);
    assert!(started.elapsed() < TIMEOUT);
    // Later calls fail right away.
    assert_eq!(listener.accept().err().unwrap().kind(), ErrorKind::ConnectionAborted);
}

#[test]
fn busy_server_times_out() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    // Without an accept call there is exactly one instance; this client
    // takes it and nothing is left for the next one.
    let _first = PipeStream::connect(&name, TIMEOUT).unwrap();
    let started = Instant::now();
    let err = PipeStream::connect(&name, Duration::from_millis(200)).err().expect("all instances busy");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(started.elapsed() >= Duration::from_millis(150));
    drop(listener);
}

#[test]
fn reader_and_writer_threads_do_not_block_each_other() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        // Echo what arrives, like a subscription where requests and events
        // flow independently.
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf).unwrap() {
                0 => break,
                n => stream.write_all(&buf[..n]).unwrap(),
            }
        }
    });

    let client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut writer = client.try_clone().unwrap();
    // The reader blocks first; with synchronous handles the writer below
    // would then be stuck behind it on the shared file object.
    let reader = thread::spawn(move || {
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line
    });
    thread::sleep(Duration::from_millis(100));
    writer.write_all(b"ping\n").unwrap();
    assert_eq!(reader.join().unwrap(), "ping\n");
    drop(writer);
    server.join().unwrap();
}

#[test]
fn large_transfers_arrive_intact() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let payload: Vec<u8> = (0..3 * 1024 * 1024).map(|i: u32| (i % 251) as u8).collect();
    let expected = payload.clone();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap();
        stream.write_all(&payload).unwrap();
    });
    let mut client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap();
    server.join().unwrap();
    assert_eq!(received.len(), expected.len());
    assert!(received == expected);
}

#[test]
fn writing_to_a_closed_peer_fails() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut server = listener.accept().unwrap();
    drop(client);
    let err = server.write_all(b"event\n").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    let mut buf = [0u8; 8];
    assert_eq!(server.read(&mut buf).unwrap(), 0);
}

#[test]
fn reads_time_out_without_losing_later_data() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let mut client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut server = listener.accept().unwrap();
    server.set_read_timeout(Some(Duration::from_millis(150))).unwrap();

    let started = Instant::now();
    let mut buf = [0u8; 8];
    let err = server.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(started.elapsed() >= Duration::from_millis(100), "{:?}", started.elapsed());
    assert!(started.elapsed() < TIMEOUT);

    // The cancelled read consumed nothing.
    client.write_all(b"late").unwrap();
    server.read_exact(&mut buf[..4]).unwrap();
    assert_eq!(&buf[..4], b"late");

    server.set_read_timeout(None).unwrap();
    assert_eq!(server.set_read_timeout(Some(Duration::ZERO)).unwrap_err().kind(), ErrorKind::InvalidInput);
    drop(client);
    assert_eq!(server.read(&mut buf).unwrap(), 0);
}

#[test]
fn writes_to_a_peer_that_never_reads_time_out() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let _client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut server = listener.accept().unwrap();
    server.set_write_timeout(Some(Duration::from_millis(200))).unwrap();

    // More than the 64 KiB pipe buffer: the write cannot complete.
    let started = Instant::now();
    let err = server.write_all(&vec![7u8; 1024 * 1024]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(started.elapsed() < TIMEOUT, "{:?}", started.elapsed());
}

#[test]
fn available_reports_data_and_departure_without_blocking() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let mut client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let server = listener.accept().unwrap();
    assert_eq!(server.available().unwrap(), 0);
    client.write_all(b"abc").unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while server.available().unwrap() < 3 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    drop(client);
    let mut server = server;
    let mut buf = [0u8; 3];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(server.available().unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[test]
fn server_identifies_the_client_account() {
    let name = unique_name();
    let listener = PipeListener::bind(&name).unwrap();
    let mut client = PipeStream::connect(&name, TIMEOUT).unwrap();
    let mut server = listener.accept().unwrap();
    client.write_all(b"x").unwrap();
    let mut buf = [0u8; 1];
    server.read_exact(&mut buf).unwrap();

    let token = server.peer_token().unwrap();
    assert_eq!(token.user_sid, fastdpi_sys::admin::current_user_sid().unwrap());
    assert_eq!(token.elevated, fastdpi_sys::admin::is_elevated());
    // Calling it again works: the thread went back to its own identity.
    assert_eq!(server.peer_token().unwrap(), token);
    assert_eq!(client.peer_token().unwrap_err().kind(), ErrorKind::Unsupported);
}
