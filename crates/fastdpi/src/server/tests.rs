use super::dispatch::STARTING;
use super::quota::{
    Holder, Holders, MAX_CONNECTIONS, MAX_PER_ACCOUNT, MAX_SUBSCRIBERS, MAX_UNIDENTIFIED, TOO_MANY_FROM_ACCOUNT,
};
use super::*;
use crate::client::Client;
use crate::ipc::{PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::Receiver;
use fastdpi_engine::{EngineEvent, EngineState, EngineStatus, EventKind, Stats};
use fastdpi_policy::LearnedEntry;
use fastdpi_sys::pipe::{PeerToken, PipeStream};
use std::io::{BufReader, Write};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// In-memory engine stand-in.
pub struct FakeBackend {
    enabled: AtomicBool,
    profile: Mutex<String>,
    learned: Mutex<Vec<LearnedEntry>>,
    subscribers: Mutex<Vec<Sender<EngineEvent>>>,
    pub calls: Mutex<Vec<String>>,
}

impl FakeBackend {
    pub fn new() -> Arc<Self> {
        let entry = |host: &str| LearnedEntry {
            host: host.into(),
            level: 1,
            auto_listed: true,
            successes: 2,
            failures: 0,
            last_success: Some(1),
            last_failure: None,
            updated: 1,
            strategy: None,
        };
        Arc::new(FakeBackend {
            enabled: AtomicBool::new(true),
            profile: Mutex::new("default".into()),
            learned: Mutex::new(vec![entry("a.example"), entry("b.example")]),
            subscribers: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub fn emit(&self, event: EngineEvent) {
        lock(&self.subscribers).retain(|tx| tx.send(event.clone()).is_ok());
    }

    pub fn subscriber_count(&self) -> usize {
        lock(&self.subscribers).len()
    }
}

impl Backend for FakeBackend {
    fn status(&self) -> EngineStatus {
        EngineStatus {
            state: if self.is_enabled() { EngineState::Running } else { EngineState::Disabled },
            profile: lock(&self.profile).clone(),
            uptime_secs: 7,
            stats: Stats { diverted: 5, ..Stats::default() },
            windivert: None,
            plugins: vec![],
            workers: 1,
            controllers: vec![],
            background: false,
        }
    }
    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }
    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()> {
        lock(&self.calls).push(format!("set_enabled {enabled}"));
        self.enabled.store(enabled, Ordering::SeqCst);
        Ok(())
    }
    fn unload_driver(&self) -> anyhow::Result<bool> {
        lock(&self.calls).push("unload".into());
        self.enabled.store(false, Ordering::SeqCst);
        Ok(true)
    }
    fn use_profile(&self, name: &str) -> anyhow::Result<()> {
        if name == "missing" {
            anyhow::bail!("profile 'missing' not found");
        }
        *lock(&self.profile) = name.to_string();
        Ok(())
    }
    fn reload(&self) -> anyhow::Result<()> {
        lock(&self.calls).push("reload".into());
        Ok(())
    }
    fn learned(&self) -> Vec<LearnedEntry> {
        lock(&self.learned).clone()
    }
    fn forget(&self, host: Option<&str>) -> usize {
        let mut learned = lock(&self.learned);
        let before = learned.len();
        learned.retain(|e| host.is_some_and(|h| !fastdpi_policy::rules::forgets(h, &e.host)));
        before - learned.len()
    }
    fn subscribe(&self) -> Receiver<EngineEvent> {
        let (tx, rx) = crossbeam_channel::unbounded();
        lock(&self.subscribers).push(tx);
        rx
    }
}

pub fn unique_pipe() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("fastdpi-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst))
}

/// A fresh, empty data directory for one test.
pub fn temp_home(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fastdpi-{tag}-{}-{}", std::process::id(), unique_pipe()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A context using `home` and `pipe`, without colours.
pub fn test_ctx(home: &std::path::Path, pipe: &str) -> crate::ctx::Ctx {
    crate::ctx::Ctx {
        global: crate::cli::GlobalArgs {
            home: Some(home.to_path_buf()),
            verbose: 0,
            quiet: false,
            no_color: true,
            json: false,
        },
        paths: fastdpi_config::Paths::with_root(home),
        home: crate::ctx::HomeSource::Flag,
        pipe: pipe.to_string(),
        service: false,
        elevated: false,
        secured: std::sync::atomic::AtomicBool::new(false),
    }
}

/// The fake's current profile and enabled flag.
pub fn fake_state(fake: &FakeBackend) -> (String, bool) {
    (lock(&fake.profile).clone(), fake.is_enabled())
}

#[test]
fn requests_wait_for_a_ready_backend() {
    let late = crate::host::LateBackend::default();
    assert!(matches!(handle(&late, &Request::Status), Response::Error { message } if message == STARTING));
    assert!(matches!(handle(&late, &Request::Enable), Response::Error { .. }));
    late.set(FakeBackend::new());
    assert!(matches!(handle(&late, &Request::Status), Response::Status { .. }));
    assert!(matches!(handle(&late, &Request::Learned), Response::Learned { entries } if entries.len() == 2));
}

#[test]
fn handle_maps_requests_to_the_backend() {
    let fake = FakeBackend::new();
    let Response::Status { status } = handle(fake.as_ref(), &Request::Toggle) else { panic!() };
    assert_eq!(status.state, EngineState::Disabled);
    let Response::Status { status } = handle(fake.as_ref(), &Request::Enable) else { panic!() };
    assert_eq!(status.state, EngineState::Running);
    let Response::Status { status } = handle(fake.as_ref(), &Request::Disable { unload: true }) else { panic!() };
    assert_eq!(status.state, EngineState::Disabled);
    assert!(matches!(handle(fake.as_ref(), &Request::Use { profile: "../x".into() }), Response::Error { .. }));
    assert!(matches!(handle(fake.as_ref(), &Request::Use { profile: "missing".into() }), Response::Error { .. }));
    let Response::Status { status } = handle(fake.as_ref(), &Request::Use { profile: "turkey".into() }) else {
        panic!()
    };
    assert_eq!(status.profile, "turkey");
    let Response::Ok { message } = handle(fake.as_ref(), &Request::Forget { host: Some("a.example".into()) }) else {
        panic!()
    };
    assert_eq!(message.as_deref(), Some("forgot 1 learned entry"));
    assert!(matches!(handle(fake.as_ref(), &Request::Shutdown), Response::Error { .. }));
    assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true", "unload"]);
}

#[test]
fn pipe_round_trip_with_a_fake_engine() {
    let pipe = unique_pipe();
    let fake = FakeBackend::new();
    let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
    let mut server = ControlServer::bind(&pipe, fake.clone(), stop_tx).unwrap();

    // A second server cannot take over the name.
    let (tx2, _rx2) = crossbeam_channel::bounded(1);
    let second = ControlServer::bind(&pipe, fake.clone(), tx2);
    assert_eq!(second.err().map(|e| e.kind()), Some(io::ErrorKind::AddrInUse));

    let mut client = Client::connect(&pipe).unwrap().expect("server is listening");
    assert_eq!(client.daemon_pid, std::process::id());
    assert_eq!(client.daemon_version, env!("CARGO_PKG_VERSION"));

    let status = client.status().unwrap();
    assert_eq!(status.state, EngineState::Running);
    assert_eq!(status.stats.diverted, 5);

    let status = client.expect_status(&Request::Toggle).unwrap();
    assert_eq!(status.state, EngineState::Disabled);
    let status = client.expect_status(&Request::Use { profile: "turkey".into() }).unwrap();
    assert_eq!(status.profile, "turkey");
    let err = client.expect_status(&Request::Use { profile: "missing".into() }).unwrap_err();
    assert!(err.to_string().contains("not found"), "{err}");
    client.expect_status(&Request::Reload).unwrap();

    let Response::Learned { entries } = client.request(&Request::Learned).unwrap() else { panic!() };
    assert_eq!(entries.len(), 2);
    let Response::Ok { message } = client.request(&Request::Forget { host: None }).unwrap() else { panic!() };
    assert_eq!(message.as_deref(), Some("forgot 2 learned entries"));
    drop(client);

    // Subscriptions stream events until the client leaves.
    let client = Client::connect(&pipe).unwrap().unwrap();
    let mut events = client.subscribe().unwrap();
    for _ in 0..100 {
        if fake.subscriber_count() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let event = EngineEvent {
        ts_ms: 1,
        kind: EventKind::Success,
        protocol: Some("tls".into()),
        host: Some("discord.com".into()),
        app: None,
        strategy: None,
        level: Some(0),
        detail: "ServerHello".into(),
    };
    fake.emit(event.clone());
    assert_eq!(events.next().unwrap().unwrap(), event);
    drop(events);

    // Shutdown reaches the owner through the stop channel.
    let mut client = Client::connect(&pipe).unwrap().unwrap();
    let Response::Ok { .. } = client.request(&Request::Shutdown).unwrap() else { panic!() };
    assert_eq!(stop_rx.recv_timeout(Duration::from_secs(5)).unwrap(), StopReason::Ipc);
    drop(client);

    server.close();
    assert!(Client::connect(&pipe).unwrap().is_none(), "nothing listens after close");
}

#[test]
fn requests_before_hello_are_refused() {
    use std::io::BufRead;
    let pipe = unique_pipe();
    let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
    let _server = ControlServer::bind(&pipe, FakeBackend::new(), stop_tx).unwrap();
    let mut stream = PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap();
    stream.write_all(ipc::encode(&Request::Status).as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    let response: Response = serde_json::from_str(&line).unwrap();
    assert!(matches!(response, Response::Error { .. }), "{line}");
}

fn peer(sid: &str, elevated: bool) -> PeerToken {
    PeerToken { user_sid: sid.into(), elevated }
}

#[test]
fn policy_admits_elevated_clients_and_controllers_only() {
    let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-1-2-3-1001".into()]);
    assert!(policy.authorizes(Some(&peer("S-1-5-21-1-2-3-1001", false))));
    assert!(policy.authorizes(Some(&peer("s-1-5-21-1-2-3-1001", false))), "SIDs compare case-insensitively");
    assert!(policy.authorizes(Some(&peer("S-1-5-21-9-9-9-2002", true))));
    assert!(!policy.authorizes(Some(&peer("S-1-5-21-9-9-9-2002", false))));
    assert!(!policy.authorizes(None), "unidentified clients only read");
    assert!(!AccessPolicy::default().authorizes(Some(&peer("S-1-5-21-1-2-3-1001", false))));
}

#[test]
fn this_process_controls_itself_and_extra_sids_are_validated() {
    let own = fastdpi_sys::admin::current_user_sid();
    let policy = AccessPolicy::for_this_process(Some("S-1-5-21-1-2-3-1001"));
    assert!(policy.authorizes(Some(&peer("S-1-5-21-1-2-3-1001", false))));
    if let Ok(own) = &own {
        assert!(policy.authorizes(Some(&peer(own, false))));
    }
    // Malformed or group SIDs never match a client's user SID, and a
    // group in the authorized pipe's DACL would let all its members in:
    // neither is recorded.
    for junk in ["Everyone", "S-1-1-0", "S-1-5-4", "S-1-5-32-545", "S-1-5-21-1)(A;;GA;;;WD"] {
        let policy = AccessPolicy::for_this_process(Some(junk));
        assert_eq!(policy.controllers.len(), usize::from(own.is_ok()), "{junk}");
    }
    let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-1-2-3-1001".into(), "S-1-5-80-1-2-3-4-5".into()]);
    assert_eq!(policy.pipe_accounts(), ["S-1-5-21-1-2-3-1001"]);
}

/// A server that authorizes this process's account, with adjusted limits.
fn limited_server(fake: Arc<FakeBackend>, options: impl FnOnce(&mut ServerOptions)) -> (String, ControlServer) {
    let pipe = unique_pipe();
    let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
    let mut opts = ServerOptions::new(AccessPolicy::for_this_process(None));
    options(&mut opts);
    let server = ControlServer::bind_with(&pipe, fake, stop_tx, opts).unwrap();
    (pipe, server)
}

#[test]
fn other_accounts_see_only_the_aggregate_status() {
    let fake = FakeBackend::new();
    let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
    let pipe = unique_pipe();
    let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-0-0-0-1".into()]);
    let mut server = ControlServer::bind_with(&pipe, fake.clone(), stop_tx, ServerOptions::new(policy)).unwrap();
    let elevated = fastdpi_sys::admin::is_elevated();

    let mut client = Client::connect(&pipe).unwrap().unwrap();
    let status = client.status().unwrap();
    assert_eq!(status.state, EngineState::Running);
    assert_eq!(status.stats.diverted, 5, "counters are for everyone");
    // Who may control the engine is for those who may, and administrators.
    let controllers: &[&str] = if elevated { &["S-1-5-21-0-0-0-1"] } else { &[] };
    assert_eq!(status.controllers, controllers);
    let learned = client.request(&Request::Learned).unwrap();
    if elevated {
        assert!(matches!(learned, Response::Learned { entries } if entries.len() == 2));
    } else {
        // Which hosts the engine has seen is other users' browsing.
        assert_eq!(learned, Response::Error { message: ipc::DENIED_DETAILS.into() });
        let err = Client::connect(&pipe).unwrap().unwrap().subscribe().err().expect("an event stream");
        let report = crate::error::report(&err);
        assert!(report.message.starts_with("permission denied"), "{}", report.message);
        assert!(report.hint.unwrap().contains("elevated"));
        assert_eq!(fake.subscriber_count(), 0, "no stream was opened");
    }
    for request in [
        Request::Toggle,
        Request::Disable { unload: true },
        Request::Use { profile: "turkey".into() },
        Request::Reload,
        Request::Forget { host: None },
        Request::Shutdown,
    ] {
        let response = client.request(&request).unwrap();
        if elevated {
            // Elevated test runs are administrators: always allowed.
            assert!(!matches!(&response, Response::Error { message } if message == ipc::DENIED), "{request:?}");
        } else {
            assert_eq!(response, Response::Error { message: ipc::DENIED.into() }, "{request:?}");
        }
    }
    if !elevated {
        assert_eq!(fake_state(&fake), ("default".into(), true), "nothing changed");
        assert!(lock(&fake.calls).is_empty());
        assert!(stop_rx.try_recv().is_err(), "no shutdown");
        // The connection stays usable, and the CLI explains the refusal.
        let err = client.expect_status(&Request::Enable).unwrap_err();
        let report = crate::error::report(&err);
        assert!(report.message.starts_with("permission denied"), "{}", report.message);
        assert!(report.hint.unwrap().contains("elevated"));
        assert_eq!(client.status().unwrap().profile, "default");
    }
    drop(client);
    server.close();
}

#[test]
fn silent_and_dribbling_clients_are_disconnected() {
    use std::io::Read;
    let (pipe, _server) = limited_server(FakeBackend::new(), |o| {
        o.hello_timeout = Duration::from_millis(300);
        o.idle_timeout = Duration::from_millis(300);
    });

    let started = std::time::Instant::now();
    let mut silent = PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(silent.read(&mut buf).unwrap(), 0, "the server hangs up");
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());

    // One byte at a time, each well within the timeout: the deadline
    // covers the whole line.
    let started = std::time::Instant::now();
    let mut slow = PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap();
    let hello = ipc::encode(&Request::Hello { version: PROTOCOL_VERSION });
    let mut closed = false;
    for byte in hello.as_bytes() {
        if slow.write_all(&[*byte]).is_err() {
            closed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !closed {
        let mut reader = BufReader::new(slow);
        let mut line = String::new();
        closed = std::io::BufRead::read_line(&mut reader, &mut line).map_or(true, |n| n == 0);
    }
    assert!(closed, "a dribbling client is cut off");
    assert!(started.elapsed() < Duration::from_secs(10));

    // Prompt clients are served as usual, until they idle too long.
    let mut client = Client::connect(&pipe).unwrap().unwrap();
    client.status().unwrap();
    std::thread::sleep(Duration::from_millis(600));
    assert!(client.status().is_err(), "an idle connection is closed");
}

fn big_event(n: usize) -> EngineEvent {
    EngineEvent {
        ts_ms: n as u64,
        kind: EventKind::Desync,
        protocol: Some("tls".into()),
        host: Some("example.com".into()),
        app: None,
        strategy: None,
        level: None,
        detail: "x".repeat(16 * 1024),
    }
}

#[test]
fn subscribers_that_stop_reading_are_dropped() {
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |o| o.write_timeout = Duration::from_millis(200));

    // Subscribes, then never reads: the pipe buffer fills up.
    let client = Client::connect(&pipe).unwrap().unwrap();
    let _stalled = client.subscribe().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while fake.subscriber_count() == 0 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut n = 0;
    while fake.subscriber_count() > 0 {
        assert!(std::time::Instant::now() < deadline, "the stalled subscriber was never dropped");
        fake.emit(big_event(n));
        n += 1;
        std::thread::sleep(Duration::from_millis(5));
    }

    // The server is still responsive.
    let mut other = Client::connect(&pipe).unwrap().unwrap();
    other.status().unwrap();
}

#[test]
fn a_flood_on_the_main_pipe_cannot_lock_authorized_clients_out() {
    let fake = FakeBackend::new();
    let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
    let pipe = unique_pipe();
    let mut options = ServerOptions::new(AccessPolicy::for_this_process(None));
    options.hello_timeout = Duration::from_secs(60);
    let _server = ControlServer::bind_with(&pipe, fake.clone(), stop_tx, options).unwrap();

    // Every connection the main pipe serves, held by clients that never
    // say hello, as any interactive user could.
    let _flood: Vec<PipeStream> =
        (0..MAX_CONNECTIONS).map(|_| PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap()).collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Client::connect_to(&pipe).is_ok() {
        assert!(Instant::now() < deadline, "the main pipe never filled up");
        std::thread::sleep(Duration::from_millis(20));
    }

    // An authorized client still gets through, and is obeyed.
    let mut client = Client::connect(&pipe).unwrap().expect("the engine is reachable");
    assert_eq!(client.expect_status(&Request::Disable { unload: false }).unwrap().state, EngineState::Disabled);
    let Response::Ok { .. } = client.request(&Request::Shutdown).unwrap() else { panic!() };
    assert_eq!(stop_rx.recv_timeout(Duration::from_secs(5)).unwrap(), StopReason::Ipc);
}

/// `status` tells an authorized client which accounts may control the
/// engine without elevation, whichever request answered with it.
#[test]
fn authorized_clients_see_the_controller_accounts() {
    let fake = FakeBackend::new();
    let pipe = unique_pipe();
    let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
    let own = fastdpi_sys::admin::current_user_sid().unwrap();
    let policy = AccessPolicy::for_this_process(Some("S-1-5-21-1-2-3-1001"));
    let _server = ControlServer::bind_with(&pipe, fake, stop_tx, ServerOptions::new(policy)).unwrap();
    let expected = [own.as_str(), "S-1-5-21-1-2-3-1001"];
    let mut client = Client::connect(&pipe).unwrap().unwrap();
    assert_eq!(client.status().unwrap().controllers, expected);
    assert_eq!(client.expect_status(&Request::Disable { unload: false }).unwrap().controllers, expected);
    assert_eq!(client.expect_status(&Request::Pause).unwrap().controllers, expected);
    assert_eq!(client.expect_status(&Request::Resume).unwrap().controllers, expected);
    // Through the main pipe as well.
    assert_eq!(Client::connect_to(&pipe).unwrap().unwrap().status().unwrap().controllers, expected);
}

#[test]
fn one_account_holds_only_a_few_main_pipe_connections() {
    let (pipe, _server) = limited_server(FakeBackend::new(), |_| {});
    // Through the main pipe, as an account that cannot open the
    // authorized one would come.
    let mut held: Vec<Client> = (0..MAX_PER_ACCOUNT).map(|_| Client::connect_to(&pipe).unwrap().unwrap()).collect();
    let err = Client::connect_to(&pipe).err().expect("one connection too many");
    let report = crate::error::report(&err);
    assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
    // Those still work, and the authorized pipe has no such limit.
    held[0].status().unwrap();
    Client::connect(&pipe).unwrap().unwrap().status().unwrap();
    // A connection that ends gives its place back.
    drop(held.pop());
    let deadline = Instant::now() + Duration::from_secs(5);
    while let Err(e) = Client::connect_to(&pipe) {
        assert!(Instant::now() < deadline, "{e:#}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn each_account_has_its_own_share_and_unidentified_processes_a_part_of_theirs() {
    let mut holders = Holders::default();
    let alice = Holder::of(Some("S-1-5-21-1-2-3-1001"), Some(10));
    let bob = Holder::of(Some("s-1-5-21-1-2-3-1002"), Some(11));
    assert_eq!(alice, Holder::of(Some("s-1-5-21-1-2-3-1001"), Some(99)), "by account, whatever the process");
    for _ in 0..MAX_PER_ACCOUNT {
        assert!(holders.take(&alice));
    }
    assert!(!holders.take(&alice), "alice's share is full");
    assert!(holders.take(&bob), "bob's is his own");
    // Clients whose account is unknown: one place per process, a few
    // in all, apart from every account's.
    assert!(holders.take(&Holder::Unidentified(Some(20))));
    assert!(!holders.take(&Holder::Unidentified(Some(20))), "one process cannot fill the share alone");
    for pid in 21..20 + MAX_UNIDENTIFIED as u32 {
        assert!(holders.take(&Holder::Unidentified(Some(pid))), "{pid}");
    }
    assert!(!holders.take(&Holder::Unidentified(Some(50))), "the share is full");
    assert!(!holders.take(&Holder::Unidentified(None)));
    assert!(holders.take(&bob), "accounts are unaffected");
    holders.give_back(&Holder::Unidentified(Some(20)));
    assert!(holders.take(&Holder::Unidentified(None)), "a place came back");
    holders.give_back(&Holder::Unidentified(None));
    assert!(holders.take(&Holder::Unidentified(Some(20))));
    holders.give_back(&alice);
    assert!(holders.take(&alice));
    for _ in 0..MAX_PER_ACCOUNT {
        holders.give_back(&alice);
    }
    assert!(!holders.accounts.contains_key("S-1-5-21-1-2-3-1001"), "emptied entries go");
    for pid in 20..20 + MAX_UNIDENTIFIED as u32 {
        holders.give_back(&Holder::Unidentified(Some(pid)));
    }
    assert_eq!(holders.unidentified, 0);
    assert!(holders.processes.is_empty());
}

/// A client that allows only identification is served (as anyone is,
/// with the aggregate status) but its token cannot be believed: it
/// still counts for the account its process runs as, not in the small
/// share of clients whose account cannot be read at all, which it would
/// otherwise help fill for everyone else in it.
#[test]
fn clients_that_allow_only_identification_count_for_their_account() {
    let (pipe, _server) = limited_server(FakeBackend::new(), |_| {});
    let ask = |stream: &mut PipeStream, reader: &mut BufReader<PipeStream>, request: &Request| {
        stream.write_all(ipc::encode(request).as_bytes()).unwrap();
        let line = ipc::read_line(reader, ipc::MAX_RESPONSE_LINE).unwrap().expect("an answer");
        ipc::decode::<Response>(&line).unwrap()
    };
    let held: Vec<_> = (0..MAX_PER_ACCOUNT)
        .map(|_| {
            let mut stream = PipeStream::connect_identify_only(&pipe, Duration::from_secs(2)).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let hello = ask(&mut stream, &mut reader, &Request::Hello { version: PROTOCOL_VERSION });
            assert!(matches!(hello, Response::Hello { .. }), "{hello:?}");
            let Response::Status { status } = ask(&mut stream, &mut reader, &Request::Status) else { panic!() };
            assert!(status.controllers.is_empty(), "not authorized, so not told");
            (stream, reader)
        })
        .collect();
    let err = Client::connect_to(&pipe).err().expect("this account's share is taken");
    let report = crate::error::report(&err);
    assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
    Client::connect(&pipe).unwrap().unwrap().status().unwrap();
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(5);
    while let Err(e) = Client::connect_to(&pipe) {
        assert!(Instant::now() < deadline, "{e:#}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A client may write its first line as ANONYMOUS LOGON, which any
/// process may impersonate, so that its token names another account
/// than its process. It counts for both: moving it out of its own
/// account's share would let one user hold that share several times.
#[cfg(windows)]
#[test]
fn clients_that_write_as_another_account_still_count_for_their_own() {
    let (pipe, _server) = limited_server(FakeBackend::new(), |_| {});
    let hello_as_anonymous = || {
        let mut stream = PipeStream::connect(&pipe, Duration::from_secs(2)).ok()?;
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        // A refused connection may already be closed: the write then
        // fails (broken pipe), which means refused as well.
        stream.write_all_as_anonymous(ipc::encode(&Request::Hello { version: PROTOCOL_VERSION }).as_bytes()).ok()?;
        let line = ipc::read_line(&mut reader, ipc::MAX_RESPONSE_LINE).ok()??;
        matches!(ipc::decode::<Response>(&line).unwrap(), Response::Hello { .. }).then_some((stream, reader))
    };
    let held: Vec<_> =
        (0..MAX_PER_ACCOUNT).map(|i| hello_as_anonymous().unwrap_or_else(|| panic!("connection {i}"))).collect();
    assert!(hello_as_anonymous().is_none(), "the share is full");
    let err = Client::connect_to(&pipe).err().expect("this account's share is taken");
    let report = crate::error::report(&err);
    assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
    Client::connect(&pipe).unwrap().unwrap().status().unwrap();
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(5);
    while let Err(e) = Client::connect_to(&pipe) {
        assert!(Instant::now() < deadline, "{e:#}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn silent_connections_count_for_their_account_from_the_start() {
    let (pipe, _server) = limited_server(FakeBackend::new(), |o| o.hello_timeout = Duration::from_secs(60));
    // They never send a line, so the server never reads their token:
    // the account of the process they come from counts instead.
    let silent: Vec<PipeStream> =
        (0..MAX_PER_ACCOUNT).map(|_| PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap()).collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    let err = loop {
        match Client::connect_to(&pipe) {
            Err(e) => break e,
            Ok(_) => {
                assert!(Instant::now() < deadline, "silent connections took no share of the account");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    let report = crate::error::report(&err);
    assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
    Client::connect(&pipe).unwrap().unwrap().status().unwrap();
    drop(silent);
    let deadline = Instant::now() + Duration::from_secs(5);
    while let Err(e) = Client::connect_to(&pipe) {
        assert!(Instant::now() < deadline, "{e:#}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_taken_authorized_pipe_fails_the_bind_and_frees_the_main_one() {
    let pipe = unique_pipe();
    let squatter = PipeListener::bind(&ipc::authorized_pipe(&pipe)).unwrap();
    let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
    let err = ControlServer::bind(&pipe, FakeBackend::new(), stop_tx.clone()).err().expect("bound beside a squatter");
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
    drop(squatter);
    let _server = ControlServer::bind(&pipe, FakeBackend::new(), stop_tx).unwrap();
}

#[test]
fn event_streams_are_capped() {
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |_| {});
    let streams: Vec<_> =
        (0..MAX_SUBSCRIBERS).map(|_| Client::connect(&pipe).unwrap().unwrap().subscribe().unwrap()).collect();
    let err = Client::connect(&pipe).unwrap().unwrap().subscribe().err().expect("one stream too many");
    assert!(crate::error::report(&err).message.contains("too many"), "{err:#}");
    // Requests still get through, and a slot frees up when a stream ends.
    Client::connect(&pipe).unwrap().unwrap().status().unwrap();
    drop(streams);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match Client::connect(&pipe).unwrap().unwrap().subscribe() {
            Ok(_) => break,
            Err(e) => {
                assert!(std::time::Instant::now() < deadline, "{e:#}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Waits up to 5 s for `fake` to be on (`true`) or off.
fn wait_enabled(fake: &FakeBackend, enabled: bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while fake.is_enabled() != enabled {
        assert!(Instant::now() < deadline, "the engine never turned {}", if enabled { "on" } else { "off" });
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn paused_by_auto() -> EngineState {
    EngineState::Paused { reason: ipc::PAUSED_BY_AUTO.into() }
}

#[test]
fn a_pause_lasts_only_while_its_connection_is_open() {
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |o| o.idle_timeout = Duration::from_millis(300));

    let mut holder = Client::connect(&pipe).unwrap().unwrap();
    assert_eq!(holder.expect_status(&Request::Pause).unwrap().state, paused_by_auto());
    assert!(!fake.is_enabled());
    // Everyone sees why the engine is off.
    assert_eq!(Client::connect(&pipe).unwrap().unwrap().status().unwrap().state, paused_by_auto());

    // A pause outlasts the idle timeout: tuning takes minutes.
    std::thread::sleep(Duration::from_millis(900));
    assert!(!fake.is_enabled(), "the pause ended while its holder waited");

    // The holder goes away without a word, as a closed window or a
    // killed process does: the engine comes back on.
    drop(holder);
    wait_enabled(&fake, true);
    assert_eq!(Client::connect(&pipe).unwrap().unwrap().status().unwrap().state, EngineState::Running);
    assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true"]);
}

#[test]
fn resume_ends_a_pause_and_the_connection_is_served_as_before() {
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |o| o.idle_timeout = Duration::from_millis(300));
    let mut holder = Client::connect(&pipe).unwrap().unwrap();
    holder.expect_status(&Request::Pause).unwrap();
    // Pausing again on the same connection changes nothing.
    assert_eq!(holder.expect_status(&Request::Pause).unwrap().state, paused_by_auto());
    assert_eq!(holder.expect_status(&Request::Resume).unwrap().state, EngineState::Running);
    assert!(fake.is_enabled());
    // Nothing left to resume, and the idle timeout applies again.
    assert_eq!(holder.expect_status(&Request::Resume).unwrap().state, EngineState::Running);
    std::thread::sleep(Duration::from_millis(900));
    assert!(holder.status().is_err(), "an idle connection without a pause is closed");
    assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true"]);
}

#[test]
fn the_engine_comes_back_when_the_last_pause_ends() {
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |_| {});
    let mut first = Client::connect(&pipe).unwrap().unwrap();
    let mut second = Client::connect(&pipe).unwrap().unwrap();
    first.expect_status(&Request::Pause).unwrap();
    assert_eq!(second.expect_status(&Request::Pause).unwrap().state, paused_by_auto());
    drop(first);
    // Gives the server time to see the first one go.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(second.status().unwrap().state, paused_by_auto(), "one pause still holds");
    assert_eq!(second.expect_status(&Request::Resume).unwrap().state, EngineState::Running);
    assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true"]);
}

#[test]
fn a_pause_of_an_engine_that_is_off_leaves_it_off() {
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |_| {});
    let mut client = Client::connect(&pipe).unwrap().unwrap();
    client.expect_status(&Request::Disable { unload: false }).unwrap();
    let mut holder = Client::connect(&pipe).unwrap().unwrap();
    assert_eq!(holder.expect_status(&Request::Pause).unwrap().state, EngineState::Disabled);
    drop(holder);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(client.status().unwrap().state, EngineState::Disabled);
    assert_eq!(*lock(&fake.calls), ["set_enabled false"]);
}

#[test]
fn on_and_off_during_a_pause_win() {
    // `fastdpi on` during a pause: on now, and the pause is over.
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |_| {});
    let mut holder = Client::connect(&pipe).unwrap().unwrap();
    let mut user = Client::connect(&pipe).unwrap().unwrap();
    holder.expect_status(&Request::Pause).unwrap();
    assert_eq!(user.expect_status(&Request::Enable).unwrap().state, EngineState::Running);
    // Then `fastdpi off`: the end of the pause does not undo it.
    assert_eq!(user.expect_status(&Request::Disable { unload: false }).unwrap().state, EngineState::Disabled);
    assert_eq!(holder.expect_status(&Request::Resume).unwrap().state, EngineState::Disabled);
    drop(holder);
    std::thread::sleep(Duration::from_millis(200));
    assert!(!fake.is_enabled());

    // `fastdpi off` (or toggle) while paused: off it stays.
    let fake = FakeBackend::new();
    let (pipe, _server) = limited_server(fake.clone(), |_| {});
    let mut holder = Client::connect(&pipe).unwrap().unwrap();
    let mut user = Client::connect(&pipe).unwrap().unwrap();
    holder.expect_status(&Request::Pause).unwrap();
    assert_eq!(user.expect_status(&Request::Disable { unload: false }).unwrap().state, EngineState::Disabled);
    drop(holder);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(user.status().unwrap().state, EngineState::Disabled);
    assert!(!fake.is_enabled());
}

#[test]
fn only_authorized_clients_pause() {
    let fake = FakeBackend::new();
    let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
    let pipe = unique_pipe();
    let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-0-0-0-1".into()]);
    let _server = ControlServer::bind_with(&pipe, fake.clone(), stop_tx, ServerOptions::new(policy)).unwrap();
    if fastdpi_sys::admin::is_elevated() {
        return;
    }
    let mut client = Client::connect(&pipe).unwrap().unwrap();
    for request in [Request::Pause, Request::Resume] {
        assert_eq!(client.request(&request).unwrap(), Response::Error { message: ipc::DENIED.into() });
    }
    assert!(fake.is_enabled());
}
