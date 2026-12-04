//! Daemon side of the control protocol (see [`crate::ipc`]).
//!
//! [`ControlServer`] accepts pipe connections and answers requests through a
//! [`Backend`], which is the engine in production and a fake in tests.
//! `Shutdown` is not handled by the backend: it is forwarded to the owner of
//! the server through a stop channel, so whoever started the engine also
//! shuts it down.

use crate::ipc::{self, PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};
use fastdpi_engine::{EngineEvent, EngineStatus};
use fastdpi_policy::LearnedEntry;
use fastdpi_sys::pipe::{PipeListener, PipeStream};
use std::io::{self, BufReader, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// Concurrent connections served; more are dropped right away.
const MAX_CONNECTIONS: usize = 32;
/// How often an idle subscription checks for a departed client.
const SUBSCRIBER_POLL: Duration = Duration::from_millis(250);

/// What the server controls.
pub trait Backend: Send + Sync + 'static {
    /// False while the engine is still starting: requests are refused
    /// (the server is bound before the engine starts, so two engines can
    /// never run at once).
    fn ready(&self) -> bool {
        true
    }
    fn status(&self) -> EngineStatus;
    fn is_enabled(&self) -> bool;
    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()>;
    /// Disables interception and stops the WinDivert driver service.
    fn unload_driver(&self) -> anyhow::Result<bool>;
    /// Switches to a profile by name (resolved in the daemon's data dir).
    fn use_profile(&self, name: &str) -> anyhow::Result<()>;
    /// Re-reads the active profile and plugins.
    fn reload(&self) -> anyhow::Result<()>;
    fn learned(&self) -> Vec<LearnedEntry>;
    fn forget(&self, host: Option<&str>) -> usize;
    fn subscribe(&self) -> Receiver<EngineEvent>;
}

const STARTING: &str = "the engine is still starting";

/// Why an engine host stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// `fastdpi stop` (IPC `Shutdown`).
    Ipc,
    /// Ctrl+C in the foreground.
    CtrlC,
    /// Service control manager (stop / system shutdown).
    #[cfg_attr(not(windows), allow(dead_code))]
    Service,
}

/// Answers one request (everything except `Hello`, `Subscribe` and
/// `Shutdown`, which need the connection).
pub fn handle(backend: &dyn Backend, request: &Request) -> Response {
    if !backend.ready() {
        return Response::Error { message: STARTING.into() };
    }
    let status = |result: anyhow::Result<()>| match result {
        Ok(()) => Response::Status { status: backend.status() },
        Err(e) => Response::Error { message: format!("{e:#}") },
    };
    match request {
        Request::Status => Response::Status { status: backend.status() },
        Request::Enable => status(backend.set_enabled(true)),
        Request::Disable { unload: false } => status(backend.set_enabled(false)),
        Request::Disable { unload: true } => status(backend.unload_driver().map(drop)),
        Request::Toggle => status(backend.set_enabled(!backend.is_enabled())),
        Request::Use { profile } => {
            if !fastdpi_config::is_valid_name(profile) {
                return Response::Error { message: format!("invalid profile name '{profile}'") };
            }
            status(backend.use_profile(profile))
        }
        Request::Reload => status(backend.reload()),
        Request::Learned => Response::Learned { entries: backend.learned() },
        Request::Forget { host } => {
            let removed = backend.forget(host.as_deref());
            let what = if removed == 1 { "entry" } else { "entries" };
            Response::Ok { message: Some(format!("forgot {removed} learned {what}")) }
        }
        Request::Hello { .. } | Request::Subscribe | Request::Shutdown => {
            Response::Error { message: "request not valid here".into() }
        }
    }
}

/// A running pipe server. Dropping it does not stop it; call [`close`].
///
/// [`close`]: ControlServer::close
pub struct ControlServer {
    listener: Arc<PipeListener>,
    closing: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
    /// Binds `pipe` and serves it on a background thread. Fails with
    /// `AddrInUse` when another server owns the name.
    pub fn bind(pipe: &str, backend: Arc<dyn Backend>, stop: Sender<StopReason>) -> io::Result<ControlServer> {
        let listener = Arc::new(PipeListener::bind(pipe)?);
        let closing = Arc::new(AtomicBool::new(false));
        let thread = {
            let listener = listener.clone();
            let closing = closing.clone();
            std::thread::Builder::new()
                .name("fastdpi-ipc".into())
                .spawn(move || accept_loop(&listener, backend, stop, closing))?
        };
        Ok(ControlServer { listener, closing, thread: Some(thread) })
    }

    /// Stops accepting connections and ends subscriptions.
    pub fn close(&mut self) {
        self.closing.store(true, Ordering::Release);
        self.listener.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.close();
    }
}

fn accept_loop(listener: &PipeListener, backend: Arc<dyn Backend>, stop: Sender<StopReason>, closing: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(_) if closing.load(Ordering::Acquire) => return,
            Err(e) => {
                tracing::warn!("control pipe: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if active.load(Ordering::Acquire) >= MAX_CONNECTIONS {
            tracing::warn!("control pipe: too many connections, dropping one");
            continue;
        }
        active.fetch_add(1, Ordering::AcqRel);
        let connection = Connection { backend: backend.clone(), stop: stop.clone(), closing: closing.clone() };
        let active_for_thread = active.clone();
        let spawned = std::thread::Builder::new().name("fastdpi-ipc-conn".into()).spawn(move || {
            if let Err(e) = connection.serve(stream) {
                tracing::debug!("control pipe: connection ended: {e}");
            }
            active_for_thread.fetch_sub(1, Ordering::AcqRel);
        });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct Connection {
    backend: Arc<dyn Backend>,
    stop: Sender<StopReason>,
    closing: Arc<AtomicBool>,
}

impl Connection {
    fn serve(self, stream: PipeStream) -> io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        let mut greeted = false;
        while let Some(line) = ipc::read_line(&mut reader, ipc::MAX_REQUEST_LINE)? {
            let request: Request = match serde_json::from_str(line.trim_end()) {
                Ok(request) => request,
                Err(e) => {
                    send(&mut writer, &Response::Error { message: format!("malformed request: {e}") })?;
                    return Ok(());
                }
            };
            match request {
                Request::Hello { version } => {
                    let hello = Response::Hello {
                        version: PROTOCOL_VERSION,
                        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                        pid: std::process::id(),
                    };
                    send(&mut writer, &hello)?;
                    if version != PROTOCOL_VERSION {
                        // The client reports the mismatch; nothing else is safe.
                        return Ok(());
                    }
                    greeted = true;
                }
                _ if !greeted => {
                    send(&mut writer, &Response::Error { message: "expected a hello first".into() })?;
                    return Ok(());
                }
                Request::Subscribe if !self.backend.ready() => {
                    send(&mut writer, &Response::Error { message: STARTING.into() })?;
                }
                Request::Subscribe => {
                    let events = self.backend.subscribe();
                    send(&mut writer, &Response::Ok { message: None })?;
                    return self.stream_events(reader, writer, events);
                }
                Request::Shutdown => {
                    send(&mut writer, &Response::Ok { message: Some("shutting down".into()) })?;
                    let _ = self.stop.try_send(StopReason::Ipc);
                    return Ok(());
                }
                other => send(&mut writer, &handle(self.backend.as_ref(), &other))?,
            }
        }
        Ok(())
    }

    /// Writes events until the client goes away or the server closes.
    fn stream_events(
        &self,
        mut reader: BufReader<PipeStream>,
        mut writer: PipeStream,
        events: Receiver<EngineEvent>,
    ) -> io::Result<()> {
        // The client never sends anything after Subscribe: a read returning
        // means it disconnected.
        let departed = Arc::new(AtomicBool::new(false));
        {
            let departed = departed.clone();
            std::thread::Builder::new().name("fastdpi-ipc-watch".into()).spawn(move || {
                let mut sink = [0u8; 256];
                while let Ok(n) = io::Read::read(&mut reader, &mut sink) {
                    if n == 0 {
                        break;
                    }
                }
                departed.store(true, Ordering::Release);
            })?;
        }
        loop {
            if departed.load(Ordering::Acquire) || self.closing.load(Ordering::Acquire) {
                return Ok(());
            }
            match events.recv_timeout(SUBSCRIBER_POLL) {
                Ok(event) => send(&mut writer, &event)?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    }
}

fn send<T: serde::Serialize>(writer: &mut PipeStream, message: &T) -> io::Result<()> {
    writer.write_all(ipc::encode(message).as_bytes())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::client::Client;
    use fastdpi_engine::{EngineState, EventKind, Stats};
    use std::sync::{Mutex, MutexGuard};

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
            learned.retain(|e| host.is_some_and(|h| h != e.host));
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
            home_explicit: true,
            pipe: pipe.to_string(),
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
        let Response::Ok { message } = handle(fake.as_ref(), &Request::Forget { host: Some("a.example".into()) })
        else {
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
}
