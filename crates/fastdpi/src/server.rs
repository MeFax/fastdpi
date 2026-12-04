//! IPC server: accepts control connections on the pipe and dispatches
//! requests to a [`Control`] implementation (the engine in production, a
//! fake in tests).

use crate::ipc::{self, PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::{Receiver, RecvTimeoutError};
use fastdpi_engine::{EngineEvent, EngineStatus};
use fastdpi_policy::LearnedEntry;
use fastdpi_sys::pipe::{PipeListener, PipeStream};
use std::io::{self, BufReader, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// Concurrent control connections (each is one thread).
const MAX_CONNECTIONS: usize = 32;
/// How often an idle event stream checks for shutdown.
const STREAM_POLL: Duration = Duration::from_millis(500);
/// Idle time after which an event stream writes a keep-alive line.
const KEEPALIVE: Duration = Duration::from_secs(2);

/// What the server can do with the engine.
pub trait Control: Send + Sync + 'static {
    fn status(&self) -> EngineStatus;
    fn is_enabled(&self) -> bool;
    fn set_enabled(&self, enabled: bool) -> Result<(), String>;
    /// Disables and stops the WinDivert driver service.
    fn unload_driver(&self) -> Result<bool, String>;
    /// Switches to the profile `name` (validated by the caller).
    fn use_profile(&self, name: &str) -> Result<(), String>;
    /// Re-reads the active profile and plugins.
    fn reload(&self) -> Result<(), String>;
    fn learned(&self) -> Vec<LearnedEntry>;
    fn forget(&self, host: Option<&str>) -> usize;
    fn subscribe(&self) -> Receiver<EngineEvent>;
    fn request_shutdown(&self);
    fn shutting_down(&self) -> bool;
}

/// Answers one request (everything but `subscribe`, which needs the
/// connection).
pub fn handle(ctrl: &dyn Control, req: Request) -> Response {
    let status = |r: Result<(), String>| match r {
        Ok(()) => Response::Status {
            status: ctrl.status(),
        },
        Err(message) => Response::Error { message },
    };
    match req {
        Request::Hello { .. } => hello(),
        Request::Status => Response::Status {
            status: ctrl.status(),
        },
        Request::Enable => status(ctrl.set_enabled(true)),
        Request::Disable { unload: false } => status(ctrl.set_enabled(false)),
        Request::Disable { unload: true } => status(ctrl.unload_driver().map(|_| ())),
        Request::Toggle => status(ctrl.set_enabled(!ctrl.is_enabled())),
        Request::Use { profile } => {
            if !fastdpi_config::is_valid_name(&profile) {
                return Response::error(format!(
                    "invalid profile name '{profile}' (use letters, digits, '-' and '_')"
                ));
            }
            status(ctrl.use_profile(&profile))
        }
        Request::Reload => status(ctrl.reload()),
        Request::Learned => Response::Learned {
            entries: ctrl.learned(),
        },
        Request::Forget { host } => {
            let host = host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase());
            if host.as_deref().is_some_and(str::is_empty) {
                return Response::error("empty host name");
            }
            let n = ctrl.forget(host.as_deref());
            Response::ok_msg(match (&host, n) {
                (Some(h), 0) => format!("{h} was not learned"),
                (Some(h), _) => format!("forgot {h}"),
                (None, 1) => "forgot 1 host".to_owned(),
                (None, n) => format!("forgot {n} hosts"),
            })
        }
        Request::Shutdown => {
            ctrl.request_shutdown();
            Response::ok_msg("shutting down")
        }
        Request::Subscribe => Response::error("subscribe is only valid on its own connection"),
    }
}

fn hello() -> Response {
    Response::Hello {
        version: PROTOCOL_VERSION,
        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
    }
}

/// A running accept loop.
pub struct Server {
    listener: Arc<PipeListener>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Serves `listener` on a background thread.
    pub fn start(listener: PipeListener, ctrl: Arc<dyn Control>) -> io::Result<Server> {
        let listener = Arc::new(listener);
        let accept = Arc::clone(&listener);
        let thread = std::thread::Builder::new()
            .name("ipc-accept".into())
            .spawn(move || accept_loop(&accept, &ctrl))?;
        Ok(Server {
            listener,
            thread: Some(thread),
        })
    }

    /// Stops accepting (existing connections finish on their own).
    pub fn stop(&mut self) {
        self.listener.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(listener: &PipeListener, ctrl: &Arc<dyn Control>) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok(s) => s,
            Err(_) if listener.is_closed() => return,
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => return,
            Err(e) => {
                tracing::warn!("control pipe: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        if active.load(Ordering::Acquire) >= MAX_CONNECTIONS {
            let mut stream = stream;
            let _ = ipc::write_message(
                &mut stream,
                &Response::error("too many control connections"),
            );
            continue;
        }
        active.fetch_add(1, Ordering::AcqRel);
        let ctrl = Arc::clone(ctrl);
        let counter = Arc::clone(&active);
        let spawned = std::thread::Builder::new()
            .name("ipc-conn".into())
            .spawn(move || {
                struct Release(Arc<AtomicUsize>);
                impl Drop for Release {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _release = Release(counter);
                serve_connection(stream, &*ctrl);
            });
        if let Err(e) = spawned {
            active.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!("control pipe: cannot start a connection thread: {e}");
        }
    }
}

/// Serves one client until it disconnects.
fn serve_connection(stream: PipeStream, ctrl: &dyn Control) {
    let peer = stream.peer_pid().unwrap_or(0);
    let reader = match stream.try_clone() {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("control pipe: cannot clone connection: {e}");
            return;
        }
    };
    let mut reader = BufReader::new(reader);
    let mut writer = stream;
    let mut buf = Vec::new();
    let mut greeted = false;
    loop {
        let req: Request = match ipc::read_message(&mut reader, &mut buf) {
            Ok(Some(req)) => req,
            Ok(None) => return,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                tracing::debug!(peer, "control pipe: malformed request: {e}");
                let _ = ipc::write_message(
                    &mut writer,
                    &Response::error(format!("malformed request: {e}")),
                );
                return;
            }
            Err(_) => return,
        };
        tracing::debug!(peer, cmd = req.name(), "control request");
        if !greeted {
            match req {
                Request::Hello { version } => {
                    if ipc::write_message(&mut writer, &hello()).is_err()
                        || version != PROTOCOL_VERSION
                    {
                        return;
                    }
                    greeted = true;
                    continue;
                }
                _ => {
                    let _ =
                        ipc::write_message(&mut writer, &Response::error("expected hello first"));
                    return;
                }
            }
        }
        match req {
            Request::Subscribe => {
                drop(reader);
                if ipc::write_message(&mut writer, &Response::ok_msg("subscribed")).is_ok() {
                    stream_events(writer, ctrl);
                }
                return;
            }
            Request::Shutdown => {
                let _ = ipc::write_message(&mut writer, &Response::ok_msg("shutting down"));
                tracing::info!(peer, "shutdown requested over the control pipe");
                ctrl.request_shutdown();
                return;
            }
            other => {
                let name = other.name();
                let resp =
                    catch_unwind(AssertUnwindSafe(|| handle(ctrl, other))).unwrap_or_else(|_| {
                        tracing::error!(peer, cmd = name, "control request panicked");
                        Response::error(format!("internal error while handling '{name}'"))
                    });
                if ipc::write_message(&mut writer, &resp).is_err() {
                    return;
                }
            }
        }
    }
}

/// Writes events until the client disconnects or the engine stops.
///
/// While no events flow a blank keep-alive line is written every
/// [`KEEPALIVE`], which is how a vanished client is noticed (the write
/// fails) without keeping a second, blocked handle on the connection.
fn stream_events(mut writer: PipeStream, ctrl: &dyn Control) {
    let events = ctrl.subscribe();
    let mut idle = Duration::ZERO;
    loop {
        match events.recv_timeout(STREAM_POLL) {
            Ok(event) => {
                idle = Duration::ZERO;
                if ipc::write_message(&mut writer, &event).is_err() {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if ctrl.shutting_down() {
                    return;
                }
                idle += STREAM_POLL;
                if idle >= KEEPALIVE {
                    idle = Duration::ZERO;
                    if writer
                        .write_all(
                            b"
",
                        )
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::client::{Client, StreamItem};
    use crossbeam_channel::Sender;
    use fastdpi_engine::{EngineState, EventKind, Stats};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    /// In-memory engine stand-in.
    pub(crate) struct Fake {
        pub enabled: AtomicBool,
        pub profile: Mutex<String>,
        pub learned: Mutex<Vec<LearnedEntry>>,
        pub subscribers: Mutex<Vec<Sender<EngineEvent>>>,
        pub shutdown: AtomicBool,
        pub unloads: AtomicUsize,
    }

    impl Fake {
        pub(crate) fn new() -> Arc<Fake> {
            Arc::new(Fake {
                enabled: AtomicBool::new(true),
                profile: Mutex::new("default".into()),
                learned: Mutex::new(vec![
                    LearnedEntry::new("discord.com", 1),
                    LearnedEntry::new("youtube.com", 2),
                ]),
                subscribers: Mutex::new(Vec::new()),
                shutdown: AtomicBool::new(false),
                unloads: AtomicUsize::new(0),
            })
        }

        fn emit(&self, kind: EventKind, host: &str) {
            let event = EngineEvent {
                ts_ms: 1,
                kind,
                protocol: Some("tls".into()),
                host: Some(host.into()),
                app: Some("chrome.exe".into()),
                strategy: Some("split(1)".into()),
                level: Some(0),
                detail: String::new(),
            };
            for tx in self.subscribers.lock().unwrap().iter() {
                let _ = tx.try_send(event.clone());
            }
        }
    }

    impl Control for Fake {
        fn status(&self) -> EngineStatus {
            EngineStatus {
                state: if self.enabled.load(Ordering::SeqCst) {
                    EngineState::Running
                } else {
                    EngineState::Disabled
                },
                profile: self.profile.lock().unwrap().clone(),
                uptime_secs: 5,
                stats: Stats::default(),
                windivert: None,
                plugins: vec![],
                workers: 2,
            }
        }
        fn is_enabled(&self) -> bool {
            self.enabled.load(Ordering::SeqCst)
        }
        fn set_enabled(&self, enabled: bool) -> Result<(), String> {
            self.enabled.store(enabled, Ordering::SeqCst);
            Ok(())
        }
        fn unload_driver(&self) -> Result<bool, String> {
            self.enabled.store(false, Ordering::SeqCst);
            self.unloads.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }
        fn use_profile(&self, name: &str) -> Result<(), String> {
            if name == "missing" {
                return Err("profile 'missing' not found".into());
            }
            *self.profile.lock().unwrap() = name.to_owned();
            Ok(())
        }
        fn reload(&self) -> Result<(), String> {
            Ok(())
        }
        fn learned(&self) -> Vec<LearnedEntry> {
            self.learned.lock().unwrap().clone()
        }
        fn forget(&self, host: Option<&str>) -> usize {
            let mut learned = self.learned.lock().unwrap();
            let before = learned.len();
            match host {
                Some(h) => learned.retain(|e| e.host != h),
                None => learned.clear(),
            }
            before - learned.len()
        }
        fn subscribe(&self) -> Receiver<EngineEvent> {
            let (tx, rx) = crossbeam_channel::bounded(64);
            self.subscribers.lock().unwrap().push(tx);
            rx
        }
        fn request_shutdown(&self) {
            self.shutdown.store(true, Ordering::SeqCst);
        }
        fn shutting_down(&self) -> bool {
            self.shutdown.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn handle_state_changes_return_status() {
        let fake = Fake::new();
        let ctrl: &dyn Control = &*fake;
        match handle(ctrl, Request::Toggle) {
            Response::Status { status } => assert_eq!(status.state, EngineState::Disabled),
            other => panic!("{other:?}"),
        }
        match handle(ctrl, Request::Enable) {
            Response::Status { status } => assert_eq!(status.state, EngineState::Running),
            other => panic!("{other:?}"),
        }
        match handle(ctrl, Request::Disable { unload: true }) {
            Response::Status { status } => assert_eq!(status.state, EngineState::Disabled),
            other => panic!("{other:?}"),
        }
        assert_eq!(fake.unloads.load(Ordering::SeqCst), 1);
        match handle(
            ctrl,
            Request::Use {
                profile: "turkey".into(),
            },
        ) {
            Response::Status { status } => assert_eq!(status.profile, "turkey"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn handle_rejects_bad_input() {
        let fake = Fake::new();
        let ctrl: &dyn Control = &*fake;
        let bad_name = handle(
            ctrl,
            Request::Use {
                profile: r"..\..\evil".into(),
            },
        );
        assert!(matches!(bad_name, Response::Error { .. }), "{bad_name:?}");
        let missing = handle(
            ctrl,
            Request::Use {
                profile: "missing".into(),
            },
        );
        assert_eq!(missing, Response::error("profile 'missing' not found"));
        assert!(matches!(
            handle(
                ctrl,
                Request::Forget {
                    host: Some("  ".into())
                }
            ),
            Response::Error { .. }
        ));
        assert!(matches!(
            handle(ctrl, Request::Subscribe),
            Response::Error { .. }
        ));
    }

    #[test]
    fn handle_forget_and_learned() {
        let fake = Fake::new();
        let ctrl: &dyn Control = &*fake;
        match handle(ctrl, Request::Learned) {
            Response::Learned { entries } => assert_eq!(entries.len(), 2),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            handle(
                ctrl,
                Request::Forget {
                    host: Some("Discord.COM.".into())
                }
            ),
            Response::ok_msg("forgot discord.com")
        );
        assert_eq!(
            handle(
                ctrl,
                Request::Forget {
                    host: Some("x.com".into())
                }
            ),
            Response::ok_msg("x.com was not learned")
        );
        assert_eq!(
            handle(ctrl, Request::Forget { host: None }),
            Response::ok_msg("forgot 1 host")
        );
        assert_eq!(
            handle(ctrl, Request::Shutdown),
            Response::ok_msg("shutting down")
        );
        assert!(fake.shutting_down());
    }

    fn unique_pipe(tag: &str) -> String {
        format!(
            r"\\.\pipe\fastdpi-test-{tag}-{}-{}",
            std::process::id(),
            crate::timefmt::now_ms()
        )
    }

    #[cfg(windows)]
    #[test]
    fn end_to_end_over_a_real_pipe() {
        let name = unique_pipe("e2e");
        let fake = Fake::new();
        let listener = PipeListener::bind(&name).expect("bind");
        let mut server = Server::start(listener, fake.clone() as Arc<dyn Control>).unwrap();

        let mut client = Client::connect_to(&name, Duration::from_secs(2))
            .unwrap()
            .expect("server is running");
        assert_eq!(client.daemon_pid, std::process::id());
        assert_eq!(client.daemon_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(client.status().unwrap().state, EngineState::Running);
        let after = client.status_request(&Request::Toggle).unwrap();
        assert_eq!(after.state, EngineState::Disabled);
        assert_eq!(client.learned().unwrap().len(), 2);
        let err = client
            .status_request(&Request::Use {
                profile: "missing".into(),
            })
            .unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        drop(client);

        // Event streaming.
        let stream = Client::connect_to(&name, Duration::from_secs(2))
            .unwrap()
            .unwrap()
            .subscribe()
            .unwrap();
        // Wait until the server registered the subscriber.
        for _ in 0..100 {
            if !fake.subscribers.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        fake.emit(EventKind::Desync, "discord.com");
        match stream.next_timeout(Duration::from_secs(5)) {
            StreamItem::Event(e) => {
                assert_eq!(e.kind, EventKind::Desync);
                assert_eq!(e.host.as_deref(), Some("discord.com"));
            }
            StreamItem::Idle => panic!("no event"),
            StreamItem::Closed => panic!("stream closed"),
        }
        assert!(matches!(
            stream.next_timeout(Duration::from_millis(50)),
            StreamItem::Idle
        ));

        // Shutdown over the pipe.
        let mut client = Client::connect_to(&name, Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(
            client.ok_request(&Request::Shutdown).unwrap().as_deref(),
            Some("shutting down")
        );
        assert!(fake.shutting_down());
        server.stop();
        // The subscribed stream ends once the server notices the shutdown.
        let mut closed = false;
        for _ in 0..40 {
            if matches!(
                stream.next_timeout(Duration::from_millis(250)),
                StreamItem::Closed
            ) {
                closed = true;
                break;
            }
        }
        assert!(closed, "event stream should close after shutdown");
        assert!(
            Client::connect_to(&name, Duration::from_millis(200))
                .unwrap()
                .is_none()
        );
    }

    #[cfg(windows)]
    #[test]
    fn server_requires_hello_and_rejects_garbage() {
        use std::io::{BufRead as _, Write as _};
        let name = unique_pipe("proto");
        let fake = Fake::new();
        let listener = PipeListener::bind(&name).expect("bind");
        let mut server = Server::start(listener, fake as Arc<dyn Control>).unwrap();

        let read_reply = |stream: &PipeStream| {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            serde_json::from_str::<Response>(&line).unwrap()
        };

        let mut s = PipeStream::connect(&name, Duration::from_secs(2)).unwrap();
        s.write_all(b"{\"cmd\":\"status\"}\n").unwrap();
        assert_eq!(read_reply(&s), Response::error("expected hello first"));

        let mut s = PipeStream::connect(&name, Duration::from_secs(2)).unwrap();
        s.write_all(b"this is not json\n").unwrap();
        assert!(matches!(read_reply(&s), Response::Error { .. }));

        let mut s = PipeStream::connect(&name, Duration::from_secs(2)).unwrap();
        s.write_all(b"{\"cmd\":\"hello\",\"version\":999}\n")
            .unwrap();
        match read_reply(&s) {
            Response::Hello { version, .. } => assert_eq!(version, PROTOCOL_VERSION),
            other => panic!("{other:?}"),
        }
        server.stop();
    }
}
