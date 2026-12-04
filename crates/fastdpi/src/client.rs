//! IPC client for the background engine (daemon, service or `fastdpi run`).

use crate::error::hinted;
use crate::ipc::{self, PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::{Receiver, RecvTimeoutError};
use fastdpi_engine::{EngineEvent, EngineStatus};
use fastdpi_policy::LearnedEntry;
use fastdpi_sys::pipe::{PIPE_NAME, PipeStream};
use std::io::{self, BufReader};
use std::time::{Duration, Instant};

/// How long to wait for a free pipe instance.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// A connected, handshaken session.
///
/// Requests are answered synchronously on the one pipe handle, so dropping
/// the client disconnects at once and the engine frees the connection.
pub struct Client {
    stream: BufReader<PipeStream>,
    buf: Vec<u8>,
    pub daemon_version: String,
    pub daemon_pid: u32,
}

impl Client {
    /// Connects to the default pipe. `Ok(None)` when no engine is running.
    pub fn connect() -> anyhow::Result<Option<Client>> {
        Self::connect_to(PIPE_NAME, CONNECT_TIMEOUT)
    }

    /// Connects to `name`. `Ok(None)` when nothing listens there.
    pub fn connect_to(name: &str, timeout: Duration) -> anyhow::Result<Option<Client>> {
        let stream = match PipeStream::connect(name, timeout) {
            Ok(s) => s,
            Err(e) if is_not_running(&e) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return Err(hinted(
                    anyhow::anyhow!(
                        "the background engine is busy and did not accept the connection"
                    ),
                    "try again in a moment",
                ));
            }
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context("cannot connect to the background engine")
                );
            }
        };
        let mut client = Client {
            stream: BufReader::new(stream),
            buf: Vec::new(),
            daemon_version: String::new(),
            daemon_pid: 0,
        };
        match client.request(&Request::Hello {
            version: PROTOCOL_VERSION,
        })? {
            Response::Hello {
                version,
                daemon_version,
                pid,
            } => {
                if version != PROTOCOL_VERSION {
                    return Err(hinted(
                        anyhow::anyhow!(
                            "the running engine (fastdpi {daemon_version}, pid {pid}) speaks control protocol v{version}, this fastdpi speaks v{PROTOCOL_VERSION}"
                        ),
                        "restart it with this version: stop the old one (`fastdpi stop`, or end its process), then run `fastdpi on`",
                    ));
                }
                client.daemon_version = daemon_version;
                client.daemon_pid = pid;
                Ok(Some(client))
            }
            Response::Error { message } => Err(anyhow::anyhow!(
                "the engine refused the connection: {message}"
            )),
            other => Err(anyhow::anyhow!("unexpected handshake answer: {other:?}")),
        }
    }

    /// Sends one request and waits for its response.
    pub fn request(&mut self, req: &Request) -> anyhow::Result<Response> {
        ipc::write_message(self.stream.get_mut(), req).map_err(|e| disconnected(e, req))?;
        match ipc::read_message::<_, Response>(&mut self.stream, &mut self.buf) {
            Ok(Some(resp)) => Ok(resp),
            Ok(None) => Err(disconnected(
                io::Error::from(io::ErrorKind::UnexpectedEof),
                req,
            )),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                Err(anyhow::Error::new(e).context(format!(
                    "invalid answer from the background engine to '{}'",
                    req.name()
                )))
            }
            Err(e) => Err(disconnected(e, req)),
        }
    }

    /// Request expecting a status answer.
    pub fn status_request(&mut self, req: &Request) -> anyhow::Result<EngineStatus> {
        match self.request(req)? {
            Response::Status { status } => Ok(status),
            other => Err(unexpected(other, req)),
        }
    }

    pub fn status(&mut self) -> anyhow::Result<EngineStatus> {
        self.status_request(&Request::Status)
    }

    pub fn learned(&mut self) -> anyhow::Result<Vec<LearnedEntry>> {
        match self.request(&Request::Learned)? {
            Response::Learned { entries } => Ok(entries),
            other => Err(unexpected(other, &Request::Learned)),
        }
    }

    /// Request expecting `Ok`; returns its message.
    pub fn ok_request(&mut self, req: &Request) -> anyhow::Result<Option<String>> {
        match self.request(req)? {
            Response::Ok { message } => Ok(message),
            other => Err(unexpected(other, req)),
        }
    }

    /// Turns the session into an event stream (read on a helper thread so
    /// the caller can poll with a timeout).
    pub fn subscribe(mut self) -> anyhow::Result<EventStream> {
        self.ok_request(&Request::Subscribe)?;
        Ok(EventStream {
            lines: spawn_reader(self.stream),
        })
    }
}

/// Live events from [`Client::subscribe`].
pub struct EventStream {
    lines: Receiver<io::Result<Vec<u8>>>,
}

/// One poll of an [`EventStream`].
pub enum StreamItem {
    Event(Box<EngineEvent>),
    /// Nothing within the poll interval.
    Idle,
    /// The engine went away.
    Closed,
}

impl EventStream {
    /// Waits up to `timeout` for the next event. Malformed lines are
    /// skipped (logged at debug).
    pub fn next_timeout(&self, timeout: Duration) -> StreamItem {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(Ok(line)) => match serde_json::from_slice::<EngineEvent>(&line) {
                    Ok(event) => return StreamItem::Event(Box::new(event)),
                    Err(e) => {
                        tracing::debug!("skipping malformed event line: {e}");
                        continue;
                    }
                },
                Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => return StreamItem::Closed,
                Err(RecvTimeoutError::Timeout) => return StreamItem::Idle,
            }
        }
    }
}

/// Reads event lines on a helper thread. The thread owns the only handle:
/// once the receiver is gone it exits at the next line (the server sends
/// keep-alives) and the connection closes.
fn spawn_reader(mut reader: BufReader<PipeStream>) -> Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = crossbeam_channel::bounded(256);
    let spawned = std::thread::Builder::new()
        .name("ipc-reader".into())
        .spawn(move || {
            let mut buf = Vec::new();
            loop {
                match ipc::read_line(&mut reader, &mut buf) {
                    Ok(Some(())) => {
                        if buf.iter().all(u8::is_ascii_whitespace) {
                            continue;
                        }
                        if tx.send(Ok(std::mem::take(&mut buf))).is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        return;
                    }
                }
            }
        });
    if let Err(e) = spawned {
        tracing::warn!("cannot start the IPC reader thread: {e}");
    }
    rx
}

/// True for the errors that mean "no server at this name".
pub fn is_not_running(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::Unsupported | io::ErrorKind::ConnectionRefused
    )
}

fn disconnected(e: io::Error, req: &Request) -> anyhow::Error {
    anyhow::Error::new(e).context(format!(
        "the background engine closed the connection during '{}'",
        req.name()
    ))
}

fn unexpected(resp: Response, req: &Request) -> anyhow::Error {
    match resp {
        Response::Error { message } => anyhow::anyhow!("{message}"),
        other => anyhow::anyhow!("unexpected answer to '{}': {other:?}", req.name()),
    }
}

/// Connects quietly: any failure counts as "not running" (for advisory
/// checks such as the note printed by `fastdpi check`).
pub fn try_status() -> Option<(Client, EngineStatus)> {
    let mut client = Client::connect_to(PIPE_NAME, Duration::from_millis(500)).ok()??;
    let status = client.status().ok()?;
    Some((client, status))
}
