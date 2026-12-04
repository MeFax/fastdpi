//! CLI side of the control protocol (see [`crate::ipc`]).

use crate::error::Failure;
use crate::ipc::{self, PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::RecvTimeoutError;
use fastdpi_engine::{EngineEvent, EngineStatus};
use fastdpi_sys::pipe::PipeStream;
use std::io::{self, BufReader, Write};
use std::time::Duration;

/// Waiting for a free pipe instance.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Waiting for the hello answer.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Waiting for any other answer (profile switches compile host lists and
/// unloading the driver waits for the service to stop).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A connection to a running daemon.
///
/// Each answer is read on a short-lived thread so it can time out; the
/// reader comes back afterwards, so dropping the client closes every
/// handle and the daemon sees the disconnect right away.
pub struct Client {
    writer: PipeStream,
    /// None after a timed-out read (the connection is unusable then).
    reader: Option<BufReader<PipeStream>>,
    pub daemon_version: String,
    pub daemon_pid: u32,
}

impl Client {
    /// Connects and exchanges hellos. `Ok(None)` when no daemon is running.
    pub fn connect(pipe: &str) -> anyhow::Result<Option<Client>> {
        let stream = match PipeStream::connect(pipe, CONNECT_TIMEOUT) {
            Ok(stream) => stream,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return Err(Failure::new("the fastdpi engine is busy and did not accept the connection")
                    .hint("try again in a moment")
                    .into());
            }
            Err(e) => return Err(anyhow::Error::from(e).context("cannot connect to the fastdpi engine")),
        };
        let reader = Some(BufReader::new(stream.try_clone()?));
        let mut client = Client { writer: stream, reader, daemon_version: String::new(), daemon_pid: 0 };
        client.send(&Request::Hello { version: PROTOCOL_VERSION })?;
        match client.receive(HELLO_TIMEOUT)? {
            Response::Hello { version, daemon_version, pid } => {
                if version != PROTOCOL_VERSION {
                    return Err(Failure::new(format!(
                        "the running engine (fastdpi {daemon_version}) speaks protocol v{version}, this CLI speaks v{PROTOCOL_VERSION}"
                    ))
                    .hint("restart it with this version: `fastdpi stop` then `fastdpi on` (or restart the service)")
                    .into());
                }
                client.daemon_version = daemon_version;
                client.daemon_pid = pid;
                Ok(Some(client))
            }
            Response::Error { message } => {
                Err(Failure::new(format!("the engine refused the connection: {message}")).into())
            }
            other => Err(Failure::new(format!("unexpected answer to hello: {other:?}")).into()),
        }
    }

    /// Connects or fails with "fastdpi is not running" (exit code 3).
    pub fn connect_running(pipe: &str) -> anyhow::Result<Client> {
        Client::connect(pipe)?.ok_or_else(|| Failure::not_running().into())
    }

    /// Sends one request and waits for its response.
    pub fn request(&mut self, request: &Request) -> anyhow::Result<Response> {
        self.send(request)?;
        self.receive(REQUEST_TIMEOUT)
    }

    /// Sends a request whose answer is the engine status (errors become
    /// failures).
    pub fn expect_status(&mut self, request: &Request) -> anyhow::Result<EngineStatus> {
        match self.request(request)? {
            Response::Status { status } => Ok(status),
            Response::Error { message } => Err(refusal(message)),
            other => Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
        }
    }

    pub fn status(&mut self) -> anyhow::Result<EngineStatus> {
        self.expect_status(&Request::Status)
    }

    /// Subscribes to live events; the iterator ends when the engine stops.
    pub fn subscribe(mut self) -> anyhow::Result<Events> {
        match self.request(&Request::Subscribe)? {
            Response::Ok { .. } => {
                let reader = self.reader.take().ok_or_else(|| lost(None))?;
                Ok(Events { _writer: self.writer, reader })
            }
            Response::Error { message } => Err(refusal(message)),
            other => Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
        }
    }

    fn send(&mut self, request: &Request) -> anyhow::Result<()> {
        self.writer.write_all(ipc::encode(request).as_bytes()).map_err(|e| lost(Some(e)))
    }

    fn receive(&mut self, timeout: Duration) -> anyhow::Result<Response> {
        let mut reader = self.reader.take().ok_or_else(|| lost(None))?;
        let (tx, rx) = crossbeam_channel::bounded(1);
        std::thread::Builder::new().name("fastdpi-ipc-read".into()).spawn(move || {
            let line = ipc::read_line(&mut reader, ipc::MAX_RESPONSE_LINE);
            let _ = tx.send((line, reader));
        })?;
        let line = match rx.recv_timeout(timeout) {
            Ok((Ok(Some(line)), reader)) => {
                self.reader = Some(reader);
                line
            }
            Ok((Ok(None), _)) => return Err(lost(None)),
            Ok((Err(e), _)) => return Err(lost(Some(e))),
            Err(RecvTimeoutError::Disconnected) => return Err(lost(None)),
            Err(RecvTimeoutError::Timeout) => {
                return Err(Failure::new(format!("the engine did not answer within {}s", timeout.as_secs()))
                    .hint("check its log with `fastdpi doctor`, or restart it: `fastdpi stop` then `fastdpi on`")
                    .into());
            }
        };
        serde_json::from_str(line.trim_end())
            .map_err(|e| Failure::new(format!("the engine sent an unreadable answer: {e}")).into())
    }
}

/// The failure for an error answer; refused state changes get a hint.
pub fn refusal(message: String) -> anyhow::Error {
    if message.starts_with(ipc::DENIED) {
        return Failure::new(message)
            .hint("run it from an elevated terminal, or as the user who started the engine")
            .into();
    }
    Failure::new(message).into()
}

fn lost(error: Option<io::Error>) -> anyhow::Error {
    let detail = error.map(|e| format!(" ({e})")).unwrap_or_default();
    Failure::new(format!("lost the connection to the fastdpi engine{detail}")).into()
}

/// Live engine events (blocking iterator; ends when the engine stops).
pub struct Events {
    _writer: PipeStream,
    reader: BufReader<PipeStream>,
}

impl Iterator for Events {
    type Item = anyhow::Result<EngineEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let line = match ipc::read_line(&mut self.reader, ipc::MAX_RESPONSE_LINE) {
                Ok(Some(line)) => line,
                Ok(None) => return None,
                Err(e) => return Some(Err(lost(Some(e)))),
            };
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            return Some(serde_json::from_str(line).map_err(|e| anyhow::anyhow!("unreadable event: {e}")));
        }
    }
}
