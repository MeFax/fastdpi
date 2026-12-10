//! Accepting pipe connections and serving each one's requests.

use super::access::{identify, reveal_access};
use super::dispatch::STARTING;
use super::quota::{AccountSlot, Holder, Limit, Slot, TOO_MANY_FROM_ACCOUNT};
use super::{Backend, Lane, Lease, Shared, StopReason, handle};
use crate::ipc::{self, PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::{Receiver, RecvTimeoutError};
use fastdpi_engine::EngineEvent;
use fastdpi_sys::pipe::{PeerToken, PipeListener, PipeStream};
use std::io::{self, BufReader, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// How often an idle subscription checks for a departed client.
const SUBSCRIBER_POLL: Duration = Duration::from_millis(250);

pub(super) fn accept_loop(listener: &PipeListener, shared: &Arc<Shared>, lane: Lane) {
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(_) if shared.closing.load(Ordering::Acquire) => return,
            Err(e) => {
                tracing::warn!("control pipe: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // Taken before the thread starts, so a flood of connections cannot
        // start more threads than the limit.
        let Some(slot) = Slot::take(shared, lane.limit()) else {
            tracing::warn!("control pipe: too many connections ({lane:?} pipe), dropping one");
            continue;
        };
        // On the main pipe a connection counts for its account from the
        // start, by the process that opened it: silent clients, which are
        // only identified once they send a line, cannot take more than
        // their share either. Checked again when the client is identified.
        let account = match lane {
            Lane::Authorized => None,
            Lane::Main => {
                let sid = stream.peer_process_account();
                match AccountSlot::take(shared, Holder::of(sid.as_deref(), stream.peer_pid())) {
                    Some(account) => Some(account),
                    None => {
                        tracing::info!(
                            "control pipe: too many connections from {}, dropping one",
                            sid.as_deref().unwrap_or("unidentified clients")
                        );
                        refuse(stream, TOO_MANY_FROM_ACCOUNT);
                        continue;
                    }
                }
            }
        };
        let connection = Connection { shared: shared.clone(), lane, account, token_account: None };
        let spawned = std::thread::Builder::new().name("fastdpi-ipc-conn".into()).spawn(move || {
            let _slot = slot;
            let pid = stream.peer_pid();
            if let Err(e) = connection.serve(stream) {
                tracing::debug!("control pipe: connection from pid {pid:?} ended: {e}");
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("control pipe: cannot start a connection thread: {e}");
        }
    }
}

/// Reads with a deadline for a whole request line rather than for each
/// read, so a client sending one byte at a time cannot hold a connection.
struct DeadlineReader {
    stream: PipeStream,
    deadline: Option<Instant>,
}

impl DeadlineReader {
    /// The next line must be complete within `limit`, or forever (`None`).
    fn expire_in(&mut self, limit: Option<Duration>) {
        self.deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
    }
}

impl io::Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = match self.deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the client sent no complete request in time"));
                }
                Some(left)
            }
            None => None,
        };
        self.stream.set_read_timeout(left)?;
        self.stream.read(buf)
    }
}

struct Connection {
    shared: Arc<Shared>,
    lane: Lane,
    /// The place this connection holds in the share of the main pipe of
    /// the account its process runs as, for as long as it lasts.
    account: Option<AccountSlot>,
    /// Its place in the share of the account of its token, when that is
    /// another one: held as well, not instead, or a client writing as
    /// ANONYMOUS LOGON (which any process may impersonate) would give its
    /// own account's place back and could hold that share again and again.
    token_account: Option<AccountSlot>,
}

/// Answers a client that is not served with `message` (read as the answer
/// to its hello) and hangs up, without waiting on it.
fn refuse(mut stream: PipeStream, message: &str) {
    if stream.set_write_timeout(Some(Duration::from_millis(100))).is_ok() {
        let _ = send(&mut stream, &Response::Error { message: message.into() });
    }
}

impl Connection {
    fn serve(mut self, stream: PipeStream) -> io::Result<()> {
        let options = &self.shared.options;
        let mut writer = stream;
        writer.set_write_timeout(Some(options.write_timeout))?;
        let mut reader = BufReader::new(DeadlineReader { stream: writer.try_clone()?, deadline: None });
        let mut greeted = false;
        // Resolved after the first line: Windows only identifies a pipe
        // client once something has been read from it.
        let mut peer: Option<Option<PeerToken>> = None;
        // This connection's pause: it ends when this function returns,
        // however the client left (or panicking unwinds the thread).
        let mut lease: Option<Lease> = None;
        loop {
            // A pause lasts as long as its client, which says nothing
            // meanwhile: the read waits for the next line or the hang-up.
            let limit = match (greeted, &lease) {
                (false, _) => Some(options.hello_timeout),
                (true, None) => Some(options.idle_timeout),
                (true, Some(_)) => None,
            };
            reader.get_mut().expire_in(limit);
            let Some(line) = ipc::read_line(&mut reader, ipc::MAX_REQUEST_LINE)? else { break };
            let peer = match &mut peer {
                Some(known) => &*known,
                unknown => {
                    let identified = identify(&writer);
                    // Counted again for the account it connected as, when
                    // that is not the one its process runs as, keeping the
                    // place it got by its process. A client whose token
                    // cannot be believed holds only that one.
                    let sid = identified.as_ref().map(|p| p.user_sid.as_str());
                    let holder = sid.map(|sid| Holder::of(Some(sid), None));
                    if self.lane == Lane::Main
                        && let Some(holder) = holder
                        && self.account.as_ref().is_none_or(|slot| slot.holder != holder)
                    {
                        let Some(slot) = AccountSlot::take(&self.shared, holder) else {
                            let who = sid.unwrap_or_default();
                            tracing::info!("control pipe: too many connections from {who}, dropping one");
                            send(&mut writer, &Response::Error { message: TOO_MANY_FROM_ACCOUNT.into() })?;
                            return Ok(());
                        };
                        self.token_account = Some(slot);
                    }
                    &*unknown.insert(identified)
                }
            };
            let authorized = options.policy.authorizes(peer.as_ref());
            let request: Request = match ipc::decode(&line) {
                Ok(request) => request,
                Err(e) => {
                    let message = format!("{} {e}", ipc::MALFORMED_PREFIX);
                    send(&mut writer, &Response::Error { message })?;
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
                ref request if request.refusal().is_some() && !authorized => {
                    let denied = request.refusal().unwrap_or(ipc::DENIED);
                    let who = peer.as_ref().map_or("an unidentified client", |p| p.user_sid.as_str());
                    tracing::info!("control pipe: refused {request:?} from {who} (pid {:?})", writer.peer_pid());
                    send(&mut writer, &Response::Error { message: denied.into() })?;
                }
                Request::Subscribe | Request::Pause | Request::Resume if !self.shared.backend.ready() => {
                    send(&mut writer, &Response::Error { message: STARTING.into() })?;
                }
                Request::Pause => {
                    if lease.is_none() {
                        match self.shared.backend.pause() {
                            Ok(taken) => lease = Some(taken),
                            Err(e) => {
                                send(&mut writer, &Response::Error { message: format!("{e:#}") })?;
                                continue;
                            }
                        }
                    }
                    let status = Response::Status { status: self.shared.backend.status() };
                    send(&mut writer, &reveal_access(status, &options.policy, authorized))?;
                }
                Request::Resume => {
                    drop(lease.take());
                    let status = Response::Status { status: self.shared.backend.status() };
                    send(&mut writer, &reveal_access(status, &options.policy, authorized))?;
                }
                Request::Subscribe => {
                    let Some(_slot) = Slot::take(&self.shared, Limit::Subscribers) else {
                        send(&mut writer, &Response::Error { message: "too many live event streams are open".into() })?;
                        continue;
                    };
                    let events = self.shared.backend.subscribe();
                    send(&mut writer, &Response::Ok { message: None })?;
                    return self.stream_events(writer, events);
                }
                Request::Shutdown => {
                    send(&mut writer, &Response::Ok { message: Some("shutting down".into()) })?;
                    let _ = self.shared.stop.try_send(StopReason::Ipc);
                    return Ok(());
                }
                other => {
                    let response = handle(self.shared.backend.as_ref(), &other);
                    send(&mut writer, &reveal_access(response, &options.policy, authorized))?;
                }
            }
        }
        Ok(())
    }

    /// Writes events until the client goes away, the server closes, or a
    /// write stalls for the write timeout (the client stopped reading: it
    /// is dropped, and the engine's queue sheds events meanwhile).
    fn stream_events(&self, mut writer: PipeStream, events: Receiver<EngineEvent>) -> io::Result<()> {
        loop {
            if self.shared.closing.load(Ordering::Acquire) {
                return Ok(());
            }
            // The client sends nothing after Subscribe: a broken pipe means
            // it left, anything else that it is not a `logs` client.
            if writer.available()? > 0 {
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
