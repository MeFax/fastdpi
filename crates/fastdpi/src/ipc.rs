//! Control protocol between the CLI and the daemon/service.
//!
//! Transport: `fastdpi_sys::pipe`
//! (`\\.\pipe\ProtectedPrefix\Administrators\fastdpi`, a name only SYSTEM
//! and elevated administrators can create), newline-delimited JSON. The
//! client first checks who serves the pipe (owned by SYSTEM or the
//! Administrators group, served by an elevated process; see
//! `fastdpi_sys::pipe::judge_server`) and believes nothing from any other
//! server. It then sends one [`Request`] line and reads one [`Response`]
//! line; for [`Request::Subscribe`] the server then keeps writing one
//! `EngineEvent` JSON per line until the client disconnects.
//!
//! Requests only reference profiles *by name* (resolved inside the daemon's
//! protected data directory), never file paths, so a non-elevated client
//! cannot make the elevated daemon load attacker-controlled files.
//!
//! # Who may do what
//!
//! The pipe admits SYSTEM, administrators and interactive users. A client is
//! *authorized* when its process is elevated, or runs as the account that
//! started the engine (the daemon's own account, or the user who ran
//! `fastdpi on` / `fastdpi service install`, passed as `--controller`). The
//! server reads the client's account from the token it connected with, not
//! from its PID, which could be reused.
//!
//! * Every client may read the aggregate state: `Hello` and `Status`
//!   (state, profile, counters, plugins, driver). Authorized clients also
//!   get the controller accounts in it (`EngineStatus::controllers`), so an
//!   administrator who approved `fastdpi on` for a standard user sees that
//!   grant.
//! * Per-host detail is for authorized clients only
//!   ([`Request::reveals_hosts`]): `Learned` lists the hosts auto mode has
//!   seen and `Subscribe` streams events naming the hosts being connected
//!   to, which on a shared computer are other users' browsing. Others get
//!   [`DENIED_DETAILS`].
//! * Requests that *change* the engine ([`Request::changes_state`]:
//!   enable, disable, unload, toggle, pause, resume, use, reload, forget,
//!   shutdown) are refused with [`DENIED`] unless the client is authorized.
//!
//! # Pauses
//!
//! `fastdpi auto` keeps the background engine off while it tunes with a
//! *pause*, a lease held by its connection rather than an `off` it would
//! have to undo: [`Request::Pause`] turns the engine off, and it comes back
//! on as soon as that connection closes, whatever ends it (the
//! [`Request::Resume`] that `auto` sends when it is done, its window being
//! closed, the process being killed or crashing), so no way out of `auto`
//! leaves the bypass off. While a pause holds, `Status` reports the engine
//! as paused with the reason [`PAUSED_BY_AUTO`], and its connection is
//! exempt from the idle timeout (see "Limits").
//!
//! * A pause of an engine that is off already changes nothing, and the
//!   engine stays off when it ends.
//! * Several pauses (another `auto`, or the same connection pausing again)
//!   share one: the engine comes back on when the last one ends.
//! * `Enable`, `Disable`, `Toggle` (`fastdpi on`, `off`, `toggle`, and the
//!   hotkey) during a pause win: they end every pause, so the engine stays
//!   as they left it when `auto` finishes.
//! * An engine older than pauses answers `Pause` with an error starting
//!   with [`MALFORMED_PREFIX`]; `auto` then falls back to `Disable` and
//!   `Enable`, which only it can undo.
//!
//! The same detail on disk is out of other accounts' reach as well: the
//! default data directory keeps `state` (learned hosts) and `logs` readable
//! by SYSTEM and administrators only (see `datadir.rs`).
//!
//! # Limits
//!
//! The hello line must arrive within 5 s of connecting, and every later
//! request line within 30 s of the previous answer (except while the
//! connection holds a pause); a client that stays silent or dribbles bytes
//! is disconnected. A write that cannot complete
//! for 5 s (a client that stops reading, typically a stalled `logs` stream)
//! drops that client.
//!
//! The server keeps a second pipe for authorized clients,
//! [`authorized_pipe`] (`…\fastdpi-authorized`), which the system lets only
//! SYSTEM, elevated administrators and the controller accounts open; the
//! CLI tries it first and falls back to the main pipe when it is refused.
//! Every other account is turned away before the server spends anything on
//! it, so no number of connections from other users can keep `off`, `stop`
//! or `logs` from getting through. The server still checks every client's
//! token on both pipes.
//!
//! The main pipe serves at most 32 connections at once, and at most 4 per
//! account: a connection counts from the moment it is accepted, for the
//! account of the process that opened it (a client is only identified by
//! its token once it has sent a line, and silent clients must not get
//! around the limit), and again for the account of its token once it is
//! identified, if that differs (it then holds both places: writing as
//! ANONYMOUS LOGON, which any process may impersonate, frees nothing of its
//! own account's share); a client whose token cannot be believed
//! (it allows only identification) stays counted for its process's account.
//! Clients whose account cannot be read at all, from their token or their
//! process, share 4 more, at most 1 per process. The authorized pipe serves
//! at most 16. At most 8 live event streams run at once.

use fastdpi_engine::EngineStatus;
use fastdpi_policy::LearnedEntry;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

/// The pipe that only authorized clients can open, next to `pipe` (see
/// "Limits" in the module docs).
pub fn authorized_pipe(pipe: &str) -> String {
    format!("{pipe}-authorized")
}

/// Start of every error refusing a request for lack of rights.
pub const DENIED_PREFIX: &str = "permission denied:";

/// The error answering a state change the client may not make.
pub const DENIED: &str = "permission denied: only an elevated (administrator) process or the account that started \
                          the engine can change it";

/// Start of the error answering a line that is not a request this server
/// knows (an older engine says so about requests added since).
pub const MALFORMED_PREFIX: &str = "malformed request:";

/// The reason in the paused state while a [`Request::Pause`] holds.
pub const PAUSED_BY_AUTO: &str = "by fastdpi auto";

/// The error answering a request for per-host detail the client may not see.
pub const DENIED_DETAILS: &str = "permission denied: only an elevated (administrator) process or the account that \
                                  started the engine can see which hosts it handles";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Hello {
        version: u32,
    },
    Status,
    Enable,
    Disable {
        unload: bool,
    },
    Toggle,
    /// Turns the engine off for as long as this connection stays open, or
    /// until [`Request::Resume`] (see "Pauses" in the module docs).
    Pause,
    /// Ends this connection's pause.
    Resume,
    Use {
        profile: String,
    },
    Reload,
    Learned,
    Forget {
        host: Option<String>,
    },
    Subscribe,
    Shutdown,
}

impl Request {
    /// True for requests that change the engine, which only privileged
    /// clients may send (see the module docs).
    pub fn changes_state(&self) -> bool {
        match self {
            Request::Hello { .. } | Request::Status | Request::Learned | Request::Subscribe => false,
            Request::Enable
            | Request::Disable { .. }
            | Request::Toggle
            | Request::Pause
            | Request::Resume
            | Request::Use { .. }
            | Request::Reload
            | Request::Forget { .. }
            | Request::Shutdown => true,
        }
    }

    /// True for requests whose answers name the hosts being connected to,
    /// which only authorized clients may see (see the module docs).
    pub fn reveals_hosts(&self) -> bool {
        matches!(self, Request::Learned | Request::Subscribe)
    }

    /// The refusal for a client that is not authorized, `None` when anyone
    /// may send the request.
    pub fn refusal(&self) -> Option<&'static str> {
        if self.changes_state() {
            Some(DENIED)
        } else if self.reveals_hosts() {
            Some(DENIED_DETAILS)
        } else {
            None
        }
    }
}

// Responses are built, sent and dropped one at a time; boxing the status
// would only add an allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Response {
    Ok { message: Option<String> },
    Hello { version: u32, daemon_version: String, pid: u32 },
    Status { status: EngineStatus },
    Learned { entries: Vec<LearnedEntry> },
    Error { message: String },
}

/// Longest request line the server accepts (requests are tiny).
pub const MAX_REQUEST_LINE: u64 = 64 * 1024;
/// Longest response / event line the client accepts (`Learned` can be big).
pub const MAX_RESPONSE_LINE: u64 = 32 * 1024 * 1024;

/// One message as a JSON line.
pub fn encode<T: Serialize>(message: &T) -> String {
    // The protocol types only contain strings, numbers, bools and lists, so
    // serialization cannot fail.
    let mut line = serde_json::to_string(message).expect("IPC messages serialize to JSON");
    line.push('\n');
    line
}

/// Decodes one message from a line [`read_line`] returned (its line ending
/// is not part of the JSON). Both ends of the pipe parse with this.
pub fn decode<T: DeserializeOwned>(line: &str) -> serde_json::Result<T> {
    serde_json::from_str(line.trim_end())
}

/// Reads one line of at most `limit` bytes. `Ok(None)` at end of stream; an
/// over-long line is an `InvalidData` error (the peer is not speaking the
/// protocol).
pub fn read_line<R: std::io::BufRead>(reader: &mut R, limit: u64) -> std::io::Result<Option<String>> {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let n = reader.by_ref().take(limit + 1).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if n as u64 > limit {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "IPC line too long"));
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_engine::{EngineState, Stats};

    fn status() -> EngineStatus {
        EngineStatus {
            state: EngineState::Paused { reason: "EasyAntiCheat.exe".into() },
            profile: "turkey".into(),
            uptime_secs: 42,
            stats: Stats { diverted: 10, desynced: 3, ..Stats::default() },
            windivert: Some(r"C:\fastdpi\WinDivert.dll".into()),
            plugins: vec!["youtube-boost".into()],
            workers: 2,
            controllers: vec![],
            background: false,
        }
    }

    fn entry() -> LearnedEntry {
        LearnedEntry {
            host: "discord.com".into(),
            level: 1,
            auto_listed: false,
            successes: 3,
            failures: 1,
            last_success: Some(1_700_000_000),
            last_failure: None,
            updated: 1_700_000_000,
            strategy: Some(fastdpi_policy::LearnedStrategy {
                chain: fastdpi_policy::RuleKind::Tls,
                text: "fake(ttl=auto) disorder(2)".into(),
            }),
        }
    }

    fn all_requests() -> Vec<Request> {
        vec![
            Request::Hello { version: PROTOCOL_VERSION },
            Request::Status,
            Request::Enable,
            Request::Disable { unload: true },
            Request::Toggle,
            Request::Pause,
            Request::Resume,
            Request::Use { profile: "turkey".into() },
            Request::Reload,
            Request::Learned,
            Request::Forget { host: Some("discord.com".into()) },
            Request::Forget { host: None },
            Request::Subscribe,
            Request::Shutdown,
        ]
    }

    fn all_responses() -> Vec<Response> {
        vec![
            Response::Ok { message: None },
            Response::Ok { message: Some("done".into()) },
            Response::Hello { version: PROTOCOL_VERSION, daemon_version: "0.1.0".into(), pid: 1234 },
            Response::Status { status: status() },
            Response::Learned { entries: vec![entry()] },
            Response::Error { message: "nope".into() },
        ]
    }

    #[test]
    fn requests_round_trip() {
        for request in all_requests() {
            let line = encode(&request);
            assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'), "{line}");
            let back: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(back, request);
        }
    }

    #[test]
    fn responses_round_trip() {
        for response in all_responses() {
            let line = encode(&response);
            assert!(!line[..line.len() - 1].contains('\n'), "{line}");
            let back: Response = serde_json::from_str(&line).unwrap();
            assert_eq!(back, response);
        }
    }

    #[test]
    fn wire_format_is_stable() {
        assert_eq!(encode(&Request::Hello { version: 1 }), "{\"cmd\":\"hello\",\"version\":1}\n");
        assert_eq!(encode(&Request::Disable { unload: false }), "{\"cmd\":\"disable\",\"unload\":false}\n");
        assert_eq!(encode(&Request::Use { profile: "x".into() }), "{\"cmd\":\"use\",\"profile\":\"x\"}\n");
        assert_eq!(encode(&Request::Pause), "{\"cmd\":\"pause\"}\n");
        assert_eq!(encode(&Request::Resume), "{\"cmd\":\"resume\"}\n");
        assert_eq!(encode(&Response::Ok { message: None }), "{\"type\":\"ok\",\"message\":null}\n");
        let status = encode(&Response::Status { status: status() });
        assert!(status.contains("\"state\":\"paused\""), "{status}");
        assert!(status.contains("\"reason\":\"EasyAntiCheat.exe\""), "{status}");
    }

    #[test]
    fn only_aggregate_reads_are_open_to_everyone() {
        let open: Vec<Request> = all_requests().into_iter().filter(|r| r.refusal().is_none()).collect();
        assert_eq!(open, [Request::Hello { version: PROTOCOL_VERSION }, Request::Status]);
        let details: Vec<Request> = all_requests().into_iter().filter(Request::reveals_hosts).collect();
        assert_eq!(details, [Request::Learned, Request::Subscribe]);
        for request in &details {
            assert!(!request.changes_state());
            assert_eq!(request.refusal(), Some(DENIED_DETAILS));
        }
        for request in all_requests().into_iter().filter(Request::changes_state) {
            assert!(!request.reveals_hosts(), "{request:?}");
            assert_eq!(request.refusal(), Some(DENIED));
        }
        for message in [DENIED, DENIED_DETAILS] {
            assert!(message.starts_with(DENIED_PREFIX), "{message}");
        }
    }

    #[test]
    fn read_line_limits() {
        let mut input = std::io::Cursor::new(b"short\nmuch too long line\n".to_vec());
        assert_eq!(read_line(&mut input, 10).unwrap().as_deref(), Some("short\n"));
        assert_eq!(read_line(&mut input, 10).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        let mut empty = std::io::Cursor::new(Vec::new());
        assert_eq!(read_line(&mut empty, 10).unwrap(), None);
    }
}
