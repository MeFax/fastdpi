//! Control protocol between the CLI and the daemon/service.
//!
//! Transport: `fastdpi_sys::pipe` (`\\.\pipe\fastdpi`), newline-delimited
//! JSON. The client sends one [`Request`] line and reads one [`Response`]
//! line; for [`Request::Subscribe`] the server then keeps writing one
//! `EngineEvent` JSON per line until the client disconnects.
//!
//! Requests only reference profiles *by name* (resolved inside the daemon's
//! protected data directory), never file paths, so a non-elevated client
//! cannot make the elevated daemon load attacker-controlled files.
//!
//! # Session
//!
//! Every connection starts with [`Request::Hello`]; the server answers with
//! [`Response::Hello`] carrying its own protocol version and closes the
//! connection when the versions differ. After that a client may send any
//! number of requests, one at a time. State-changing requests (`enable`,
//! `disable`, `toggle`, `use`, `reload`) are answered with the new
//! [`Response::Status`]; `forget`, `subscribe` and `shutdown` with
//! [`Response::Ok`]. Lines longer than [`MAX_LINE`] bytes are rejected.
//!
//! While a subscription is idle the server writes blank keep-alive lines
//! (that is how it notices a client that went away); readers skip blank
//! lines.

use fastdpi_engine::EngineStatus;
use fastdpi_policy::LearnedEntry;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};

pub const PROTOCOL_VERSION: u32 = 1;

/// Longest accepted message line (requests are tiny; learned lists and
/// status snapshots stay far below this).
pub const MAX_LINE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Hello { version: u32 },
    Status,
    Enable,
    Disable { unload: bool },
    Toggle,
    Use { profile: String },
    Reload,
    Learned,
    Forget { host: Option<String> },
    Subscribe,
    Shutdown,
}

impl Request {
    /// Short name for logs (`"use"`, `"status"`, ...).
    pub fn name(&self) -> &'static str {
        match self {
            Request::Hello { .. } => "hello",
            Request::Status => "status",
            Request::Enable => "enable",
            Request::Disable { .. } => "disable",
            Request::Toggle => "toggle",
            Request::Use { .. } => "use",
            Request::Reload => "reload",
            Request::Learned => "learned",
            Request::Forget { .. } => "forget",
            Request::Subscribe => "subscribe",
            Request::Shutdown => "shutdown",
        }
    }
}

// A short-lived wire message: boxing the status would only add an
// allocation per answer.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Response {
    Ok {
        message: Option<String>,
    },
    Hello {
        version: u32,
        daemon_version: String,
        pid: u32,
    },
    Status {
        status: EngineStatus,
    },
    Learned {
        entries: Vec<LearnedEntry>,
    },
    Error {
        message: String,
    },
}

impl Response {
    pub fn ok_msg(message: impl Into<String>) -> Response {
        Response::Ok {
            message: Some(message.into()),
        }
    }

    pub fn error(message: impl Into<String>) -> Response {
        Response::Error {
            message: message.into(),
        }
    }
}

/// Serializes `msg` as one JSON line and writes it in a single call.
pub fn write_message<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> io::Result<()> {
    let mut line = serde_json::to_vec(msg).map_err(io::Error::other)?;
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()
}

/// Reads one line (without the newline) of at most [`MAX_LINE`] bytes.
/// `Ok(None)` at end of stream. A longer line is an `InvalidData` error.
pub fn read_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<Option<()>> {
    buf.clear();
    let limit = u64::try_from(MAX_LINE).unwrap_or(u64::MAX) + 1;
    let n = io::Read::take(&mut *reader, limit).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    } else if buf.len() > MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("message longer than {MAX_LINE} bytes"),
        ));
    }
    Ok(Some(()))
}

/// Reads and parses the next non-empty line. `Ok(None)` at end of stream.
pub fn read_message<R: BufRead, T: DeserializeOwned>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> io::Result<Option<T>> {
    loop {
        if read_line(reader, buf)?.is_none() {
            return Ok(None);
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        return serde_json::from_slice(buf)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_engine::{EngineEvent, EngineState, EventKind, Stats};
    use serde_json::{Value, json};

    fn roundtrip_request(req: Request, expected: Value) {
        let text = serde_json::to_string(&req).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            expected,
            "{text}"
        );
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), req);
    }

    #[test]
    fn request_json_shape_is_stable() {
        roundtrip_request(
            Request::Hello { version: 1 },
            json!({"cmd": "hello", "version": 1}),
        );
        roundtrip_request(Request::Status, json!({"cmd": "status"}));
        roundtrip_request(Request::Enable, json!({"cmd": "enable"}));
        roundtrip_request(
            Request::Disable { unload: true },
            json!({"cmd": "disable", "unload": true}),
        );
        roundtrip_request(Request::Toggle, json!({"cmd": "toggle"}));
        roundtrip_request(
            Request::Use {
                profile: "turkey".into(),
            },
            json!({"cmd": "use", "profile": "turkey"}),
        );
        roundtrip_request(Request::Reload, json!({"cmd": "reload"}));
        roundtrip_request(Request::Learned, json!({"cmd": "learned"}));
        roundtrip_request(
            Request::Forget {
                host: Some("discord.com".into()),
            },
            json!({"cmd": "forget", "host": "discord.com"}),
        );
        roundtrip_request(
            Request::Forget { host: None },
            json!({"cmd": "forget", "host": null}),
        );
        roundtrip_request(Request::Subscribe, json!({"cmd": "subscribe"}));
        roundtrip_request(Request::Shutdown, json!({"cmd": "shutdown"}));
    }

    #[test]
    fn request_parsing_is_strict_about_commands() {
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"format-disk"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"use"}"#).is_err());
        assert!(serde_json::from_str::<Request>("[]").is_err());
        // A missing optional host means "forget everything".
        assert_eq!(
            serde_json::from_str::<Request>(r#"{"cmd":"forget"}"#).unwrap(),
            Request::Forget { host: None }
        );
    }

    fn sample_status(state: EngineState) -> EngineStatus {
        EngineStatus {
            state,
            profile: "turkey".into(),
            uptime_secs: 42,
            stats: Stats {
                diverted: 10,
                desynced: 4,
                ..Stats::default()
            },
            windivert: Some(r"C:\ProgramData\fastdpi\driver\WinDivert.dll".into()),
            plugins: vec!["game-guard".into()],
            workers: 2,
        }
    }

    #[test]
    fn response_json_shape_is_stable() {
        let ok = serde_json::to_value(Response::Ok { message: None }).unwrap();
        assert_eq!(ok, json!({"type": "ok", "message": null}));
        let hello = Response::Hello {
            version: 1,
            daemon_version: "0.1.0".into(),
            pid: 1234,
        };
        assert_eq!(
            serde_json::to_value(&hello).unwrap(),
            json!({"type": "hello", "version": 1, "daemon_version": "0.1.0", "pid": 1234})
        );
        let err = serde_json::to_value(Response::error("nope")).unwrap();
        assert_eq!(err, json!({"type": "error", "message": "nope"}));

        let status = Response::Status {
            status: sample_status(EngineState::Paused {
                reason: "EasyAntiCheat.exe".into(),
            }),
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["type"], "status");
        assert_eq!(value["status"]["state"], "paused");
        assert_eq!(value["status"]["reason"], "EasyAntiCheat.exe");
        assert_eq!(value["status"]["profile"], "turkey");
        assert_eq!(value["status"]["stats"]["diverted"], 10);
    }

    #[test]
    fn responses_roundtrip() {
        let mut entry = LearnedEntry::new("discord.com", 1_764_300_000);
        entry.level = 2;
        entry.last_success = Some(1_764_300_000);
        let all = [
            Response::Ok { message: None },
            Response::ok_msg("forgot 3 hosts"),
            Response::Hello {
                version: PROTOCOL_VERSION,
                daemon_version: "0.1.0".into(),
                pid: 7,
            },
            Response::Status {
                status: sample_status(EngineState::Running),
            },
            Response::Status {
                status: sample_status(EngineState::Failed {
                    error: "driver blocked".into(),
                }),
            },
            Response::Status {
                status: sample_status(EngineState::Disabled),
            },
            Response::Learned {
                entries: vec![entry],
            },
            Response::error("x"),
        ];
        for resp in all {
            let text = serde_json::to_string(&resp).unwrap();
            assert_eq!(
                serde_json::from_str::<Response>(&text).unwrap(),
                resp,
                "{text}"
            );
        }
    }

    #[test]
    fn framing_roundtrip() {
        let mut wire = Vec::new();
        write_message(&mut wire, &Request::Hello { version: 1 }).unwrap();
        wire.extend_from_slice(b"\r\n   \n");
        write_message(&mut wire, &Request::Status).unwrap();
        let event = EngineEvent {
            ts_ms: 1,
            kind: EventKind::Desync,
            protocol: Some("tls".into()),
            host: Some("discord.com".into()),
            app: None,
            strategy: Some("split(1)".into()),
            level: Some(0),
            detail: String::new(),
        };
        write_message(&mut wire, &event).unwrap();
        assert_eq!(wire.iter().filter(|&&b| b == b'\n').count(), 5);

        let mut reader = io::BufReader::new(&wire[..]);
        let mut buf = Vec::new();
        let a: Request = read_message(&mut reader, &mut buf).unwrap().unwrap();
        assert_eq!(a, Request::Hello { version: 1 });
        let b: Request = read_message(&mut reader, &mut buf).unwrap().unwrap();
        assert_eq!(b, Request::Status);
        let c: EngineEvent = read_message(&mut reader, &mut buf).unwrap().unwrap();
        assert_eq!(c, event);
        assert!(
            read_message::<_, Request>(&mut reader, &mut buf)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn oversized_and_garbage_lines_are_errors() {
        let mut big = vec![b'x'; MAX_LINE + 10];
        big.push(b'\n');
        let mut reader = io::BufReader::new(&big[..]);
        let mut buf = Vec::new();
        let err = read_line(&mut reader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut reader = io::BufReader::new(&b"{not json\n"[..]);
        let err = read_message::<_, Request>(&mut reader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // A final line without newline is still a message.
        let mut reader = io::BufReader::new(&br#"{"cmd":"status"}"#[..]);
        let req: Request = read_message(&mut reader, &mut buf).unwrap().unwrap();
        assert_eq!(req, Request::Status);
    }
}
