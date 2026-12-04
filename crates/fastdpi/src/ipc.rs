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

use fastdpi_engine::EngineStatus;
use fastdpi_policy::LearnedEntry;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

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
        }
    }

    fn all_requests() -> Vec<Request> {
        vec![
            Request::Hello { version: PROTOCOL_VERSION },
            Request::Status,
            Request::Enable,
            Request::Disable { unload: true },
            Request::Toggle,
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
        assert_eq!(encode(&Response::Ok { message: None }), "{\"type\":\"ok\",\"message\":null}\n");
        let status = encode(&Response::Status { status: status() });
        assert!(status.contains("\"state\":\"paused\""), "{status}");
        assert!(status.contains("\"reason\":\"EasyAntiCheat.exe\""), "{status}");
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
