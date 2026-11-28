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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Response {
    Ok { message: Option<String> },
    Hello { version: u32, daemon_version: String, pid: u32 },
    Status { status: EngineStatus },
    Learned { entries: Vec<LearnedEntry> },
    Error { message: String },
}
