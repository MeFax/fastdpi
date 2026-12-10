//! Answering requests that need no connection state, through the
//! [`Backend`] the server controls.

use crate::ipc::{Request, Response};
use crossbeam_channel::Receiver;
use fastdpi_engine::{EngineEvent, EngineStatus};
use fastdpi_policy::LearnedEntry;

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

pub(super) const STARTING: &str = "the engine is still starting";

/// Answers one request (everything except `Hello`, `Subscribe`, `Pause`,
/// `Resume` and `Shutdown`, which need the connection).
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
        Request::Hello { .. } | Request::Subscribe | Request::Pause | Request::Resume | Request::Shutdown => {
            Response::Error { message: "request not valid here".into() }
        }
    }
}
