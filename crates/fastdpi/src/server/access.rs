//! Who may change the engine and see per-host detail.

use crate::ipc::Response;
use fastdpi_sys::pipe::{PeerToken, PipeStream, is_account_sid};

/// Which clients are authorized (see [`crate::ipc`]): every client may read
/// the aggregate status; state changes and per-host detail need an elevated
/// client or one running as a controller account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessPolicy {
    /// SIDs of the accounts authorized without elevation.
    pub(super) controllers: Vec<String>,
}

impl AccessPolicy {
    /// The account this process runs as, plus `extra` (the user who asked
    /// for the engine: `fastdpi on`, `fastdpi service install`) when it is
    /// the SID of a user account ([`is_account_sid`]): a group would let its
    /// members open the authorized pipe.
    pub fn for_this_process(extra: Option<&str>) -> AccessPolicy {
        let mut controllers = Vec::new();
        match fastdpi_sys::admin::current_user_sid() {
            Ok(sid) => controllers.push(sid),
            Err(e) => tracing::warn!(
                "control pipe: cannot read this process's account ({e}); only elevated clients are authorized"
            ),
        }
        match extra {
            Some(sid) if is_account_sid(sid) => {
                if !controllers.iter().any(|c| c.eq_ignore_ascii_case(sid)) {
                    // An administrator who approved the elevation prompt for
                    // a standard user finds the grant here, in `status` and
                    // in `doctor`.
                    let name = fastdpi_sys::admin::account_name(sid).unwrap_or_else(|| sid.to_string());
                    tracing::info!(
                        "control pipe: {name} ({sid}), which asked for this engine, may control it without elevation"
                    );
                    controllers.push(sid.to_string());
                }
            }
            Some(other) => tracing::warn!("control pipe: ignoring the controller {other:?}: not a user account's SID"),
            None => {}
        }
        AccessPolicy { controllers }
    }

    /// Exactly these accounts (and elevated clients).
    #[cfg(test)]
    pub fn with_controllers(controllers: Vec<String>) -> AccessPolicy {
        AccessPolicy { controllers }
    }

    /// The accounts the authorized pipe admits besides SYSTEM and
    /// administrators: the controllers that are user accounts (a service
    /// running under a virtual account still matches its own token here,
    /// but reaches the engine through the main pipe). Also what `status`
    /// shows authorized clients ([`EngineStatus::controllers`](fastdpi_engine::EngineStatus::controllers)).
    pub fn pipe_accounts(&self) -> Vec<&str> {
        self.controllers.iter().map(String::as_str).filter(|sid| is_account_sid(sid)).collect()
    }

    /// True when `peer` may change the engine and see per-host detail. An
    /// unidentified client may not.
    pub fn authorizes(&self, peer: Option<&PeerToken>) -> bool {
        peer.is_some_and(|peer| {
            peer.elevated || self.controllers.iter().any(|sid| sid.eq_ignore_ascii_case(&peer.user_sid))
        })
    }
}

/// `response` as this client sees it: a status names the accounts that may
/// control the engine without elevation only for a client `policy`
/// authorizes, which is one of them or an administrator (see "Who may do
/// what" in [`crate::ipc`]).
pub(super) fn reveal_access(mut response: Response, policy: &AccessPolicy, authorized: bool) -> Response {
    if authorized && let Response::Status { status } = &mut response {
        status.controllers = policy.pipe_accounts().into_iter().map(str::to_string).collect();
    }
    response
}

/// The client's account and elevation, `None` when they cannot be read or
/// may not be believed, because the client allowed only identification
/// (see [`fastdpi_sys::pipe`]): the client is then treated as unprivileged.
pub(super) fn identify(stream: &PipeStream) -> Option<PeerToken> {
    match stream.peer_token() {
        Ok(token) => Some(token),
        Err(e) => {
            tracing::debug!("control pipe: cannot identify the client (pid {:?}): {e}", stream.peer_pid());
            None
        }
    }
}
