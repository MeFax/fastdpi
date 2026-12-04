//! User-facing errors: one clear message, an optional hint and an exit code.

use std::fmt;

/// Any failure.
pub const EXIT_ERROR: u8 = 1;
/// Command-line usage error (what clap uses as well).
pub const EXIT_USAGE: u8 = 2;
/// A control command found no running engine.
pub const EXIT_NOT_RUNNING: u8 = 3;
/// Interrupted with Ctrl+C.
pub const EXIT_INTERRUPTED: u8 = 130;

pub const HINT_ELEVATE: &str = "run this from an elevated terminal (right-click → Run as administrator)";

/// The engine found no WinDivert files it may load.
pub const HINT_DRIVER: &str = "run `fastdpi driver install` from an elevated terminal: the engine only loads the \
                               pinned WinDivert files from folders that only administrators can change";

/// An error meant to be shown to the user as is.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub hint: Option<String>,
    pub code: u8,
}

impl Failure {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), hint: None, code: EXIT_ERROR }
    }

    /// A usage error (exit code 2).
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(message).code(EXIT_USAGE)
    }

    /// "fastdpi is not running" (exit code 3).
    pub fn not_running() -> Self {
        Self::new("fastdpi is not running").hint("start it with `fastdpi on`").code(EXIT_NOT_RUNNING)
    }

    /// Administrator rights are required for `what`.
    pub fn needs_admin(what: &str) -> Self {
        Self::new(format!("administrator privileges are required to {what}")).hint(HINT_ELEVATE)
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn code(mut self, code: u8) -> Self {
        self.code = code;
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

/// What `main` prints for an error: message, hint and exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub message: String,
    pub hint: Option<String>,
    pub code: u8,
}

/// Turns any error into a [`Report`]. A [`Failure`] anywhere in the chain
/// wins; otherwise the chain is joined into one line (skipping causes whose
/// text the outer message already contains) and a hint is inferred.
pub fn report(err: &anyhow::Error) -> Report {
    if let Some(failure) = err.chain().find_map(|e| e.downcast_ref::<Failure>()) {
        // Keep context added on top of the failure.
        let mut message = String::new();
        for cause in err.chain() {
            let text = cause.to_string();
            if cause.downcast_ref::<Failure>().is_some() {
                push_cause(&mut message, &text);
                break;
            }
            push_cause(&mut message, &text);
        }
        return Report { message, hint: failure.hint.clone(), code: failure.code };
    }
    let mut message = String::new();
    for cause in err.chain() {
        push_cause(&mut message, &cause.to_string());
    }
    Report { message, hint: infer_hint(err), code: EXIT_ERROR }
}

fn push_cause(message: &mut String, text: &str) {
    if text.is_empty() || message.contains(text) {
        return;
    }
    if !message.is_empty() {
        message.push_str(": ");
    }
    message.push_str(text);
}

/// Hints for well-known library errors.
fn infer_hint(err: &anyhow::Error) -> Option<String> {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::PermissionDenied
        {
            return Some(HINT_ELEVATE.into());
        }
        if let Some(config) = cause.downcast_ref::<fastdpi_config::ConfigError>() {
            match config {
                fastdpi_config::ConfigError::NotFound(_) => {
                    return Some("list the available profiles with `fastdpi profile list`".into());
                }
                fastdpi_config::ConfigError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    return Some(HINT_ELEVATE.into());
                }
                _ => {}
            }
        }
        if let Some(fastdpi_windivert::driver::DriverError::Io { source, .. }) =
            cause.downcast_ref::<fastdpi_windivert::driver::DriverError>()
            && source.kind() == std::io::ErrorKind::PermissionDenied
        {
            return Some(HINT_ELEVATE.into());
        }
        if let Some(fastdpi_engine::EngineError::NotElevated) = cause.downcast_ref::<fastdpi_engine::EngineError>() {
            return Some(HINT_ELEVATE.into());
        }
        if let Some(fastdpi_engine::EngineError::WinDivert(
            fastdpi_windivert::Error::LibraryNotFound { .. } | fastdpi_windivert::Error::Untrusted { .. },
        )) = cause.downcast_ref::<fastdpi_engine::EngineError>()
        {
            return Some(HINT_DRIVER.into());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn failure_keeps_code_and_hint() {
        let err: anyhow::Error = Failure::not_running().into();
        let r = report(&err);
        assert_eq!(r.code, EXIT_NOT_RUNNING);
        assert_eq!(r.message, "fastdpi is not running");
        assert!(r.hint.unwrap().contains("fastdpi on"));
    }

    #[test]
    fn context_is_kept_and_duplicates_skipped() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
        let err = anyhow::Error::from(io).context("cannot write x");
        let r = report(&err);
        assert_eq!(r.message, "cannot write x: access denied");
        assert_eq!(r.hint.as_deref(), Some(HINT_ELEVATE));
        assert_eq!(r.code, EXIT_ERROR);

        let err = Err::<(), _>(Failure::new("inner").hint("h")).context("outer").unwrap_err();
        let r = report(&err);
        assert_eq!(r.message, "outer: inner");
        assert_eq!(r.hint.as_deref(), Some("h"));
    }

    #[test]
    fn config_not_found_gets_a_hint() {
        let err = anyhow::Error::from(fastdpi_config::ConfigError::NotFound("x".into()));
        assert!(report(&err).hint.unwrap().contains("profile list"));
    }
}
