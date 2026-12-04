//! Error reporting: `error: <message>` plus an optional `hint:` line, and
//! the exit codes (0 ok, 1 error, 2 usage).

use crate::ui::{self, Tone};
use std::fmt;
use std::process::ExitCode;

/// Exit code for usage errors (bad arguments), as clap uses.
pub const EXIT_USAGE: u8 = 2;

/// An error carrying a suggestion for the user.
#[derive(Debug)]
pub struct Hinted {
    pub error: anyhow::Error,
    pub hint: String,
}

impl fmt::Display for Hinted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.error)
    }
}

impl std::error::Error for Hinted {}

/// A usage error: wrong or missing arguments (exit code 2).
#[derive(Debug)]
pub struct Usage(pub String);

impl fmt::Display for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

/// The failure was already reported (or is a propagated child exit code):
/// exit with this code without printing anything.
#[derive(Debug)]
pub struct Exit(pub u8);

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exit code {}", self.0)
    }
}

impl std::error::Error for Exit {}

/// Attaches a hint to an error.
pub fn hinted(error: impl Into<anyhow::Error>, hint: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Hinted {
        error: error.into(),
        hint: hint.into(),
    })
}

/// A usage error with a hint.
pub fn usage(message: impl Into<String>, hint: impl Into<String>) -> anyhow::Error {
    hinted(Usage(message.into()), hint)
}

/// `Result` extension: `.hint("try …")`.
pub trait HintExt<T> {
    fn hint(self, hint: impl Into<String>) -> anyhow::Result<T>;
    fn with_hint<F: FnOnce() -> String>(self, hint: F) -> anyhow::Result<T>;
}

impl<T, E: Into<anyhow::Error>> HintExt<T> for Result<T, E> {
    fn hint(self, hint: impl Into<String>) -> anyhow::Result<T> {
        self.map_err(|e| hinted(e, hint))
    }
    fn with_hint<F: FnOnce() -> String>(self, hint: F) -> anyhow::Result<T> {
        self.map_err(|e| hinted(e, hint()))
    }
}

/// Returns early with a hinted error: `bail_hint!("try x", "failed: {}", y)`.
#[macro_export]
macro_rules! bail_hint {
    ($hint:expr, $($arg:tt)+) => {
        return Err($crate::error::hinted(anyhow::anyhow!($($arg)+), $hint))
    };
}

/// What `main` prints for an error.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    /// `None` for [`Exit`] (nothing to print).
    pub message: Option<String>,
    pub hint: Option<String>,
    pub code: u8,
}

impl Report {
    pub fn from_error(err: &anyhow::Error) -> Report {
        // `Exit` as the outermost layer only sets the code of what it wraps:
        // `hinted(..).context(Exit(3))` prints the message, exits with 3.
        let outer_exit = err.downcast_ref::<Exit>().map(|e| e.0);
        if let Some(code) = outer_exit
            && err.chain().nth(1).is_some()
        {
            let inner = err.chain().skip(1);
            let hint = err
                .chain()
                .find_map(|e| e.downcast_ref::<Hinted>())
                .map(|h| h.hint.clone());
            let message = inner
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(": ");
            return Report {
                message: Some(message),
                hint,
                code,
            };
        }
        if let Some(exit) = err.chain().find_map(|e| e.downcast_ref::<Exit>()) {
            return Report {
                message: None,
                hint: None,
                code: exit.0,
            };
        }
        // `Hinted` flattens the error it wraps (no `source`), so look inside.
        let usage = err.chain().any(|e| {
            e.is::<Usage>()
                || e.downcast_ref::<Hinted>()
                    .is_some_and(|h| h.error.chain().any(|inner| inner.is::<Usage>()))
        });
        let hint = err
            .chain()
            .find_map(|e| e.downcast_ref::<Hinted>())
            .map(|h| h.hint.clone());
        Report {
            message: Some(format!("{err:#}")),
            hint,
            code: if usage { EXIT_USAGE } else { 1 },
        }
    }

    /// Prints to stderr and returns the exit code.
    pub fn emit(&self) -> ExitCode {
        if let Some(message) = &self.message {
            eprintln!(
                "{} {}",
                ui::paint_err("error:", Tone::Bad),
                ui::render_code_err(message)
            );
        }
        if let Some(hint) = &self.hint {
            ui::hint(hint);
        }
        ExitCode::from(self.code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;

    #[test]
    fn plain_error_exits_with_one() {
        let report = Report::from_error(&anyhow::anyhow!("boom"));
        assert_eq!(
            report,
            Report {
                message: Some("boom".into()),
                hint: None,
                code: 1
            }
        );
    }

    #[test]
    fn hint_survives_context_layers() {
        let base: anyhow::Result<()> = Err(hinted(anyhow::anyhow!("pipe busy"), "retry"));
        let err = base.context("cannot reach the daemon").unwrap_err();
        let report = Report::from_error(&err);
        assert_eq!(
            report.message.as_deref(),
            Some("cannot reach the daemon: pipe busy")
        );
        assert_eq!(report.hint.as_deref(), Some("retry"));
        assert_eq!(report.code, 1);
    }

    #[test]
    fn usage_errors_exit_with_two() {
        let report = Report::from_error(&usage("no domains given", "fastdpi check x.com"));
        assert_eq!(report.code, EXIT_USAGE);
        assert_eq!(report.message.as_deref(), Some("no domains given"));
        assert_eq!(report.hint.as_deref(), Some("fastdpi check x.com"));
    }

    #[test]
    fn exit_context_sets_the_code_only() {
        let err = hinted(anyhow::anyhow!("run failed"), "see the window").context(Exit(3));
        let report = Report::from_error(&err);
        assert_eq!(report.message.as_deref(), Some("run failed"));
        assert_eq!(report.hint.as_deref(), Some("see the window"));
        assert_eq!(report.code, 3);
    }

    #[test]
    fn exit_is_silent() {
        let report = Report::from_error(&anyhow::Error::new(Exit(5)));
        assert_eq!(report.message, None);
        assert_eq!(report.code, 5);
    }

    #[test]
    fn hint_ext_and_macro() {
        fn fails() -> anyhow::Result<()> {
            bail_hint!("do y", "x failed with {}", 3);
        }
        let report = Report::from_error(&fails().unwrap_err());
        assert_eq!(report.message.as_deref(), Some("x failed with 3"));
        assert_eq!(report.hint.as_deref(), Some("do y"));

        let r: Result<(), std::io::Error> = Err(std::io::Error::other("io"));
        let report = Report::from_error(&r.hint("check disk").unwrap_err());
        assert_eq!(report.hint.as_deref(), Some("check disk"));
    }
}
