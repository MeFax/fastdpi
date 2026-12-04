//! Panic handling: a panic is a bug, but the CLI must still end with a
//! clean `error:` line instead of a raw backtrace dump.

use crate::ui::{self, Tone};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, PanicHookInfo, catch_unwind};

thread_local! {
    /// Depth of [`catch`] calls on this thread; panics inside are reported
    /// by `catch` itself, not by the hook.
    static CATCHING: Cell<u32> = const { Cell::new(0) };
}

const ISSUES: &str = "https://github.com/MeFax/fastdpi/issues";

/// Text of a panic payload.
fn payload_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_owned()
    }
}

/// True for the panic `println!` raises when stdout was closed (output
/// piped into `head`, a closed console): not a bug, just stop quietly.
pub fn is_broken_stdout(message: &str) -> bool {
    message.contains("failed printing to std")
        || (message.contains("completion") && message.contains("BrokenPipe"))
}

/// Installs the process-wide panic hook. With `RUST_BACKTRACE` set the
/// default hook runs as well, for bug reports.
pub fn install_hook() {
    let default = std::panic::take_hook();
    let verbose = std::env::var_os("RUST_BACKTRACE").is_some_and(|v| v != "0");
    std::panic::set_hook(Box::new(move |info: &PanicHookInfo<'_>| {
        let catching = CATCHING.with(Cell::get) > 0;
        let message = payload_text(info.payload());
        let location = info
            .location()
            .map(|l| format!(" at {}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        if is_broken_stdout(&message) {
            return;
        }
        if catching {
            // `catch` turns it into an error result; keep it for -v / logs.
            tracing::debug!("caught panic in thread '{name}'{location}: {message}");
            if verbose {
                default(info);
            }
            return;
        }
        tracing::error!("panic in thread '{name}'{location}: {message}");
        if verbose {
            default(info);
            return;
        }
        // Worker threads catch their own panics; only the main thread's
        // panic ends the program.
        if name == "main" {
            eprintln!(
                "{} internal error: {message}{location}",
                ui::paint_err("error:", Tone::Bad)
            );
            eprintln!(
                "{} this is a bug in fastdpi; please report it at {ISSUES} (set RUST_BACKTRACE=1 for details)",
                ui::paint_err("hint:", Tone::Info)
            );
        }
    }));
}

/// Runs `f`, turning a panic into an `internal error` result (or a
/// silent [`Exit`](crate::error::Exit) when stdout was closed).
pub fn catch<T>(f: impl FnOnce() -> T) -> anyhow::Result<T> {
    CATCHING.with(|c| c.set(c.get() + 1));
    let result = catch_unwind(AssertUnwindSafe(f));
    CATCHING.with(|c| c.set(c.get().saturating_sub(1)));
    result.map_err(|payload| {
        let text = payload_text(payload.as_ref());
        if is_broken_stdout(&text) {
            anyhow::Error::new(crate::error::Exit(0))
        } else {
            anyhow::anyhow!("internal error: {text}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catch_turns_panics_into_errors() {
        assert_eq!(catch(|| 41 + 1).unwrap(), 42);
        let err = catch(|| -> u32 { panic!("not yet implemented: x") }).unwrap_err();
        assert!(err.to_string().contains("not yet implemented: x"), "{err}");
        let err = catch(|| -> u32 { std::panic::panic_any(5u8) }).unwrap_err();
        assert!(err.to_string().contains("unknown panic"));
        // The depth counter is restored.
        assert_eq!(CATCHING.with(Cell::get), 0);
        // A closed stdout is a quiet exit, not a bug.
        let err = catch(|| -> u32 {
            panic!("failed printing to stdout: The pipe is being closed. (os error 232)")
        })
        .unwrap_err();
        assert_eq!(crate::error::Report::from_error(&err).message, None);
    }
}
