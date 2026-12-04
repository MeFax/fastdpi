//! Administrator rights: relaunching through UAC and the console pause of
//! a relaunched window.

use crate::cmdline;
use crate::ctx::Ctx;
use crate::error::{Exit, hinted};
use crate::ui;
use fastdpi_sys::admin::{self, ElevatedWindow};
use std::ffi::OsString;
use std::io::{self, BufRead as _, IsTerminal as _, Write as _};

/// Outcome of [`require_admin`].
pub enum Elevation {
    /// This process is elevated: go ahead.
    Elevated,
    /// An elevated copy ran the command; exit with its code.
    Relaunched(u8),
}

/// Ensures the command runs elevated: returns `Elevated` when it already
/// is, otherwise relaunches this exact invocation through UAC in a new
/// console window, waits for it and returns its exit code.
pub fn require_admin(ctx: &Ctx, what: &str) -> anyhow::Result<Elevation> {
    if admin::is_elevated() {
        return Ok(Elevation::Elevated);
    }
    if !cfg!(windows) {
        crate::bail_hint!(
            "run it again with sudo",
            "{what} requires administrator (root) privileges"
        );
    }
    if ctx.global.relaunched {
        // The relaunch itself was not elevated (should not happen).
        anyhow::bail!("{what} requires administrator rights, and elevation did not succeed");
    }
    ui::say(format!(
        "{} Requesting administrator rights for {}{}",
        ui::mark(ui::Glyph::Warn),
        ui::bold(what),
        ui::ellipsis()
    ));
    let original: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args = cmdline::relaunch_args(&original, ctx.home_override());
    match admin::relaunch_elevated(&args, ElevatedWindow::Visible, true) {
        Ok(code) => {
            let code = code.unwrap_or(0);
            Ok(Elevation::Relaunched(u8::try_from(code).unwrap_or(1)))
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(hinted(
            anyhow::anyhow!("administrator rights were declined"),
            "accept the UAC prompt, or run fastdpi from an elevated terminal",
        )),
        Err(e) => Err(anyhow::Error::new(e).context("cannot request administrator rights")),
    }
}

/// [`require_admin`] that turns a relaunch into an early `Exit`.
///
/// Use as `elevate::ensure(ctx, "fastdpi run")?;` at the top of a command.
pub fn ensure(ctx: &Ctx, what: &str) -> anyhow::Result<()> {
    match require_admin(ctx, what)? {
        Elevation::Elevated => Ok(()),
        Elevation::Relaunched(0) => {
            ui::say(ui::dim("Finished in the administrator window."));
            Err(anyhow::Error::new(Exit(0)))
        }
        Elevation::Relaunched(code) => Err(hinted(
            anyhow::anyhow!("{what} failed in the administrator window (exit code {code})"),
            "its output was shown in that window; run fastdpi from an elevated terminal to keep it here",
        )
        .context(Exit(code))),
    }
}

/// Ensures `dir` is writable, relaunching elevated when it is not (the
/// protected data directory needs administrator rights).
pub fn ensure_writable(ctx: &Ctx, dir: &std::path::Path, what: &str) -> anyhow::Result<()> {
    let _ = std::fs::create_dir_all(dir);
    if fastdpi_sys::fsacl::can_write(dir) {
        return Ok(());
    }
    if admin::is_elevated() {
        crate::bail_hint!(
            "check the permissions of the directory",
            "cannot write to {}",
            dir.display()
        );
    }
    ensure(ctx, what)
}

/// In a window opened by an elevated relaunch, waits for Enter so the
/// output stays readable before the console closes.
pub fn pause_if_relaunched(ctx: &Ctx) {
    if !ctx.global.relaunched || !io::stdin().is_terminal() {
        return;
    }
    print!("\n{}", ui::dim("Press Enter to close this window."));
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
}
