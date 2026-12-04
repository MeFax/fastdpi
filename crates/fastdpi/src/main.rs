//! fastdpi command-line entry point.

mod cli;
mod client;
mod cmdline;
mod commands;
mod ctx;
mod elevate;
mod error;
mod guard;
mod ipc;
mod logging;
mod progress;
mod runtime;
mod server;
mod signal;
mod sysinfo;
mod timefmt;
mod ui;

use clap::Parser;
use cli::{Cli, Command, PluginCommand};
use std::process::ExitCode;

fn main() -> ExitCode {
    guard::install_hook();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and --version go to stdout with exit code 0; real usage
            // errors to stderr with exit code 2.
            fastdpi_sys::console::init();
            let code = if e.use_stderr() { error::EXIT_USAGE } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    let ui = ui::Ui::detect(cli.global.no_color, cli.global.quiet);
    ui::install(ui);
    let ctx = ctx::Ctx::new(cli.global.clone());

    // Long-running modes set up file logging themselves.
    let long_running = matches!(
        cli.command,
        Some(Command::Run(_) | Command::Daemon(_) | Command::ServiceRun)
    );
    if !long_running {
        // Let `plugin test` show what the plugin logs.
        let plugin_logs = matches!(
            cli.command,
            Some(Command::Plugin(PluginCommand::Test { .. }))
        );
        logging::init_cli(cli.global.verbose, cli.global.quiet, plugin_logs);
    }
    if !matches!(cli.command, Some(Command::Completions { .. }) | None) {
        ctx.prepare_data_dir();
    }

    let result = match guard::catch(|| commands::dispatch(&ctx, cli.command)) {
        Ok(result) => result,
        Err(panic) => Err(error::hinted(
            panic,
            "this is a bug in fastdpi; please report it at https://github.com/MeFax/fastdpi/issues (RUST_BACKTRACE=1 shows details)",
        )),
    };
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::debug!("command failed: {e:?}");
            error::Report::from_error(&e).emit()
        }
    };
    elevate::pause_if_relaunched(&ctx);
    code
}
