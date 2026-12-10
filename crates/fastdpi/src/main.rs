//! fastdpi command-line entry point.

#![forbid(unsafe_code)]

mod cli;
#[cfg(test)]
mod cli_tests;
mod client;
mod commands;
mod ctx;
mod datadir;
mod elevate;
mod error;
mod host;
mod install;
mod logging;
mod server;
mod ui;
mod update;

use clap::{CommandFactory, Parser};
use cli::Command;
// In the library, so the fuzz targets reach the message parser.
use fastdpi::ipc;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Before anything can load a DLL by name: this process may run with
    // administrator rights from a folder others can write.
    fastdpi_sys::process::restrict_dll_search();
    // With administrator rights, before any path is opened: no junction a
    // standard user made is followed, whatever opens it (Windows 11 22H2
    // and later; older systems go on without it). fastdpi's own reads
    // refuse links in the data directory anyway (`Ctx::read_paths`).
    let elevated = fastdpi_sys::admin::is_elevated();
    if elevated {
        fastdpi_sys::process::enforce_redirection_trust();
    }
    // An update killed between its two renames (the service, at shutdown)
    // left no fastdpi.exe: the previous one takes the name back.
    update::restore_missing(elevated);
    let cli = match parse_cli(std::env::args_os().collect()) {
        Ok(cli) => cli,
        Err(Parse::GroupHelp(help)) => {
            let _ = help.print();
            return ExitCode::from(error::EXIT_USAGE);
        }
        // Help and version exit 0, usage errors 2 (clap's codes).
        Err(Parse::Clap(e)) => {
            let _ = e.print();
            return ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(error::EXIT_USAGE));
        }
    };
    quiet_broken_pipe();
    ui::init(cli.global.no_color, cli.global.quiet);
    let Some(command) = cli.command else {
        // Only global flags were given (`fastdpi --json`).
        let _ = cli::Cli::command().print_help();
        return ExitCode::from(error::EXIT_USAGE);
    };
    let ctx = ctx::Ctx::new(cli.global.clone());
    init_logging(&ctx, &command);

    // Commands that may run in a window of their own after a UAC relaunch.
    let may_pause = matches!(command, Command::Run(_) | Command::Auto(_) | Command::Update(_));
    let code = match commands::dispatch(&ctx, command) {
        Ok(code) => code,
        Err(e) => {
            let report = error::report(&e);
            ui::error(&report.message, report.hint.as_deref());
            report.code
        }
    };
    if may_pause && fastdpi_sys::admin::is_elevated() {
        elevate::pause_if_relaunched();
    }
    ExitCode::from(code)
}

/// `fastdpi list cat discord | more`: when the reader goes away, `println!`
/// panics; end quietly instead, like other command-line tools.
fn quiet_broken_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or_default();
        if message.starts_with("failed printing to stdout") {
            std::process::exit(0);
        }
        default(info);
    }));
}

#[derive(Debug)]
enum Parse {
    /// A bare subcommand group: its help.
    GroupHelp(clap::Error),
    Clap(clap::Error),
}

/// Parses the command line. A bare group (`fastdpi profile`) prints the
/// group's help: `arg_required_else_help` alone does not do it when a
/// global flag has a value from the environment (`NO_COLOR`) or is given
/// (`--home`), because clap counts those as given arguments.
fn parse_cli(args: Vec<std::ffi::OsString>) -> Result<cli::Cli, Parse> {
    match cli::Cli::try_parse_from(&args) {
        Ok(cli) => Ok(cli),
        Err(e) if e.kind() == clap::error::ErrorKind::MissingSubcommand => {
            let mut with_help = args;
            with_help.push("--help".into());
            match cli::Cli::try_parse_from(with_help) {
                Err(help) if help.kind() == clap::error::ErrorKind::DisplayHelp => Err(Parse::GroupHelp(help)),
                _ => Err(Parse::Clap(e)),
            }
        }
        Err(e) => Err(Parse::Clap(e)),
    }
}

/// Console logging for every command; the engine processes also log to a
/// file when `log-to-file` is set.
fn init_logging(ctx: &ctx::Ctx, command: &Command) {
    let engine_process = match command {
        Command::Daemon(_) | Command::ServiceRun(_) => true,
        Command::Run(_) => fastdpi_sys::admin::is_elevated(),
        _ => false,
    };
    // Only the level is read here: the file is opened once the data
    // directory has been checked (`logging::attach_file`). With
    // administrator rights `config.toml` is read without following links,
    // though the directory is not locked down yet (`Ctx::config`).
    let file_level =
        if engine_process { ctx.config().ok().filter(|c| c.log_to_file).map(|c| c.log_level) } else { None };
    let console_extra = match command {
        // Show what the plugin logs while it is being tested.
        Command::Plugin(cli::PluginCommand::Test { .. }) => Some("fastdpi::plugin=info"),
        _ => None,
    };
    logging::init(logging::LogOptions {
        verbose: ctx.global.verbose,
        quiet: ctx.global.quiet,
        console_extra,
        file_level,
    });
}
