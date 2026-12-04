//! One module per command group; [`dispatch`] routes the parsed CLI.

pub mod auto;
pub mod check;
pub mod control;
pub mod daemon;
pub mod doctor;
pub mod driver;
pub mod events;
pub mod learned;
pub mod list;
pub mod logs;
pub mod plugin;
pub mod profile;
pub mod run;
pub mod service;

use crate::cli::{Cli, Command};
use crate::client;
use crate::ctx::Ctx;
use crate::ui::{self, Glyph};
use clap::CommandFactory as _;

pub fn dispatch(ctx: &Ctx, command: Option<Command>) -> anyhow::Result<()> {
    let Some(command) = command else {
        overview(ctx);
        return Ok(());
    };
    match command {
        Command::On(args) => control::on(ctx, &args),
        Command::Off(args) => control::off(ctx, &args),
        Command::Toggle => control::toggle(ctx),
        Command::Status => control::status(ctx),
        Command::Use { profile } => control::use_profile(ctx, &profile),
        Command::Reload => control::reload(ctx),
        Command::Stop => control::stop(ctx),
        Command::Logs(args) => logs::run(ctx, &args),
        Command::Run(args) => run::run(ctx, &args),
        Command::Check(args) => check::run(ctx, &args),
        Command::Auto(args) => auto::run(ctx, &args),
        Command::Profile(cmd) => profile::run(ctx, &cmd),
        Command::Plugin(cmd) => plugin::run(ctx, &cmd),
        Command::List(cmd) => list::run(ctx, &cmd),
        Command::Learned(args) => learned::run(ctx, &args),
        Command::Driver(cmd) => driver::run(ctx, &cmd),
        Command::Service(cmd) => service::run(ctx, &cmd),
        Command::Doctor => doctor::run(ctx),
        Command::Completions { shell } => {
            completions(shell);
            Ok(())
        }
        Command::Daemon(args) => daemon::daemon(ctx, &args),
        Command::ServiceRun => daemon::service_run(ctx),
    }
}

fn completions(shell: clap_complete::Shell) {
    let mut cmd = Cli::command();
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut cmd, "fastdpi", &mut script);
    // A closed pipe (`| head`) is not an error.
    let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), &script);
}

/// `fastdpi` without a subcommand.
fn overview(ctx: &Ctx) {
    if let Some((_, status)) = client::try_status() {
        if ctx.json() {
            println!(
                "{}",
                serde_json::json!({ "running": true, "status": status })
            );
        } else {
            println!("{}", control::status_line(&status));
        }
        return;
    }
    if ctx.json() {
        println!("{}", serde_json::json!({ "running": false }));
        return;
    }
    println!(
        "{} {}{}{}",
        ui::bold("fastdpi"),
        env!("CARGO_PKG_VERSION"),
        ui::sep(),
        ui::dim("fast, profile-driven DPI circumvention for Windows")
    );
    println!();
    println!(
        "  {} not running{}default profile {}",
        ui::mark(Glyph::Off),
        ui::sep(),
        ui::bold(ctx.default_profile_name())
    );
    println!();
    println!("{}", ui::bold("Get started"));
    let steps = [
        (
            "fastdpi check discord.com",
            "see how a site is blocked (no admin needed)",
        ),
        (
            "fastdpi auto discord.com",
            "find the strategy that works on your network",
        ),
        ("fastdpi on", "start the background engine"),
        ("fastdpi off", "turn bypass off instantly"),
        ("fastdpi doctor", "check your setup"),
    ];
    for (cmd, what) in steps {
        println!("  {}  {}", ui::code(ui::pad(cmd, 27)), ui::dim(what));
    }
    println!();
    println!("Run {} for every command.", ui::code("fastdpi --help"));
}
