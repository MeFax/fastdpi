//! Parse tests for the command tree in `cli.rs`.

use crate::cli::*;
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};

fn parse(args: &[&str]) -> Cli {
    let argv = std::iter::once("fastdpi").chain(args.iter().copied());
    Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{args:?} should parse: {e}"))
}

fn parse_err(args: &[&str]) -> ErrorKind {
    let argv = std::iter::once("fastdpi").chain(args.iter().copied());
    match Cli::try_parse_from(argv) {
        Ok(cli) => panic!("{args:?} should not parse, got {cli:?}"),
        Err(e) => e.kind(),
    }
}

fn command(args: &[&str]) -> Command {
    parse(args).command.expect("a subcommand")
}

#[test]
fn definition_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn bare_invocations_show_help() {
    assert_eq!(parse_err(&[]), ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand);
    for group in ["profile", "plugin", "list", "driver", "service"] {
        assert_eq!(parse_err(&[group]), ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand, "{group}");
    }
}

#[test]
fn bare_groups_show_help_even_with_env_values() {
    // A global flag valued from the environment counts as given in every
    // subcommand; a global flag after the group name has the same effect.
    for group in ["profile", "plugin", "list", "driver", "service"] {
        let args = ["fastdpi", group, "--no-color"].map(std::ffi::OsString::from).to_vec();
        match crate::parse_cli(args) {
            Err(crate::Parse::GroupHelp(help)) => {
                let text = help.render().to_string();
                assert!(text.contains(&format!("fastdpi {group}")), "{text}");
                assert!(text.contains("Commands:"), "{text}");
            }
            other => panic!("{group}: expected the group help, got {other:?}"),
        }
    }
    let args = ["fastdpi", "--no-color", "status"].map(std::ffi::OsString::from).to_vec();
    assert!(crate::parse_cli(args).is_ok());
}

#[test]
fn help_and_version() {
    assert_eq!(parse_err(&["--help"]), ErrorKind::DisplayHelp);
    assert_eq!(parse_err(&["profile", "--help"]), ErrorKind::DisplayHelp);
    assert_eq!(parse_err(&["--version"]), ErrorKind::DisplayVersion);
    assert_eq!(parse_err(&["status", "--version"]), ErrorKind::DisplayVersion, "propagate_version");
}

#[test]
fn control_commands() {
    assert!(matches!(command(&["on"]), Command::On(OnArgs { profile: None, disabled: false, doh: false })));
    assert!(matches!(
        command(&["on", "-p", "turkey"]),
        Command::On(OnArgs { profile: Some(p), disabled: false, doh: false }) if p == "turkey"
    ));
    assert!(matches!(command(&["on", "--doh"]), Command::On(OnArgs { profile: None, doh: true, .. })));
    assert!(matches!(command(&["run", "--doh"]), Command::Run(RunArgs { doh: true, .. })));
    assert!(matches!(command(&["off"]), Command::Off(OffArgs { unload: false })));
    assert!(matches!(command(&["off", "--unload"]), Command::Off(OffArgs { unload: true })));
    assert!(matches!(command(&["toggle"]), Command::Toggle));
    assert!(matches!(command(&["status"]), Command::Status));
    assert!(matches!(command(&["use", "turkey"]), Command::Use { profile } if profile == "turkey"));
    assert_eq!(parse_err(&["use"]), ErrorKind::MissingRequiredArgument);
    assert!(matches!(command(&["reload"]), Command::Reload));
    assert!(matches!(command(&["stop"]), Command::Stop));
    let Command::Logs(logs) = command(&["logs", "--kind", "desync,drop", "--kind", "success"]) else { panic!() };
    assert_eq!(logs.kind, ["desync", "drop", "success"]);
    let Command::Logs(logs) = command(&["logs"]) else { panic!() };
    assert!(logs.kind.is_empty());
}

#[test]
fn run_command() {
    let Command::Run(run) = command(&["run", "-p", "turkey", "--strategy", "split(1)", "--no-plugins", "--compact"])
    else {
        panic!()
    };
    assert_eq!(run.profile.as_deref(), Some("turkey"));
    assert_eq!(run.strategy.as_deref(), Some("split(1)"));
    assert!(run.no_plugins && run.compact);
    let Command::Run(run) = command(&["run", "--profile-file", "x.toml"]) else { panic!() };
    assert_eq!(run.profile_file.as_deref(), Some(std::path::Path::new("x.toml")));
    assert_eq!(parse_err(&["run", "-p", "a", "--profile-file", "x.toml"]), ErrorKind::ArgumentConflict);
}

#[test]
fn check_command() {
    let Command::Check(check) = command(&["check", "discord.com", "https://youtube.com/"]) else { panic!() };
    assert_eq!(check.domains, ["discord.com", "https://youtube.com/"]);
    assert_eq!(check.timeout, 5);
    assert!(!check.http);
    assert_eq!(check.alt_dns, "77.88.8.8:1253");
    assert_eq!(check.list, None);
    let Command::Check(check) = command(&["check", "-l", "discord", "--timeout", "2", "--http", "--alt-dns", "off"])
    else {
        panic!()
    };
    assert!(check.domains.is_empty());
    assert_eq!(check.list.as_deref(), Some("discord"));
    assert_eq!(check.timeout, 2);
    assert!(check.http);
    assert_eq!(check.alt_dns, "off");
    assert_eq!(parse_err(&["check", "--timeout", "soon"]), ErrorKind::ValueValidation);
}

#[test]
fn auto_command() {
    let Command::Auto(auto) = command(&["auto"]) else { panic!() };
    assert!(auto.domains.is_empty());
    assert!(matches!(auto.protocol, TuneProto::Tls));
    assert_eq!((auto.attempts, auto.timeout), (2, 4));
    assert_eq!(auto.save_as, "auto");
    assert_eq!(auto.base, "default");
    assert!(!auto.full && !auto.dry_run && !auto.apply);
    assert!(auto.controls.is_empty() && !auto.no_controls);
    let Command::Auto(auto) = command(&["auto", "--control", "example.org", "--control", "example.net"]) else {
        panic!()
    };
    assert_eq!(auto.controls, ["example.org", "example.net"]);
    let Command::Auto(auto) = command(&["auto", "--no-controls"]) else { panic!() };
    assert!(auto.no_controls);
    assert_eq!(parse_err(&["auto", "--no-controls", "--control", "example.org"]), ErrorKind::ArgumentConflict);
    let Command::Auto(auto) = command(&[
        "auto",
        "discord.com",
        "--protocol",
        "http",
        "--full",
        "--attempts",
        "3",
        "--timeout",
        "9",
        "--save-as",
        "mine",
        "--base",
        "turkey",
        "--dry-run",
        "--apply",
    ]) else {
        panic!()
    };
    assert_eq!(auto.domains, ["discord.com"]);
    assert!(matches!(auto.protocol, TuneProto::Http));
    assert!(auto.full && auto.dry_run && auto.apply);
    assert_eq!((auto.attempts, auto.timeout), (3, 9));
    assert_eq!((auto.save_as.as_str(), auto.base.as_str()), ("mine", "turkey"));
    assert_eq!(parse_err(&["auto", "--protocol", "quic"]), ErrorKind::InvalidValue);
}

#[test]
fn profile_commands() {
    assert!(matches!(command(&["profile", "list"]), Command::Profile(ProfileCommand::List)));
    assert!(matches!(
        command(&["profile", "show", "turkey", "--raw"]),
        Command::Profile(ProfileCommand::Show { name, raw: true }) if name == "turkey"
    ));
    let Command::Profile(ProfileCommand::New { name, from, description }) = command(&["profile", "new", "mine"]) else {
        panic!()
    };
    assert_eq!((name.as_str(), from.as_str(), description.as_str()), ("mine", "default", ""));
    let Command::Profile(ProfileCommand::New { from, description, .. }) =
        command(&["profile", "new", "mine", "--from", "turkey", "--description", "hi"])
    else {
        panic!()
    };
    assert_eq!((from.as_str(), description.as_str()), ("turkey", "hi"));
    assert!(matches!(command(&["profile", "edit", "x"]), Command::Profile(ProfileCommand::Edit { .. })));
    assert!(matches!(
        command(&["profile", "delete", "x", "-y"]),
        Command::Profile(ProfileCommand::Delete { yes: true, .. })
    ));
    assert!(matches!(
        command(&["profile", "delete", "x"]),
        Command::Profile(ProfileCommand::Delete { yes: false, .. })
    ));
    assert!(matches!(
        command(&["profile", "validate", "./x.toml"]),
        Command::Profile(ProfileCommand::Validate { target }) if target == "./x.toml"
    ));
    assert!(matches!(command(&["profile", "default", "x"]), Command::Profile(ProfileCommand::Default { .. })));
    assert_eq!(parse_err(&["profile", "default"]), ErrorKind::MissingRequiredArgument);
    assert_eq!(parse_err(&["profile", "frobnicate"]), ErrorKind::InvalidSubcommand);
}

#[test]
fn plugin_commands() {
    assert!(matches!(command(&["plugin", "list"]), Command::Plugin(PluginCommand::List)));
    assert!(matches!(command(&["plugin", "new", "x"]), Command::Plugin(PluginCommand::New { .. })));
    assert!(matches!(
        command(&["plugin", "enable", "x", "-p", "mine"]),
        Command::Plugin(PluginCommand::Enable { name, profile: Some(p) }) if name == "x" && p == "mine"
    ));
    assert!(matches!(
        command(&["plugin", "disable", "x"]),
        Command::Plugin(PluginCommand::Disable { profile: None, .. })
    ));
    assert!(matches!(command(&["plugin", "test", "x"]), Command::Plugin(PluginCommand::Test { .. })));
}

#[test]
fn list_commands() {
    assert!(matches!(command(&["list", "show"]), Command::List(ListCommand::Show)));
    assert!(matches!(command(&["list", "cat", "discord"]), Command::List(ListCommand::Cat { .. })));
    assert!(matches!(
        command(&["list", "match", "discord.com", "-p", "turkey"]),
        Command::List(ListCommand::Match { host, ip: None, profile: Some(p) }) if host == "discord.com" && p == "turkey"
    ));
}

#[test]
fn learned_command() {
    let Command::Learned(args) = command(&["learned"]) else { panic!() };
    assert!(args.forget.is_none() && !args.all && args.profile.is_none());
    let Command::Learned(args) = command(&["learned", "--forget", "discord.com", "-p", "x"]) else { panic!() };
    assert_eq!(args.forget.as_deref(), Some("discord.com"));
    let Command::Learned(args) = command(&["learned", "--all"]) else { panic!() };
    assert!(args.all);
    assert_eq!(parse_err(&["learned", "--forget", "a.com", "--all"]), ErrorKind::ArgumentConflict);
    let Command::Learned(args) = command(&["learned", "--forget", "a.com", "--rule", "discord"]) else { panic!() };
    assert_eq!(args.rule.as_deref(), Some("discord"));
    assert_eq!(parse_err(&["learned", "--rule", "discord"]), ErrorKind::MissingRequiredArgument);
}

#[test]
fn driver_and_service_commands() {
    assert!(matches!(command(&["driver", "status"]), Command::Driver(DriverCommand::Status)));
    assert!(matches!(command(&["driver", "install"]), Command::Driver(DriverCommand::Install { from_zip: None })));
    assert!(matches!(
        command(&["driver", "install", "--from-zip", "w.zip"]),
        Command::Driver(DriverCommand::Install { from_zip: Some(_) })
    ));
    assert!(matches!(command(&["driver", "unload"]), Command::Driver(DriverCommand::Unload)));
    assert!(matches!(command(&["driver", "remove"]), Command::Driver(DriverCommand::Remove)));

    assert!(matches!(
        command(&["service", "install", "-p", "turkey", "--manual"]),
        Command::Service(ServiceCommand::Install { profile: Some(_), manual: true })
    ));
    assert!(matches!(command(&["service", "uninstall"]), Command::Service(ServiceCommand::Uninstall)));
    assert!(matches!(command(&["service", "start"]), Command::Service(ServiceCommand::Start)));
    assert!(matches!(command(&["service", "stop"]), Command::Service(ServiceCommand::Stop)));
    assert!(matches!(command(&["service", "status"]), Command::Service(ServiceCommand::Status)));
}

#[test]
fn misc_commands() {
    assert!(matches!(command(&["doctor"]), Command::Doctor));
    assert!(matches!(
        command(&["completions", "powershell"]),
        Command::Completions { shell: clap_complete::Shell::PowerShell }
    ));
    assert_eq!(parse_err(&["completions", "tcsh"]), ErrorKind::InvalidValue);
    assert!(matches!(
        command(&["daemon", "-p", "x"]),
        Command::Daemon(DaemonArgs { profile: Some(_), controller: None, disabled: false, doh: false })
    ));
    assert!(matches!(command(&["daemon", "--doh"]), Command::Daemon(DaemonArgs { doh: true, .. })));
    assert!(matches!(command(&["service-run"]), Command::ServiceRun(DaemonArgs { profile: None, .. })));
    assert!(matches!(
        command(&["service-run", "--profile", "x"]),
        Command::ServiceRun(DaemonArgs { profile: Some(_), .. })
    ));
    assert!(matches!(
        command(&["daemon", "--controller", "S-1-5-21-1-2-3-1001"]),
        Command::Daemon(DaemonArgs { controller: Some(sid), .. }) if sid == "S-1-5-21-1-2-3-1001"
    ));
}

#[test]
fn hidden_commands_stay_hidden() {
    let help = Cli::command().render_help().to_string();
    assert!(help.contains("check"), "{help}");
    assert!(!help.contains("service-run"), "{help}");
    assert!(!help.contains("daemon"), "{help}");
}

#[test]
fn global_flags() {
    let cli = parse(&["status", "--home", "D:\\x", "-vv", "--json", "--no-color"]);
    assert_eq!(cli.global.home.as_deref(), Some(std::path::Path::new("D:\\x")));
    assert_eq!(cli.global.verbose, 2);
    assert!(cli.global.json && cli.global.no_color);
    let cli = parse(&["-q", "status"]);
    assert!(cli.global.quiet);
    assert_eq!(parse_err(&["status", "-q", "-v"]), ErrorKind::ArgumentConflict);
}

#[test]
fn update_command() {
    assert!(matches!(command(&["update"]), Command::Update(UpdateArgs { check: false, yes: false })));
    assert!(matches!(command(&["update", "--check"]), Command::Update(UpdateArgs { check: true, yes: false })));
    assert!(matches!(command(&["update", "-y"]), Command::Update(UpdateArgs { check: false, yes: true })));
    assert_eq!(parse_err(&["update", "--check", "--yes"]), ErrorKind::ArgumentConflict);
}
