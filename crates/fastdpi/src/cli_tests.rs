//! Argument parsing tests for every subcommand.

use super::*;
use clap::CommandFactory as _;
use clap::error::ErrorKind;
use std::path::Path;

fn parse(args: &[&str]) -> Cli {
    let argv = std::iter::once("fastdpi").chain(args.iter().copied());
    match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(e) => panic!("{args:?}: {e}"),
    }
}

fn fails(args: &[&str]) -> ErrorKind {
    let argv = std::iter::once("fastdpi").chain(args.iter().copied());
    Cli::try_parse_from(argv).unwrap_err().kind()
}

#[test]
fn command_tree_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn no_subcommand_and_globals() {
    assert!(parse(&[]).command.is_none());
    let cli = parse(&["status", "--json", "-vv", "--home", r"D:\x", "--no-color"]);
    assert!(matches!(cli.command, Some(Command::Status)));
    assert!(cli.global.json && cli.global.no_color);
    assert_eq!(cli.global.verbose, 2);
    assert_eq!(cli.global.home.as_deref(), Some(Path::new(r"D:\x")));
    // Globals work before the subcommand too.
    let cli = parse(&["-q", "toggle"]);
    assert!(cli.global.quiet && matches!(cli.command, Some(Command::Toggle)));
    assert_eq!(fails(&["-q", "-v", "status"]), ErrorKind::ArgumentConflict);
    // The hidden relaunch marker is accepted anywhere.
    assert!(parse(&["run", "--relaunched"]).global.relaunched);
}

#[test]
fn control_commands() {
    match parse(&["on", "-p", "turkey"]).command {
        Some(Command::On(a)) => assert_eq!(a.profile.as_deref(), Some("turkey")),
        other => panic!("{other:?}"),
    }
    match parse(&["off", "--unload"]).command {
        Some(Command::Off(a)) => assert!(a.unload),
        other => panic!("{other:?}"),
    }
    assert!(matches!(parse(&["toggle"]).command, Some(Command::Toggle)));
    match parse(&["use", "discord"]).command {
        Some(Command::Use { profile }) => assert_eq!(profile, "discord"),
        other => panic!("{other:?}"),
    }
    assert_eq!(fails(&["use"]), ErrorKind::MissingRequiredArgument);
    assert!(matches!(parse(&["reload"]).command, Some(Command::Reload)));
    assert!(matches!(parse(&["stop"]).command, Some(Command::Stop)));
    match parse(&["logs", "--kind", "desync,failure"]).command {
        Some(Command::Logs(a)) => assert_eq!(a.kind, ["desync", "failure"]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn run_args() {
    let cli = parse(&[
        "run",
        "-p",
        "turkey",
        "--strategy",
        "split(1)",
        "--no-plugins",
        "--compact",
    ]);
    match cli.command {
        Some(Command::Run(a)) => {
            assert_eq!(a.profile.as_deref(), Some("turkey"));
            assert_eq!(a.strategy.as_deref(), Some("split(1)"));
            assert!(a.no_plugins && a.compact);
        }
        other => panic!("{other:?}"),
    }
    match parse(&["run", "--profile-file", "my.toml"]).command {
        Some(Command::Run(a)) => assert_eq!(a.profile_file.as_deref(), Some(Path::new("my.toml"))),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fails(&["run", "-p", "x", "--profile-file", "y.toml"]),
        ErrorKind::ArgumentConflict
    );
}

#[test]
fn check_args() {
    let cli = parse(&[
        "check",
        "discord.com",
        "https://youtube.com",
        "--http",
        "--timeout",
        "3",
        "--alt-dns",
        "off",
    ]);
    match cli.command {
        Some(Command::Check(a)) => {
            assert_eq!(a.domains, ["discord.com", "https://youtube.com"]);
            assert!(a.http);
            assert_eq!(a.timeout, 3);
            assert_eq!(a.alt_dns, "off");
            assert!(a.list.is_none());
        }
        other => panic!("{other:?}"),
    }
    match parse(&["check", "-l", "discord"]).command {
        Some(Command::Check(a)) => {
            assert_eq!(a.list.as_deref(), Some("discord"));
            assert_eq!(a.timeout, 5);
            assert_eq!(a.alt_dns, "77.88.8.8:1253");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fails(&["check", "--timeout", "abc"]),
        ErrorKind::ValueValidation
    );
}

#[test]
fn auto_args() {
    match parse(&["auto"]).command {
        Some(Command::Auto(a)) => {
            assert!(a.domains.is_empty());
            assert!(matches!(a.protocol, TuneProto::Tls));
            assert_eq!((a.attempts, a.timeout), (2, 4));
            assert_eq!((a.save_as.as_str(), a.base.as_str()), ("auto", "default"));
            assert!(!a.full && !a.dry_run && !a.apply);
        }
        other => panic!("{other:?}"),
    }
    let cli = parse(&[
        "auto",
        "discord.com",
        "--protocol",
        "http",
        "--full",
        "--save-as",
        "isp",
        "--base",
        "turkey",
        "--dry-run",
        "--apply",
    ]);
    match cli.command {
        Some(Command::Auto(a)) => {
            assert_eq!(a.domains, ["discord.com"]);
            assert!(matches!(a.protocol, TuneProto::Http));
            assert!(a.full && a.dry_run && a.apply);
            assert_eq!(a.save_as, "isp");
            assert_eq!(a.base, "turkey");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fails(&["auto", "--protocol", "quic"]),
        ErrorKind::InvalidValue
    );
}

#[test]
fn profile_commands() {
    assert!(matches!(
        parse(&["profile", "list"]).command,
        Some(Command::Profile(ProfileCommand::List))
    ));
    match parse(&["profile", "show", "turkey", "--raw"]).command {
        Some(Command::Profile(ProfileCommand::Show { name, raw })) => {
            assert_eq!(name, "turkey");
            assert!(raw);
        }
        other => panic!("{other:?}"),
    }
    let cli = parse(&[
        "profile",
        "new",
        "mine",
        "--from",
        "turkey",
        "--description",
        "my ISP",
    ]);
    match cli.command {
        Some(Command::Profile(ProfileCommand::New {
            name,
            from,
            description,
        })) => {
            assert_eq!(
                (name.as_str(), from.as_str(), description.as_str()),
                ("mine", "turkey", "my ISP")
            );
        }
        other => panic!("{other:?}"),
    }
    match parse(&["profile", "new", "mine"]).command {
        Some(Command::Profile(ProfileCommand::New {
            from, description, ..
        })) => {
            assert_eq!(from, "default");
            assert!(description.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        parse(&["profile", "edit", "x"]).command,
        Some(Command::Profile(ProfileCommand::Edit { .. }))
    ));
    match parse(&["profile", "delete", "x", "-y"]).command {
        Some(Command::Profile(ProfileCommand::Delete { yes, .. })) => assert!(yes),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        parse(&["profile", "validate", "a.toml"]).command,
        Some(Command::Profile(ProfileCommand::Validate { .. }))
    ));
    assert!(matches!(
        parse(&["profile", "default", "turkey"]).command,
        Some(Command::Profile(ProfileCommand::Default { .. }))
    ));
    assert_eq!(
        fails(&["profile"]),
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    );
}

#[test]
fn plugin_commands() {
    assert!(matches!(
        parse(&["plugin", "list"]).command,
        Some(Command::Plugin(PluginCommand::List))
    ));
    assert!(matches!(
        parse(&["plugin", "new", "x"]).command,
        Some(Command::Plugin(PluginCommand::New { .. }))
    ));
    match parse(&["plugin", "enable", "x", "-p", "mine"]).command {
        Some(Command::Plugin(PluginCommand::Enable { name, profile })) => {
            assert_eq!(name, "x");
            assert_eq!(profile.as_deref(), Some("mine"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        parse(&["plugin", "disable", "x"]).command,
        Some(Command::Plugin(PluginCommand::Disable {
            profile: None,
            ..
        }))
    ));
    assert!(matches!(
        parse(&["plugin", "test", "x"]).command,
        Some(Command::Plugin(PluginCommand::Test { .. }))
    ));
}

#[test]
fn list_and_learned_commands() {
    assert!(matches!(
        parse(&["list", "show"]).command,
        Some(Command::List(ListCommand::Show))
    ));
    assert!(matches!(
        parse(&["list", "cat", "discord"]).command,
        Some(Command::List(ListCommand::Cat { .. }))
    ));
    match parse(&["list", "match", "discord.com", "-p", "turkey"]).command {
        Some(Command::List(ListCommand::Match { host, profile })) => {
            assert_eq!(host, "discord.com");
            assert_eq!(profile.as_deref(), Some("turkey"));
        }
        other => panic!("{other:?}"),
    }
    match parse(&["learned", "--forget", "discord.com"]).command {
        Some(Command::Learned(a)) => assert_eq!(a.forget.as_deref(), Some("discord.com")),
        other => panic!("{other:?}"),
    }
    match parse(&["learned", "--all", "-p", "turkey"]).command {
        Some(Command::Learned(a)) => assert!(a.all && a.profile.as_deref() == Some("turkey")),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fails(&["learned", "--all", "--forget", "x"]),
        ErrorKind::ArgumentConflict
    );
}

#[test]
fn driver_and_service_commands() {
    assert!(matches!(
        parse(&["driver", "status"]).command,
        Some(Command::Driver(DriverCommand::Status))
    ));
    match parse(&["driver", "install", "--from-zip", "wd.zip"]).command {
        Some(Command::Driver(DriverCommand::Install { from_zip })) => {
            assert_eq!(from_zip.as_deref(), Some(Path::new("wd.zip")));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        parse(&["driver", "unload"]).command,
        Some(Command::Driver(DriverCommand::Unload))
    ));
    assert!(matches!(
        parse(&["driver", "remove"]).command,
        Some(Command::Driver(DriverCommand::Remove))
    ));
    match parse(&["service", "install", "-p", "turkey", "--manual"]).command {
        Some(Command::Service(ServiceCommand::Install { profile, manual })) => {
            assert_eq!(profile.as_deref(), Some("turkey"));
            assert!(manual);
        }
        other => panic!("{other:?}"),
    }
    for sub in ["uninstall", "start", "stop", "status"] {
        assert!(matches!(
            parse(&["service", sub]).command,
            Some(Command::Service(_))
        ));
    }
}

#[test]
fn misc_and_internal_commands() {
    assert!(matches!(parse(&["doctor"]).command, Some(Command::Doctor)));
    assert!(matches!(
        parse(&["completions", "powershell"]).command,
        Some(Command::Completions { .. })
    ));
    assert_eq!(fails(&["completions", "cmd"]), ErrorKind::InvalidValue);
    match parse(&["daemon", "--profile", "turkey"]).command {
        Some(Command::Daemon(a)) => assert_eq!(a.profile.as_deref(), Some("turkey")),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        parse(&["service-run"]).command,
        Some(Command::ServiceRun)
    ));
    assert_eq!(fails(&["frobnicate"]), ErrorKind::InvalidSubcommand);
}

#[test]
fn help_and_version_are_not_errors() {
    for args in [&["--help"][..], &["--version"], &["check", "--help"]] {
        let argv = std::iter::once("fastdpi").chain(args.iter().copied());
        let e = Cli::try_parse_from(argv).unwrap_err();
        assert!(!e.use_stderr(), "{args:?} should print to stdout");
    }
    // Internal commands and flags are hidden from the help.
    let help = Cli::command().render_help().to_string();
    assert!(!help.contains("service-run"));
    assert!(!help.contains("relaunched"));
    assert!(help.contains("Quick start"));
}
