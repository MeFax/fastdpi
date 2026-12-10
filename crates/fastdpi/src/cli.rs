//! Command-line interface definition.

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

const ABOUT: &str = "Fast, profile-driven, pluggable DPI circumvention for Windows";

const AFTER_HELP: &str = "\
Quick start:
  fastdpi check discord.com          diagnose how a site is blocked (no admin needed)
  fastdpi auto discord.com           find a strategy that works for your ISP and save it
  fastdpi on                         start the background engine (the profile it ran last,
                                     else the default profile: universal, every site)
  fastdpi off                        turn bypass off instantly
  fastdpi run -p turkey              run in the foreground with a live event log

Who controls the running engine:
  status works for every user signed in to this PC. What names the hosts being
  visited (logs, learned) and changing the engine (on, off [--unload], toggle, use,
  reload, stop, learned --forget) need an elevated terminal or the account that
  started it (with `on` or `service install`); driver unload always needs an
  elevated terminal.";

#[derive(Debug, Parser)]
#[command(
    name = "fastdpi",
    version,
    about = ABOUT,
    after_help = AFTER_HELP,
    propagate_version = true,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub global: GlobalArgs,
}

#[derive(Debug, Args, Clone)]
pub struct GlobalArgs {
    /// Data directory (default: %ProgramData%\fastdpi; without administrator
    /// rights, FASTDPI_HOME also sets it)
    // Not `env = "FASTDPI_HOME"`: with administrator rights only the command
    // line counts (`ctx::chosen_home`), and only it is passed on.
    #[arg(long, global = true, value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Increase log verbosity (-v debug, -vv trace)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Only print errors
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Disable colors
    // FalseyValueParser: NO_COLOR is "any non-empty value", not a strict bool
    // (the default parser rejects `NO_COLOR=1`).
    #[arg(long, global = true, env = "NO_COLOR", value_parser = clap::builder::FalseyValueParser::new())]
    pub no_color: bool,

    /// Machine-readable JSON output where supported
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the background engine (or enable it if already running)
    On(OnArgs),
    /// Turn bypass off instantly (engine keeps running, traffic untouched)
    Off(OffArgs),
    /// Toggle bypass on/off
    Toggle,
    /// Show engine state and counters
    Status,
    /// Switch the running engine to another profile without downtime
    Use {
        /// Profile name
        profile: String,
    },
    /// Re-read the active profile and plugins
    Reload,
    /// Stop the background engine
    Stop,
    /// Stream live events from the background engine
    Logs(LogsArgs),

    /// Run the engine in the foreground with a live event log
    Run(RunArgs),

    /// Diagnose blocking of domains (DNS, TLS, HTTP); no admin required
    Check(CheckArgs),
    /// Auto-tune: find a strategy that unblocks the given domains on this network
    ///
    /// Candidates are tried from the least invasive on, and the first that
    /// unblocks every domain is saved; with --full every candidate is tried
    /// and the fastest that works is saved, with up to three runners-up.
    Auto(AutoArgs),

    /// Manage profiles
    #[command(subcommand, subcommand_required = true, arg_required_else_help = true)]
    Profile(ProfileCommand),
    /// Manage Lua plugins
    #[command(subcommand, subcommand_required = true, arg_required_else_help = true)]
    Plugin(PluginCommand),
    /// Inspect host lists
    #[command(subcommand, subcommand_required = true, arg_required_else_help = true)]
    List(ListCommand),
    /// Inspect or reset what auto mode has learned
    Learned(LearnedArgs),
    /// Manage the WinDivert driver
    #[command(subcommand, subcommand_required = true, arg_required_else_help = true)]
    Driver(DriverCommand),
    /// Install fastdpi as a Windows service (starts at boot)
    #[command(subcommand, subcommand_required = true, arg_required_else_help = true)]
    Service(ServiceCommand),
    /// Check the environment for common problems
    Doctor,
    /// Install the latest signed release of fastdpi
    ///
    /// Downloads it from GitHub, checks its signature and checksum, replaces
    /// this fastdpi.exe and restarts the engine or service that ran it.
    /// Never installs an older release.
    Update(UpdateArgs),
    /// Print shell completions
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Internal: background daemon entry point
    #[command(hide = true)]
    Daemon(DaemonArgs),
    /// Internal: Windows service entry point
    #[command(hide = true)]
    ServiceRun(DaemonArgs),
}

#[derive(Debug, Args)]
pub struct OnArgs {
    /// Profile to start with (default: the profile the engine ran last,
    /// else config.toml default-profile)
    #[arg(short, long)]
    pub profile: Option<String>,
    /// Start the background engine with bypass off (`fastdpi update`
    /// restarts an engine that was off this way)
    #[arg(long, hide = true)]
    pub disabled: bool,
    /// Answer DNS queries over DNS-over-HTTPS (the profile's [dns] doh
    /// servers) for this run, whatever its [dns] mode says
    #[arg(long)]
    pub doh: bool,
}

#[derive(Debug, Args)]
pub struct OffArgs {
    /// Also unload the WinDivert kernel driver (e.g. before starting an anti-cheat game)
    #[arg(long)]
    pub unload: bool,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Only show these event kinds (comma separated: desync,drop,success,failure,...)
    #[arg(long, value_delimiter = ',')]
    pub kind: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Profile to run (default: the profile the engine ran last, else the
    /// default profile)
    #[arg(short, long)]
    pub profile: Option<String>,
    /// Profile file path instead of a name
    #[arg(long, conflicts_with = "profile", value_name = "FILE")]
    pub profile_file: Option<PathBuf>,
    /// Apply this one strategy to every TLS and HTTP first flight in scope,
    /// whatever the targets, exclusions, rules and auto mode say, and drop
    /// the QUIC the profile intercepts (browsers fall back to TCP). Forced
    /// on Windows servers too: fakes fooled only by md5sig break them (a
    /// warning says so)
    #[arg(long, value_name = "DSL")]
    pub strategy: Option<String>,
    /// Do not load plugins
    #[arg(long)]
    pub no_plugins: bool,
    /// Answer DNS queries over DNS-over-HTTPS (the profile's [dns] doh
    /// servers), whatever its [dns] mode says
    #[arg(long)]
    pub doh: bool,
    /// Do not print success events
    #[arg(long)]
    pub compact: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Domains or URLs to check
    pub domains: Vec<String>,
    /// Also check every domain of a built-in or file host list
    #[arg(short, long)]
    pub list: Option<String>,
    /// Per-step timeout in seconds
    #[arg(long, default_value_t = 5)]
    pub timeout: u64,
    /// Also probe plain HTTP (port 80)
    #[arg(long)]
    pub http: bool,
    /// Alternative DNS resolver to compare with (ip:port, "off" to disable)
    #[arg(long, default_value = "77.88.8.8:1253")]
    pub alt_dns: String,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TuneProto {
    Tls,
    Http,
}

#[derive(Debug, Args)]
pub struct AutoArgs {
    /// Domains that must become reachable (default: discord.com youtube.com)
    pub domains: Vec<String>,
    /// Protocol to tune
    #[arg(long, value_enum, default_value_t = TuneProto::Tls)]
    pub protocol: TuneProto,
    /// Try every candidate and save the fastest that works, not the first
    #[arg(long)]
    pub full: bool,
    /// Probes per domain per candidate
    #[arg(long, default_value_t = 2)]
    pub attempts: u32,
    /// Per-probe timeout in seconds
    #[arg(long, default_value_t = 4)]
    pub timeout: u64,
    /// Profile to save the result as (built-in names are refused)
    ///
    /// The saved profile is a complete copy of --base, without `extends`, in
    /// which the chain the tuned domains use starts with the winner. A user
    /// profile of that name is replaced. Nothing is saved with --dry-run or
    /// when no candidate works.
    #[arg(long, value_name = "NAME", default_value = "auto")]
    pub save_as: String,
    /// Base profile for the saved profile
    #[arg(long, default_value = "default")]
    pub base: String,
    /// Do not save anything, only report
    #[arg(long)]
    pub dry_run: bool,
    /// Switch the running engine to the new profile afterwards
    #[arg(long)]
    pub apply: bool,
    /// Control site the winner must not break (repeatable; replaces the
    /// built-in ones)
    ///
    /// A candidate that unblocks every domain is also tried on the given
    /// domains that already work and on these sites (by default
    /// www.wikipedia.org, www.cloudflare.com, www.office.com and
    /// outlook.live.com) when they work without bypass; one that breaks
    /// any of them is refused and the next candidate tried.
    #[arg(long = "control", value_name = "DOMAIN", conflicts_with = "no_controls")]
    pub controls: Vec<String>,
    /// Do not try the winner on sites that work without bypass
    #[arg(long)]
    pub no_controls: bool,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List built-in and user profiles
    List,
    /// Print a profile (resolved, or raw source with --raw)
    Show {
        name: String,
        #[arg(long)]
        raw: bool,
    },
    /// Create a new user profile
    New {
        name: String,
        /// Base profile to extend
        #[arg(long, default_value = "default")]
        from: String,
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Open a user profile in an editor ($VISUAL, $EDITOR or Notepad; Notepad when elevated)
    Edit { name: String },
    /// Delete a user profile
    Delete {
        name: String,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Validate a profile by name or file path
    Validate { target: String },
    /// Set the default profile (and forget the last used one, so `on`
    /// starts this one)
    Default { name: String },
}

#[derive(Debug, Subcommand)]
pub enum PluginCommand {
    /// List installed plugins
    List,
    /// Create a plugin from the template
    New { name: String },
    /// Enable a plugin in a profile
    Enable {
        name: String,
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Disable a plugin in a profile
    Disable {
        name: String,
        #[arg(short, long)]
        profile: Option<String>,
    },
    /// Load a plugin in a sandbox and report problems
    Test { name: String },
}

#[derive(Debug, Subcommand)]
pub enum ListCommand {
    /// Show available built-in and user host lists
    Show,
    /// Print the patterns of a list
    Cat { name: String },
    /// Test whether a host or address is targeted, and by which list, rule and chain
    Match {
        /// Host name, URL or IP address
        host: String,
        /// The address the host connects to, for IP targets and rules
        #[arg(long, value_name = "ADDRESS")]
        ip: Option<String>,
        #[arg(short, long)]
        profile: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct LearnedArgs {
    /// Forget a host, under every rule; HOST#RULE forgets only what was
    /// learned under that rule (use --all alone to forget everything)
    #[arg(long, value_name = "HOST")]
    pub forget: Option<String>,
    /// With --forget: only the host's entry under this [[rules]] entry
    /// (its name, or rules[N] for an unnamed rule)
    #[arg(long, value_name = "RULE", requires = "forget")]
    pub rule: Option<String>,
    /// Forget everything learned for the profile (instead of --forget)
    #[arg(long, conflicts_with = "forget")]
    pub all: bool,
    /// Profile namespace (default: the running engine's, else the profile
    /// `fastdpi on` starts)
    #[arg(short, long)]
    pub profile: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum DriverCommand {
    /// Show driver files and service state
    Status,
    /// Download and install the WinDivert driver files
    Install {
        /// Install from a local WinDivert zip instead of downloading
        #[arg(long, value_name = "ZIP")]
        from_zip: Option<PathBuf>,
    },
    /// Stop (unload) the WinDivert kernel driver
    Unload,
    /// Remove driver files from the data directory
    Remove,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Install and start the fastdpi service
    Install {
        /// Profile the service always starts with (default: decided at each
        /// start, like `fastdpi on`: the profile the engine ran last, else the
        /// default profile)
        #[arg(short, long)]
        profile: Option<String>,
        /// Start on demand instead of at boot
        #[arg(long)]
        manual: bool,
    },
    /// Stop and remove the service
    Uninstall,
    /// Start the service
    Start,
    /// Stop the service
    Stop,
    /// Show service state
    Status,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Only say whether a newer release exists
    #[arg(long)]
    pub check: bool,
    /// Do not ask before installing
    #[arg(short = 'y', long, conflicts_with = "check")]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[arg(short, long)]
    pub profile: Option<String>,
    /// SID of the account that may change the engine without elevation
    /// (set by `on` and `service install` to the user who ran them)
    #[arg(long, value_name = "SID")]
    pub controller: Option<String>,
    /// Start with bypass off
    #[arg(long)]
    pub disabled: bool,
    /// DNS over HTTPS whatever the profile's [dns] mode says (`on --doh`)
    #[arg(long)]
    pub doh: bool,
}
