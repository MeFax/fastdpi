//! End-to-end tests of the `fastdpi` binary in a throw-away data directory.
//!
//! Nothing here needs administrator rights or the network: every command
//! runs with `--home` naming a temporary directory and
//! `FASTDPI_PIPE` at a pipe name no daemon uses (in the protected prefix
//! when elevated, where the binary takes no other).
//!
//! Run as administrator (as on GitHub's Windows runners) the binary is
//! elevated too and refuses a data directory other accounts could swap,
//! such as one in the build folder. The directories then go under
//! `%ProgramData%`, where the elevated binary locks them down like its real
//! data directory, so those runs cover that path as well.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Home {
    dir: PathBuf,
    pipe: String,
}

impl Home {
    fn new(tag: &str) -> Home {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = temp_base().join(format!("fastdpi-it-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Elevated, the binary only takes a pipe name other accounts cannot
        // create first.
        let prefix = if fastdpi_sys::admin::is_elevated() { r"ProtectedPrefix\Administrators\" } else { "" };
        Home { dir, pipe: format!("{prefix}fastdpi-it-{}-{n}", std::process::id()) }
    }

    /// The binary with `--home` naming this directory: an elevated process
    /// takes its data directory from the command line only.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.command_without_home(&[]);
        command.arg("--home").arg(&self.dir).args(args);
        command
    }

    /// The binary without `--home` (and without `FASTDPI_HOME`).
    fn command_without_home(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fastdpi"));
        command
            .args(args)
            .env_remove("FASTDPI_HOME")
            .env("FASTDPI_PIPE", &self.pipe)
            .env("NO_COLOR", "1")
            .env_remove("EDITOR")
            .env_remove("VISUAL");
        command
    }

    fn run(&self, args: &[&str]) -> Run {
        Run::from(self.command(args).stdin(Stdio::null()).output().unwrap())
    }

    /// Runs with `input` on stdin.
    fn run_with_input(&self, args: &[&str], input: &str) -> Run {
        let mut child =
            self.command(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        Run::from(child.wait_with_output().unwrap())
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.join(relative)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Where the test data directories go: the build's temp folder, or when
/// the tests run as administrator `%ProgramData%\fastdpi-tests` (see the
/// module docs).
fn temp_base() -> PathBuf {
    if fastdpi_sys::admin::is_elevated() {
        let base = fastdpi_sys::install::program_data().expect("locate ProgramData").join("fastdpi-tests");
        std::fs::create_dir_all(&base).unwrap();
        return base;
    }
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
}

#[derive(Debug)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Run {
        Run {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

impl Run {
    #[track_caller]
    fn ok(self) -> Run {
        assert_eq!(self.code, 0, "expected success: {self:#?}");
        self
    }

    #[track_caller]
    fn code(self, code: i32) -> Run {
        assert_eq!(self.code, code, "unexpected exit code: {self:#?}");
        self
    }

    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    #[track_caller]
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {self:#?}"))
    }
}

#[test]
fn bare_invocations_print_help() {
    let home = Home::new("help");
    let run = home.run(&[]).code(2);
    assert!(run.all().contains("Usage:"), "{run:#?}");
    // --home is given and NO_COLOR set, which used to hide the group help.
    for group in ["profile", "plugin", "list", "driver", "service"] {
        let run = home.run(&[group]).code(2);
        assert!(run.all().contains("Commands:"), "{group}: {run:#?}");
        assert!(run.all().contains(&format!("fastdpi.exe {group}")) || run.all().contains(&format!("fastdpi {group}")));
    }
    let run = home.run(&["--help"]).ok();
    assert!(run.stdout.contains("Quick start:"));
    let run = home.run(&["--version"]).ok();
    assert!(run.stdout.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn usage_errors_exit_2() {
    let home = Home::new("usage");
    home.run(&["frobnicate"]).code(2);
    home.run(&["learned", "--forget", "a.com", "--all"]).code(2);
    let run = home.run(&["check"]).code(2);
    assert!(run.stderr.contains("nothing to check"), "{run:#?}");
    home.run(&["check", "example.com", "--alt-dns", "nonsense"]).code(2);
    home.run(&["logs", "--kind", "bogus"]).code(2);
    // NO_COLOR=1 must not be rejected as a non-boolean value.
    let run = home.command(&["profile", "list"]).env("NO_COLOR", "1").output().unwrap();
    assert!(run.status.success());
}

#[test]
fn control_commands_need_a_running_engine() {
    let home = Home::new("control");
    for args in [
        &["status"][..],
        &["status", "--json"],
        &["off"],
        &["off", "--unload"],
        &["toggle"],
        &["use", "turkey"],
        &["reload"],
        &["stop"],
        &["logs"],
    ] {
        let run = home.run(args).code(3);
        assert!(run.stderr.contains("fastdpi is not running"), "{args:?}: {run:#?}");
        assert!(run.stderr.contains("fastdpi on"), "{args:?}: hint missing");
    }
    // A profile that does not exist is reported before anything else.
    home.run(&["use", "no-such-profile"]).code(1);
}

#[test]
fn profile_lifecycle() {
    let home = Home::new("profile");
    let run = home.run(&["profile", "list"]).ok();
    for name in ["default", "turkey", "minimal", "aggressive"] {
        assert!(run.stdout.contains(name), "{name}: {run:#?}");
    }
    let run = home.run(&["profile", "show", "default"]).ok();
    assert!(run.stdout.contains("[tls]") && run.stdout.contains("name = \"default\""), "{run:#?}");
    let run = home.run(&["profile", "show", "turkey", "--raw"]).ok();
    assert!(!run.stdout.is_empty());
    let shown = home.run(&["profile", "show", "default", "--json"]).ok().json();
    assert_eq!(shown["name"], "default");
    home.run(&["profile", "show", "no-such-profile"]).code(1);

    // new
    let run = home.run(&["profile", "new", "mine", "--from", "turkey", "--description", "test profile"]).ok();
    assert!(run.stdout.contains("created profile mine"), "{run:#?}");
    let file = home.path("profiles/mine.toml");
    assert!(std::fs::read_to_string(&file).unwrap().contains("extends = \"turkey\""));
    home.run(&["profile", "new", "mine"]).code(1);
    let run = home.run(&["profile", "new", "default"]).code(1);
    assert!(run.stderr.contains("built-in"), "{run:#?}");
    home.run(&["profile", "new", "bad name"]).code(2);
    home.run(&["profile", "new", "other", "--from", "no-such-base"]).code(1);
    let resolved = home.run(&["profile", "show", "mine"]).ok();
    assert!(resolved.stdout.contains("description = \"test profile\""), "{resolved:#?}");

    // list shows it
    let list = home.run(&["profile", "list", "--json"]).ok().json();
    let mine = list.as_array().unwrap().iter().find(|p| p["name"] == "mine").expect("mine is listed");
    assert_eq!(mine["source"], "user");
    assert_eq!(mine["description"], "test profile");

    // validate by name and by file
    let run = home.run(&["profile", "validate", "mine"]).ok();
    assert!(run.stdout.contains("is valid"), "{run:#?}");
    let report = home.run(&["profile", "validate", "mine", "--json"]).ok().json();
    assert_eq!(report["valid"], true);
    // Outside the data directory: an elevated run refuses a data
    // directory holding files that are not its own.
    let files = Home::new("profile-files");
    let bad = files.path("bad.toml");
    std::fs::write(&bad, "[tls]\nstrategy = \"frobnicate(1)\"\n").unwrap();
    let run = home.run(&["profile", "validate", bad.to_str().unwrap()]).code(1);
    assert!(run.stderr.contains("invalid"), "{run:#?}");
    let good = files.path("good.toml");
    std::fs::write(&good, "extends = \"minimal\"\n").unwrap();
    home.run(&["profile", "validate", good.to_str().unwrap()]).ok();
    home.run(&["profile", "validate", "no-such-profile"]).code(1);

    // default
    home.run(&["profile", "default", "no-such-profile"]).code(1);
    home.run(&["profile", "default", "mine"]).ok();
    let config = std::fs::read_to_string(home.path("config.toml")).unwrap();
    assert!(config.contains("default-profile = \"mine\""), "{config}");
    let list = home.run(&["profile", "list", "--json"]).ok().json();
    let default: Vec<_> = list.as_array().unwrap().iter().filter(|p| p["default"] == true).collect();
    assert_eq!(default.len(), 1);
    assert_eq!(default[0]["name"], "mine");

    // edit: built-ins have no file to edit
    let run = home.run(&["profile", "edit", "turkey"]).code(1);
    assert!(run.stderr.contains("fastdpi profile new"), "{run:#?}");

    // delete: asks first
    home.run_with_input(&["profile", "delete", "mine"], "n\n").code(1);
    assert!(file.exists());
    home.run_with_input(&["profile", "delete", "mine"], "y\n").ok();
    assert!(!file.exists());
    home.run(&["profile", "new", "mine"]).ok();
    home.run(&["profile", "delete", "mine", "-y"]).ok();
    assert!(!file.exists());
    home.run(&["profile", "delete", "mine", "-y"]).code(1);
    let run = home.run(&["profile", "delete", "default", "-y"]).code(1);
    assert!(run.stderr.contains("built-in"), "{run:#?}");
}

/// The profile `fastdpi on` starts without `-p`: the built-in `universal`
/// out of the box, the one the background engine ran last (`last-profile`,
/// which the engine records) while it still loads, and the default profile
/// again after `profile default` or once the last one is deleted.
#[test]
fn default_and_last_profile() {
    let home = Home::new("last-profile");
    let marked = |key: &str| -> Vec<String> {
        let list = home.run(&["profile", "list", "--json"]).ok().json();
        list.as_array().unwrap().iter().filter(|p| p[key] == true).map(|p| p["name"].as_str().unwrap().into()).collect()
    };
    let config = || std::fs::read_to_string(home.path("config.toml")).unwrap_or_default();
    let doctor_last = || {
        let findings = home.run(&["doctor", "--json"]).json();
        findings.as_array().unwrap().iter().find(|f| f["check"] == "last profile").cloned()
    };

    // Out of the box: universal, with no warning about targeting every site.
    assert_eq!(marked("default"), ["universal"]);
    assert_eq!(marked("next"), ["universal"]);
    assert!(marked("last").is_empty());
    let run = home.run(&["status"]).code(3);
    assert!(run.stderr.contains("profile universal, the default profile"), "{run:#?}");
    let run = home.run(&["profile", "validate", "universal"]).ok();
    assert!(!run.all().contains("targets.all"), "{run:#?}");
    let run = home.run(&["profile", "show", "aggressive"]).ok();
    assert!(!run.all().contains("modifies every connection"), "{run:#?}");
    let run = home.run(&["profile", "list"]).ok();
    assert!(run.all().contains("`fastdpi on` starts it"), "{run:#?}");
    assert!(doctor_last().is_none(), "nothing remembered");

    // What the engine records after `on -p turkey` or `use turkey`.
    std::fs::write(home.path("config.toml"), "# my settings\nlast-profile = \"turkey\"\n").unwrap();
    assert_eq!(marked("default"), ["universal"]);
    assert_eq!(marked("last"), ["turkey"]);
    assert_eq!(marked("next"), ["turkey"]);
    let run = home.run(&["status"]).code(3);
    assert!(run.stderr.contains("profile turkey, the last used one"), "{run:#?}");
    let run = home.run(&["profile", "list"]).ok();
    assert!(run.all().contains("`fastdpi on` resumes it"), "{run:#?}");
    assert_eq!(doctor_last().unwrap()["level"], "ok");

    // A remembered profile that no longer loads is passed over.
    std::fs::write(home.path("config.toml"), "last-profile = \"gone\"\n").unwrap();
    assert_eq!(marked("next"), ["universal"]);
    let run = home.run(&["profile", "list"]).ok();
    assert!(run.stderr.contains("the last used profile 'gone' does not load"), "{run:#?}");
    assert_eq!(doctor_last().unwrap()["level"], "warn");

    // Deleting the remembered profile forgets it.
    home.run(&["profile", "new", "mine", "--from", "minimal"]).ok();
    std::fs::write(home.path("config.toml"), "# my settings\nlast-profile = \"mine\"\n").unwrap();
    assert_eq!(marked("next"), ["mine"]);
    let run = home.run(&["profile", "delete", "mine", "-y"]).ok();
    assert!(run.all().contains("was the last used profile"), "{run:#?}");
    assert_eq!(config(), "# my settings\n");
    assert_eq!(marked("next"), ["universal"]);

    // `profile default` is an explicit choice: it wins over the last one.
    std::fs::write(home.path("config.toml"), "# my settings\nlast-profile = \"turkey\"\n").unwrap();
    let run = home.run(&["profile", "default", "minimal"]).ok();
    assert!(run.all().contains("forgot the last used profile 'turkey'"), "{run:#?}");
    assert_eq!(config(), "# my settings\ndefault-profile = \"minimal\"\n");
    assert_eq!(marked("default"), ["minimal"]);
    assert_eq!(marked("next"), ["minimal"]);
    assert!(marked("last").is_empty());
    let run = home.run(&["status"]).code(3);
    assert!(run.stderr.contains("profile minimal, the default profile"), "{run:#?}");

    // An explicit default-profile from before is kept, `default` included.
    std::fs::write(home.path("config.toml"), "default-profile = \"default\"\n").unwrap();
    assert_eq!(marked("next"), ["default"]);
}

/// `run --profile-file`: the elevated engine refuses a profile file that
/// other accounts can change, before it loads anything else (no driver is
/// touched). Needs administrator rights: without them `run` would ask for
/// elevation, so the test only runs elevated (as on GitHub's runners).
#[cfg(windows)]
#[test]
fn elevated_run_refuses_a_profile_file_others_can_change() {
    if !fastdpi_sys::admin::is_elevated() {
        eprintln!("skipped: needs administrator rights");
        return;
    }
    let home = Home::new("run-profile-file");
    let files = Home::new("run-profile-file-src");
    let file = files.path("mine.toml");
    std::fs::write(&file, "extends = \"minimal\"\n").unwrap();
    // Let standard users change it, whatever the folder already allows.
    let status =
        Command::new("icacls").arg(&file).args(["/grant", "*S-1-5-32-545:(M)"]).stdout(Stdio::null()).status().unwrap();
    assert!(status.success());
    // Validating it needs no rights and stays allowed.
    home.run(&["profile", "validate", file.to_str().unwrap()]).ok();
    let run = home.run(&["run", "--profile-file", file.to_str().unwrap()]);
    assert_ne!(run.code, 0, "{run:#?}");
    assert!(run.stderr.contains("refusing to load the profile file"), "{run:#?}");
    assert!(run.stderr.contains("can be changed by other accounts"), "{run:#?}");
}

/// `run --profile-file` with a network path is refused before anything
/// opens it, in this terminal: the elevated engine would refuse it too,
/// and opening it there would hand the administrator's credentials to
/// whoever runs the server.
#[cfg(windows)]
#[test]
fn run_refuses_a_network_profile_file_without_opening_it() {
    let home = Home::new("run-profile-file-unc");
    let run = home.run(&["run", "--profile-file", r"\\attacker.invalid\share\mine.toml"]);
    assert_ne!(run.code, 0, "{run:#?}");
    assert!(run.stderr.contains("refusing to load the profile file"), "{run:#?}");
    assert!(run.stderr.contains("network or device path"), "{run:#?}");
}

#[test]
fn plugin_lifecycle() {
    let home = Home::new("plugin");
    let run = home.run(&["plugin", "list"]).ok();
    assert!(run.stdout.contains("no plugins"), "{run:#?}");

    // new never overwrites
    home.run(&["plugin", "new", "boost"]).ok();
    let file = home.path("plugins/boost.lua");
    let template = std::fs::read_to_string(&file).unwrap();
    assert!(template.contains("name = \"boost\""));
    std::fs::write(&file, template.replace("version = \"0.1.0\"", "version = \"0.2.0\"")).unwrap();
    home.run(&["plugin", "new", "boost"]).code(1);
    assert!(std::fs::read_to_string(&file).unwrap().contains("0.2.0"));
    home.run(&["plugin", "new", "bad/name"]).code(2);

    // a plugin that picks a strategy for discord.com
    std::fs::write(
        home.path("plugins/picker.lua"),
        r#"return {
  name = "picker",
  version = "1.0",
  description = "picks split(1) for discord",
  on_connection = function(ev)
    if fastdpi.match_host(ev.host, "discord.com") then return { strategy = "split(1)" } end
  end,
}"#,
    )
    .unwrap();
    std::fs::write(home.path("plugins/broken.lua"), "return 42").unwrap();
    // Loads fine, fails on every connection.
    std::fs::write(
        home.path("plugins/crashy.lua"),
        "return { name = \"crashy\", on_connection = function(ev) error(\"oops\") end }",
    )
    .unwrap();

    let list = home.run(&["plugin", "list", "--json"]).ok().json();
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let boost = rows.iter().find(|r| r["name"] == "boost").unwrap();
    assert_eq!(boost["version"], "0.2.0");
    assert!(rows.iter().find(|r| r["name"] == "broken").unwrap()["error"].is_string());
    let run = home.run(&["plugin", "list"]).ok();
    assert!(run.stdout.contains("picker") && run.stdout.contains("on_connection"), "{run:#?}");

    // test
    let run = home.run(&["plugin", "test", "boost"]).ok();
    assert!(run.stdout.contains("default (keep fastdpi's decision)"), "{run:#?}");
    let run = home.run(&["plugin", "test", "picker"]).ok();
    assert!(run.stdout.contains("strategy split(1)"), "{run:#?}");
    let tested = home.run(&["plugin", "test", "picker", "--json"]).ok().json();
    assert_eq!(tested["decision"], "strategy split(1)");
    home.run(&["plugin", "test", "broken"]).code(1);
    home.run(&["plugin", "test", "missing"]).code(1);
    let run = home.run(&["plugin", "test", "crashy"]).code(1);
    assert!(run.stdout.contains("on_connection failed") && run.stdout.contains("oops"), "{run:#?}");
    let tested = home.run(&["plugin", "test", "crashy", "--json"]).code(1).json();
    assert!(tested["error"].as_str().unwrap().contains("oops"), "{tested}");

    // enable / disable edit the user profile and keep `extends`
    home.run(&["profile", "new", "mine", "--from", "turkey"]).ok();
    let profile = home.path("profiles/mine.toml");
    home.run(&["plugin", "enable", "boost", "-p", "mine"]).ok();
    home.run(&["plugin", "enable", "picker", "-p", "mine"]).ok();
    let text = std::fs::read_to_string(&profile).unwrap();
    assert!(text.contains("extends = \"turkey\""), "{text}");
    assert!(text.contains("# fastdpi profile \"mine\""), "comments are kept: {text}");
    assert!(text.contains("enabled = [\"boost\", \"picker\"]"), "{text}");
    let shown = home.run(&["profile", "show", "mine", "--json"]).ok().json();
    assert_eq!(shown["plugins"]["enabled"], serde_json::json!(["boost", "picker"]));
    let run = home.run(&["plugin", "list"]).ok();
    assert!(run.stdout.contains("mine"), "enabled-in column: {run:#?}");

    home.run(&["plugin", "disable", "boost", "-p", "mine"]).ok();
    let shown = home.run(&["profile", "show", "mine", "--json"]).ok().json();
    assert_eq!(shown["plugins"]["enabled"], serde_json::json!(["picker"]));
    home.run(&["plugin", "enable", "missing", "-p", "mine"]).code(1);

    // the default profile is the built-in `universal`: read-only
    let run = home.run(&["plugin", "enable", "boost"]).code(1);
    assert!(run.stderr.contains("fastdpi profile new"), "{run:#?}");
    // ... until the default is a user profile
    home.run(&["profile", "default", "mine"]).ok();
    home.run(&["plugin", "enable", "boost"]).ok();
    let shown = home.run(&["profile", "show", "mine", "--json"]).ok().json();
    assert_eq!(shown["plugins"]["enabled"], serde_json::json!(["picker", "boost"]));
}

#[test]
fn host_lists() {
    let home = Home::new("lists");
    let run = home.run(&["list", "show"]).ok();
    for name in ["discord", "youtube", "tr-blocked"] {
        assert!(run.stdout.contains(name), "{name}: {run:#?}");
    }
    let run = home.run(&["list", "cat", "discord"]).ok();
    assert!(run.stdout.lines().any(|l| l == "discord.com"), "{run:#?}");
    home.run(&["list", "cat", "no-such-list"]).code(1);
    // Elevated, `list match` secures the data directory (it reads learned
    // state); files put in it before that would be quarantined as planted.
    // Secure it first, as a user's first elevated command would.
    home.run(&["list", "match", "example.org", "-p", "default"]).ok();

    std::fs::create_dir_all(home.path("lists")).unwrap();
    std::fs::write(home.path("lists/mine.txt"), "# my list\nexample.org\n*.sub.example.net\n=exact.test\n").unwrap();
    let lists = home.run(&["list", "show", "--json"]).ok().json();
    let mine = lists.as_array().unwrap().iter().find(|l| l["name"] == "mine").expect("user list shown");
    assert_eq!(mine["source"], "user");
    assert_eq!(mine["patterns"], 3);
    let patterns = home.run(&["list", "cat", "mine", "--json"]).ok().json();
    assert_eq!(patterns, serde_json::json!(["*.sub.example.net", "=exact.test", "example.org"]));

    let run = home.run(&["list", "match", "https://www.discord.com/app", "-p", "default"]).ok();
    assert!(run.stdout.contains("list discord") && run.stdout.contains("targeted: yes"), "{run:#?}");
    let run = home.run(&["list", "match", "example.org", "-p", "default"]).ok();
    assert!(run.stdout.contains("targeted: no"), "{run:#?}");
    // Without -p: the default profile, universal, targets every site.
    let run = home.run(&["list", "match", "example.org"]).ok();
    assert!(run.stdout.contains("in profile universal") && run.stdout.contains("targeted: yes"), "{run:#?}");

    // A profile using the user list, inline domains and an exclusion.
    std::fs::create_dir_all(home.path("profiles")).unwrap();
    std::fs::write(
        home.path("profiles/custom.toml"),
        "extends = \"default\"\n[targets]\nlists = [\"mine\"]\ndomains = [\"inline.test\"]\nexclude = [\"no.example.org\"]\n",
    )
    .unwrap();
    let report = home.run(&["list", "match", "www.example.org", "-p", "custom", "--json"]).ok().json();
    assert_eq!(report["targeted"], true);
    assert_eq!(report["matches"][0]["pattern"], "example.org");
    let report = home.run(&["list", "match", "inline.test", "-p", "custom", "--json"]).ok().json();
    assert_eq!(report["targeted"], true);
    assert_eq!(report["matches"][1]["source"], "domains");
    let report = home.run(&["list", "match", "no.example.org", "-p", "custom", "--json"]).ok().json();
    assert_eq!(report["targeted"], false);
    assert_eq!(report["excluded_by"], "no.example.org");
    home.run(&["list", "match", "x.test", "-p", "no-such-profile"]).code(1);
}

#[test]
fn learned_without_a_daemon() {
    let home = Home::new("learned");
    let run = home.run(&["learned"]).ok();
    assert!(run.stdout.contains("nothing learned"), "{run:#?}");
    assert_eq!(home.run(&["learned", "--json"]).ok().json(), serde_json::json!([]));
    home.run(&["learned", "--forget", "discord.com"]).ok();
    home.run(&["learned", "--all", "-p", "turkey"]).ok();

    std::fs::create_dir_all(home.path("state")).unwrap();
    std::fs::write(
        home.path("state/learned.json"),
        r#"{ "version": 1, "profiles": { "universal": {
            "discord.com": { "level": 2, "auto_listed": false, "successes": 3, "failures": 1, "last_success": 1700000000, "updated": 1700000000 },
            "blocked.test": { "level": 0, "auto_listed": true, "successes": 0, "failures": 2, "updated": 1700000000 }
        } } }"#,
    )
    .unwrap();
    let entries = home.run(&["learned", "--json"]).ok().json();
    assert_eq!(entries.as_array().unwrap().len(), 2);
    let run = home.run(&["learned"]).ok();
    assert!(run.stdout.contains("discord.com") && run.stdout.contains("ago"), "{run:#?}");
    home.run(&["learned", "--forget", "https://Discord.com/"]).ok();
    let entries = home.run(&["learned", "--json"]).ok().json();
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries[0]["host"], "blocked.test");
    // auto-listed hosts count as targeted
    let report = home.run(&["list", "match", "blocked.test", "--json"]).ok().json();
    assert_eq!(report["auto_listed"], true);
    assert_eq!(report["targeted"], true);
    home.run(&["learned", "--all"]).ok();
    assert_eq!(home.run(&["learned", "--json"]).ok().json(), serde_json::json!([]));
}

/// A state file saved as UTF-16 (Notepad, PowerShell) or with a byte order
/// mark reads like UTF-8; one that cannot be used is moved aside with a
/// warning, as the engine does at startup, and does not fail the command.
#[test]
fn learned_state_in_other_encodings_or_damaged() {
    let home = Home::new("learned-encodings");
    // Elevated, the first command secures the data directory; files put in
    // it before that would be quarantined as planted (as they should).
    assert_eq!(home.run(&["learned", "--json"]).ok().json(), serde_json::json!([]));
    std::fs::create_dir_all(home.path("state")).unwrap();
    let json =
        r#"{ "version": 1, "profiles": { "universal": { "discord.com": { "level": 2, "updated": 1700000000 } } } }"#;
    let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(json.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(json.encode_utf16().flat_map(u16::to_be_bytes)).collect();
    let bom: Vec<u8> = b"\xEF\xBB\xBF".iter().copied().chain(json.bytes()).collect();
    for bytes in [le, be, bom] {
        std::fs::write(home.path("state/learned.json"), &bytes).unwrap();
        let entries = home.run(&["learned", "--json"]).ok().json();
        assert_eq!(entries[0]["host"], "discord.com", "{entries}");
        assert_eq!(entries[0]["level"], 2);
        assert_eq!(std::fs::read(home.path("state/learned.json")).unwrap(), bytes, "only read");
    }

    let garbage = [0xC3, 0x28, 0x00, 0xFF, b'{'];
    std::fs::write(home.path("state/learned.json"), garbage).unwrap();
    let run = home.run(&["learned", "--json"]).ok();
    assert_eq!(run.json(), serde_json::json!([]));
    assert!(run.stderr.contains("moved aside"), "{run:#?}");
    assert!(!home.path("state/learned.json").exists());
    let aside: Vec<PathBuf> = std::fs::read_dir(home.path("state"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("learned.json.bad-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(std::fs::read(&aside[0]).unwrap(), garbage);
    let run = home.run(&["learned"]).ok();
    assert!(run.stdout.contains("nothing learned") && run.stderr.is_empty(), "{run:#?}");
}

#[test]
fn completions() {
    let home = Home::new("completions");
    let run = home.run(&["completions", "powershell"]).ok();
    assert!(run.stdout.contains("Register-ArgumentCompleter"), "{run:#?}");
    assert!(run.stdout.contains("'profile'"), "{run:#?}");
    let run = home.run(&["completions", "bash"]).ok();
    assert!(run.stdout.contains("fastdpi"));
}

#[test]
fn driver_status() {
    let home = Home::new("driver");
    let run = home.run(&["driver", "status"]).ok();
    assert!(run.stdout.contains("WinDivert 2.2.2"), "{run:#?}");
    assert!(run.stdout.contains("kernel driver service"), "{run:#?}");
    let status = home.run(&["driver", "status", "--json"]).ok().json();
    assert_eq!(status["pinned_version"], "2.2.2");
    assert!(
        status["search"].as_array().unwrap().iter().any(|d| d["dir"].as_str().unwrap().contains("fastdpi-it-driver"))
    );
}

#[test]
fn doctor_runs() {
    let home = Home::new("doctor");
    let run = home.run(&["doctor"]);
    assert!(run.code == 0 || run.code == 1, "{run:#?}");
    for check in [
        "elevation",
        "install location",
        "windivert",
        "fastdpi service",
        "data directory",
        "config",
        "default profile",
        // The default profile, universal, redirects DNS.
        "dns resolvers",
        "dns upstream",
        "engine",
        "conflicts",
    ] {
        assert!(run.stdout.contains(check), "{check}: {run:#?}");
    }
    assert!(run.stdout.contains("not running"), "{run:#?}");
    let findings = home.run(&["doctor", "--json"]).json();
    // Elevated, doctor also reports on the data directory's security.
    let elevated = fastdpi_sys::admin::is_elevated();
    assert_eq!(findings.as_array().unwrap().len(), 12 + usize::from(elevated), "{findings:#}");
    assert_eq!(findings.as_array().unwrap().iter().any(|f| f["check"] == "data security"), elevated, "{findings:#}");
    // The test binary is built into the user's own target folder.
    let location = findings.as_array().unwrap().iter().find(|f| f["check"] == "install location").unwrap();
    assert_eq!(location["level"], "warn", "{location}");
    assert!(location["hint"].as_str().unwrap().contains("ProgramFiles"), "{location}");

    // A broken config.toml and a missing default profile are failures.
    std::fs::write(home.path("config.toml"), "default-profile = \"gone\"\n").unwrap();
    let findings = home.run(&["doctor", "--json"]).code(1).json();
    let profile = findings.as_array().unwrap().iter().find(|f| f["check"] == "default profile").unwrap();
    assert_eq!(profile["level"], "fail");
    std::fs::write(home.path("config.toml"), "this is not toml").unwrap();
    let findings = home.run(&["doctor", "--json"]).code(1).json();
    let config = findings.as_array().unwrap().iter().find(|f| f["check"] == "config").unwrap();
    assert_eq!(config["level"], "fail");
    // ... and other commands explain the broken file.
    let run = home.run(&["profile", "list"]).code(1);
    assert!(run.stderr.contains("config.toml"), "{run:#?}");

    // What a rebuild quarantined is pointed out until it is reviewed.
    assert!(!findings.as_array().unwrap().iter().any(|f| f["check"] == "quarantine"));
    std::fs::create_dir(home.path("quarantine-20261209-120000")).unwrap();
    let findings = home.run(&["doctor", "--json"]).code(1).json();
    let quarantine = findings.as_array().unwrap().iter().find(|f| f["check"] == "quarantine").unwrap();
    assert_eq!(quarantine["level"], "warn", "{quarantine}");
    assert!(quarantine["detail"].as_str().unwrap().contains("quarantine-20261209-120000"), "{quarantine}");
    assert!(quarantine["hint"].as_str().unwrap().contains("copy back"), "{quarantine}");
}

/// `FASTDPI_HOME` chooses the data directory without administrator
/// rights; with them it is ignored (and said to be), since any program of
/// the user can set it, and only `--home` counts.
#[test]
fn home_from_the_environment_only_without_administrator_rights() {
    let home = Home::new("env-home");
    if fastdpi_sys::admin::is_elevated() {
        // A command that touches no data directory.
        let output = home.command_without_home(&["completions", "bash"]).env("FASTDPI_HOME", &home.dir).output();
        let run = Run::from(output.unwrap()).ok();
        assert!(run.stderr.contains("ignoring FASTDPI_HOME"), "{run:#?}");
        assert!(run.stderr.contains("--home"), "{run:#?}");
        return;
    }
    let output = home
        .command_without_home(&["profile", "new", "mine"])
        .env("FASTDPI_HOME", &home.dir)
        .stdin(Stdio::null())
        .output();
    let run = Run::from(output.unwrap()).ok();
    assert!(!run.stderr.contains("ignoring"), "{run:#?}");
    assert!(home.path("profiles/mine.toml").is_file(), "{run:#?}");
}

/// A quarantine folder (what a rebuild of the data directory left out
/// because another account could have planted it) is never used as a data
/// directory, nor anything below one.
#[test]
fn quarantine_folders_are_refused_as_data_directories() {
    let home = Home::new("quarantine-home");
    for root in [home.path("quarantine-20261210-120000"), home.path("quarantine-20261210-120000/profiles")] {
        std::fs::create_dir_all(&root).unwrap();
        let output = home
            .command_without_home(&["profile", "new", "mine"])
            .arg("--home")
            .arg(&root)
            .stdin(Stdio::null())
            .output();
        let run = Run::from(output.unwrap()).code(1);
        assert!(run.stderr.contains("quarantine folder"), "{run:#?}");
        assert!(!root.join("profiles").exists(), "{run:#?}");
        // Commands that only read it too.
        let output = home.command_without_home(&["profile", "list"]).arg("--home").arg(&root).output();
        let run = Run::from(output.unwrap()).code(1);
        assert!(run.stderr.contains("quarantine folder"), "{run:#?}");
        // `doctor` says so too.
        let output = home.command_without_home(&["doctor", "--json"]).arg("--home").arg(&root).output();
        let findings = Run::from(output.unwrap()).code(1).json();
        let data = findings.as_array().unwrap().iter().find(|f| f["check"] == "data directory").unwrap();
        assert_eq!(data["level"], "fail", "{data}");
        assert!(data["detail"].as_str().unwrap().contains("quarantine folder"), "{data}");
    }
}

#[test]
fn quiet_and_json_flags() {
    let home = Home::new("quiet");
    let run = home.run(&["-q", "profile", "new", "mine"]).ok();
    assert!(run.stdout.is_empty(), "{run:#?}");
    let created = home.run(&["plugin", "new", "p1", "--json"]).ok().json();
    assert_eq!(created["name"], "p1");
}
