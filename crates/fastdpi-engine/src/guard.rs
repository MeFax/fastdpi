//! Anti-cheat guard: decides when to pause and resume interception.
//!
//! # Which processes may pause the engine
//!
//! Any program can be started under any file name, so a name alone would
//! let every standard user (or anything running as one) pause interception
//! and unload the driver by running a copy of some file renamed to
//! `EasyAntiCheat.exe`. The built-in list
//! ([`fastdpi_config::builtin::ANTICHEAT_ENTRIES`]) therefore marks each
//! entry with its kind, and the guard matches the two kinds differently.
//!
//! **Anti-cheat services** ([`AntiCheatKind::Service`]: Easy Anti-Cheat,
//! BattlEye, EA Javelin, GameGuard, XIGNCODE3, Tencent ACE). A running
//! process whose name is exactly one of them (case-insensitive) counts only
//! when it is *trusted*, which a standard user cannot arrange:
//!
//! * its token is elevated (an elevated administrator, SYSTEM, or an
//!   administrator without UAC filtering), or it runs as a service account
//!   (LocalSystem, LocalService, NetworkService): anti-cheat services such
//!   as Easy Anti-Cheat and BattlEye run as SYSTEM; or
//! * its image file, the folder holding it and every folder above can be
//!   changed only by SYSTEM, Administrators and TrustedInstaller
//!   ([`fastdpi_sys::fsacl::writable_by_non_admins`]), as under
//!   `%ProgramFiles%`: no standard user can have put that file there.
//!
//! A process that cannot be queried is not trusted (a standard user can deny
//! others access to its own processes). A service name running as a
//! standard user from a folder standard users can change (a copy in
//! Downloads, an installer stub in a Steam library) is ignored and logged
//! once per process. Services run elevated from `%ProgramFiles%` wherever
//! the game is installed, so this misses no real one.
//!
//! **Game executables** ([`AntiCheatKind::Game`]: `VALORANT-Win64-Shipping.exe`,
//! `League of Legends.exe`, `FACEIT.exe`) match by name alone. A game client
//! runs unelevated from a folder standard users can change (`C:\Riot Games`
//! inherits Modify for Authenticated Users from `C:\`), so the trust rule
//! would miss every real one, and Riot Vanguard, the anti-cheat most likely
//! to object to WinDivert, has no service that runs only while a game does.
//! The costs are lopsided: a false pause, which any standard user can cause
//! by running a program under such a name, only stops the bypass for a
//! while; a missed pause can get the player's account flagged.
//!
//! Every other entry of `processes`, including `*` prefix patterns and
//! names that are not built-in, matches by name alone as well: profiles are
//! files only administrators can change, so whoever added such an entry
//! chose to let any program by that name pause the engine.
//!
//! # When the process list cannot be read
//!
//! A failed snapshot says nothing about what runs, so it changes nothing: a
//! pause holds (and its resume delay starts again once the list can be read),
//! and an engine that is not paused stays so. The first failure of a streak
//! is logged.

use fastdpi_config::builtin::AntiCheatKind;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What the guard wants the engine to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardAction {
    Pause { process: String },
    Resume,
}

/// What the guard needs to know about running processes: the list, and the
/// facts about a process whose name matched a built-in anti-cheat service
/// entry. Injectable so the guard's decisions are unit-tested.
pub(crate) trait ProcessSource {
    /// The running processes as `(pid, executable name)`; `Err` when they
    /// cannot be listed, which is not the same as none running.
    fn running(&self) -> io::Result<Vec<(u32, String)>>;
    /// `(user SID, elevated)` of the process token, `None` when it cannot
    /// be queried.
    fn identity(&self, pid: u32) -> Option<(String, bool)>;
    /// Full path of the process image, `None` when unknown.
    fn image(&self, pid: u32) -> Option<PathBuf>;
    /// `Ok(())` when only SYSTEM, Administrators and TrustedInstaller can
    /// change `path` or the folders above it; otherwise why not.
    fn admin_only(&self, path: &Path) -> Result<(), String>;
}

/// The live system (Windows API). Off Windows nothing is trusted and
/// listing processes fails, so the guard never pauses there.
pub(crate) struct SystemProcesses;

impl ProcessSource for SystemProcesses {
    fn running(&self) -> io::Result<Vec<(u32, String)>> {
        Ok(fastdpi_sys::process::list()?.into_iter().map(|p| (p.pid, p.name)).collect())
    }

    fn identity(&self, pid: u32) -> Option<(String, bool)> {
        fastdpi_sys::process::identity(pid).ok()
    }

    fn image(&self, pid: u32) -> Option<PathBuf> {
        fastdpi_sys::process::exe_path(pid)
    }

    fn admin_only(&self, path: &Path) -> Result<(), String> {
        match fastdpi_sys::fsacl::writable_by_non_admins(path) {
            Ok(None) => Ok(()),
            Ok(Some(exposure)) => Err(exposure.to_string()),
            Err(e) => Err(format!("cannot check who may change {}: {e}", path.display())),
        }
    }
}

/// Whether a running process is one a standard user could not have started
/// (see the module docs); `Err` says why not.
pub(crate) fn trusted(source: &dyn ProcessSource, pid: u32) -> Result<(), String> {
    let identity = source.identity(pid);
    match &identity {
        Some((_, true)) => return Ok(()),
        Some((sid, false)) if fastdpi_sys::process::SERVICE_ACCOUNT_SIDS.contains(&sid.as_str()) => return Ok(()),
        _ => {}
    }
    let image = source.image(pid).ok_or_else(|| match identity {
        Some(_) => "it runs unelevated and its image path cannot be queried".to_string(),
        None => "neither its account nor its image path can be queried".to_string(),
    })?;
    source.admin_only(&image).map_err(|why| format!("runs unelevated from {} ({why})", image.display()))
}

/// How a pattern matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    /// By name alone.
    Name,
    /// By name, and only for a trusted process (a built-in service name).
    Trusted,
}

/// One `processes` entry, lower-cased.
struct Pattern {
    text: String,
    kind: Match,
}

/// Executable-name patterns (case-insensitive, trailing `*` = prefix).
pub(crate) struct Guard {
    patterns: Vec<Pattern>,
    resume_delay: Duration,
    paused_by: Option<String>,
    /// Last time a trigger process was seen while paused.
    last_seen: Option<Instant>,
    /// PIDs of untrusted processes with a built-in service name already reported,
    /// so the log says so once per process.
    ignored: HashSet<u32>,
    /// The last snapshot failed (a failure streak is logged once).
    blind: bool,
}

impl Guard {
    pub(crate) fn new(processes: &[String], resume_delay: Duration) -> Self {
        let patterns = processes
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(|p| {
                let strict = fastdpi_config::builtin::anticheat_kind(p) == Some(AntiCheatKind::Service);
                Pattern { text: p.to_ascii_lowercase(), kind: if strict { Match::Trusted } else { Match::Name } }
            })
            .collect();
        Self { patterns, resume_delay, paused_by: None, last_seen: None, ignored: HashSet::new(), blind: false }
    }

    /// One pass: lists the running processes with `source` and feeds the
    /// result to [`Guard::update`]. A failed listing changes nothing (see the
    /// module docs).
    pub(crate) fn poll(&mut self, source: &dyn ProcessSource, now: Instant) -> Option<GuardAction> {
        let running = match source.running() {
            Ok(running) => running,
            Err(e) => {
                if !std::mem::replace(&mut self.blind, true) {
                    let then = if self.is_paused() { "staying paused" } else { "not pausing" };
                    tracing::warn!("anti-cheat guard: cannot list running processes ({e}); {then} until it can");
                }
                if self.is_paused() {
                    // Unknown is not gone: the resume delay counts from the
                    // first snapshot that can tell.
                    self.last_seen = Some(now);
                }
                return None;
            }
        };
        if std::mem::take(&mut self.blind) {
            tracing::info!("anti-cheat guard: running processes can be listed again");
        }
        let found = self.find(running.iter().map(|(pid, name)| (*pid, name.as_str())), source);
        self.update(found, now)
    }

    /// First running process `(pid, name)` that matches a pattern and, for
    /// a built-in anti-cheat service name, is trusted by `source`.
    pub(crate) fn find<'a>(
        &mut self,
        running: impl IntoIterator<Item = (u32, &'a str)>,
        source: &dyn ProcessSource,
    ) -> Option<String> {
        let mut seen = HashSet::new();
        let mut found = None;
        for (pid, name) in running {
            seen.insert(pid);
            if found.is_some() {
                continue;
            }
            match self.matches(name) {
                None => {}
                Some(Match::Name) => found = Some(name.to_string()),
                Some(Match::Trusted) => match trusted(source, pid) {
                    Ok(()) => found = Some(name.to_string()),
                    Err(why) => {
                        if self.ignored.insert(pid) {
                            tracing::warn!(
                                "anti-cheat guard: ignoring {name} (pid {pid}): {why}; only an elevated or \
                                 service process, or one started from a folder only administrators can \
                                 change, may pause fastdpi under a built-in anti-cheat service name"
                            );
                        }
                    }
                },
            }
        }
        self.ignored.retain(|pid| seen.contains(pid));
        found
    }

    /// How the most permissive pattern matching `name` matches, if any.
    fn matches(&self, name: &str) -> Option<Match> {
        let name = name.to_ascii_lowercase();
        let mut best = None;
        for p in &self.patterns {
            let hit = match p.text.strip_suffix('*') {
                Some(prefix) => name.starts_with(prefix),
                None => name == p.text,
            };
            if hit {
                if p.kind == Match::Name {
                    return Some(Match::Name);
                }
                best = Some(p.kind);
            }
        }
        best
    }

    /// Feeds one process snapshot result; returns a state change, if any.
    pub(crate) fn update(&mut self, found: Option<String>, now: Instant) -> Option<GuardAction> {
        match (found, &self.paused_by) {
            (Some(process), None) => {
                self.paused_by = Some(process.clone());
                self.last_seen = Some(now);
                Some(GuardAction::Pause { process })
            }
            (Some(_), Some(_)) => {
                self.last_seen = Some(now);
                None
            }
            (None, Some(_)) => {
                let since = now.saturating_duration_since(self.last_seen.unwrap_or(now));
                if since >= self.resume_delay {
                    self.paused_by = None;
                    self.last_seen = None;
                    Some(GuardAction::Resume)
                } else {
                    None
                }
            }
            (None, None) => None,
        }
    }

    pub(crate) fn is_paused(&self) -> bool {
        self.paused_by.is_some()
    }
}

/// The guard as the engine runs it, every few seconds with the profile's
/// current settings: follows settings reloads without dropping a pause.
#[derive(Default)]
pub(crate) struct GuardRunner {
    /// The guard with the `processes` and `resume_delay` it was built from;
    /// `None` while the guard is off.
    guard: Option<(Vec<String>, u64, Guard)>,
}

impl GuardRunner {
    /// One pass with the settings in `config`: what the engine should do.
    ///
    /// A reload that changes `processes` or `resume_delay` while paused keeps
    /// the pause and lets the next snapshot decide with the new settings: if
    /// they still match a running process nothing happens; if not, the engine
    /// resumes once the new delay has passed since the last sighting. It
    /// never resumes and pauses again in one pass, which would reopen the
    /// handles and reload the driver while the game runs.
    pub(crate) fn pass(
        &mut self,
        config: &fastdpi_config::AntiCheatConfig,
        source: &dyn ProcessSource,
        now: Instant,
    ) -> Option<GuardAction> {
        if config.mode != fastdpi_config::AntiCheatMode::Pause {
            return self.guard.take().is_some_and(|(_, _, g)| g.is_paused()).then_some(GuardAction::Resume);
        }
        let delay = Duration::from_secs(config.resume_delay);
        match &mut self.guard {
            Some((processes, resume_delay, guard))
                if *processes != config.processes || *resume_delay != config.resume_delay =>
            {
                let mut fresh = Guard::new(&config.processes, delay);
                fresh.paused_by = guard.paused_by.take();
                fresh.last_seen = guard.last_seen;
                fresh.blind = guard.blind;
                fresh.ignored = std::mem::take(&mut guard.ignored);
                *guard = fresh;
                *processes = config.processes.clone();
                *resume_delay = config.resume_delay;
            }
            Some(_) => {}
            None => {
                self.guard = Some((config.processes.clone(), config.resume_delay, Guard::new(&config.processes, delay)))
            }
        }
        let (_, _, guard) = self.guard.as_mut().expect("guard set above");
        guard.poll(source, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A user SID of a standard account.
    const USER: &str = "S-1-5-21-1-2-3-1001";

    #[derive(Default)]
    struct Fake {
        /// The process list; `None` = listing fails.
        running: Option<Vec<(u32, String)>>,
        identities: HashMap<u32, (String, bool)>,
        images: HashMap<u32, PathBuf>,
        /// Folders (lower-case prefixes) only administrators can change.
        protected: Vec<&'static str>,
    }

    impl Fake {
        fn process(mut self, pid: u32, identity: Option<(&str, bool)>, image: Option<&str>) -> Self {
            if let Some((sid, elevated)) = identity {
                self.identities.insert(pid, (sid.to_string(), elevated));
            }
            if let Some(image) = image {
                self.images.insert(pid, PathBuf::from(image));
            }
            self
        }
    }

    impl ProcessSource for Fake {
        fn running(&self) -> io::Result<Vec<(u32, String)>> {
            self.running.clone().ok_or_else(|| io::Error::other("snapshot failed"))
        }
        fn identity(&self, pid: u32) -> Option<(String, bool)> {
            self.identities.get(&pid).cloned()
        }
        fn image(&self, pid: u32) -> Option<PathBuf> {
            self.images.get(&pid).cloned()
        }
        fn admin_only(&self, path: &Path) -> Result<(), String> {
            let path = path.to_string_lossy().to_ascii_lowercase();
            if self.protected.iter().any(|p| path.starts_with(p)) {
                Ok(())
            } else {
                Err("BUILTIN\\Users can create files in it".into())
            }
        }
    }

    fn fake() -> Fake {
        Fake { protected: vec![r"c:\program files\", r"c:\program files (x86)\", r"c:\windows\"], ..Fake::default() }
    }

    fn builtin_guard() -> Guard {
        let list: Vec<String> = fastdpi_config::builtin::anticheat_processes().map(str::to_string).collect();
        Guard::new(&list, Duration::from_secs(10))
    }

    #[test]
    fn renamed_user_program_does_not_pause() {
        let source = fake().process(100, Some((USER, false)), Some(r"C:\Users\bob\Downloads\EasyAntiCheat.exe"));
        let mut guard = builtin_guard();
        assert_eq!(guard.find([(100, "EasyAntiCheat.exe")], &source), None);
        assert!(guard.ignored.contains(&100), "reported once");
        assert_eq!(guard.find([(100, "EasyAntiCheat.exe")], &source), None);
        assert_eq!(guard.find([(7, "explorer.exe")], &source), None);
        assert!(guard.ignored.is_empty(), "forgotten once it exits");
    }

    #[test]
    fn user_program_in_a_user_writable_game_folder_does_not_pause() {
        let image = r"D:\SteamLibrary\steamapps\common\Rust\EasyAntiCheat\EasyAntiCheat.exe";
        let source = fake().process(5, Some((USER, false)), Some(image));
        assert_eq!(builtin_guard().find([(5, "EasyAntiCheat.exe")], &source), None);
    }

    #[test]
    fn real_anticheat_services_pause() {
        let eos = r"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe";
        // A SYSTEM service: trusted by its account, wherever it lives.
        let source = fake().process(10, Some(("S-1-5-18", true)), Some(eos));
        let mut guard = builtin_guard();
        assert_eq!(guard.find([(10, "EasyAntiCheat_EOS.exe")], &source).as_deref(), Some("EasyAntiCheat_EOS.exe"));
        // Service accounts count even when the token is not elevated.
        let source = fake().process(11, Some(("S-1-5-19", false)), Some(r"D:\Games\BEService.exe"));
        assert_eq!(guard.find([(11, "BEService.exe")], &source).as_deref(), Some("BEService.exe"));
        // An elevated process from a user-writable folder.
        let source = fake().process(12, Some((USER, true)), Some(r"D:\Games\GameMon.des"));
        assert_eq!(guard.find([(12, "GameMon.des")], &source).as_deref(), Some("GameMon.des"));
        // A standard-user process whose image only administrators can change.
        let image = r"C:\Program Files\EA\AC\EAAntiCheat.GameService.exe";
        let source = fake().process(13, Some((USER, false)), Some(image));
        let found = guard.find([(13, "eaanticheat.gameservice.EXE")], &source);
        assert_eq!(found.as_deref(), Some("eaanticheat.gameservice.EXE"));
    }

    /// Game clients run unelevated from folders standard users can change,
    /// so the built-in game executables match by name alone: missing the
    /// pause for Vanguard is worse than a false pause.
    #[test]
    fn builtin_game_executables_pause_by_name() {
        let valorant = r"C:\Riot Games\VALORANT\live\ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe";
        let source = fake().process(40, Some((USER, false)), Some(valorant)).process(
            41,
            Some((USER, false)),
            Some(r"C:\Riot Games\League of Legends\Game\League of Legends.exe"),
        );
        let mut guard = builtin_guard();
        let found = guard.find([(40, "VALORANT-Win64-Shipping.exe")], &source);
        assert_eq!(found.as_deref(), Some("VALORANT-Win64-Shipping.exe"));
        assert!(guard.ignored.is_empty(), "nothing to report");
        assert_eq!(guard.find([(41, "League of Legends.exe")], &source).as_deref(), Some("League of Legends.exe"));
        // Not even the process facts are needed.
        assert_eq!(guard.find([(42, "faceit.exe")], &fake()).as_deref(), Some("faceit.exe"));
    }

    #[test]
    fn unqueryable_processes_are_not_trusted() {
        // Neither identity nor image: a standard user can deny access to its
        // own processes, so this proves nothing.
        assert_eq!(builtin_guard().find([(20, "EasyAntiCheat.exe")], &fake()), None);
        // Identity denied, image in a protected folder: trusted by location.
        let source = fake().process(21, None, Some(r"C:\Program Files (x86)\EasyAntiCheat\EasyAntiCheat.exe"));
        assert_eq!(builtin_guard().find([(21, "EasyAntiCheat.exe")], &source).as_deref(), Some("EasyAntiCheat.exe"));
        assert!(trusted(&fake(), 20).unwrap_err().contains("can be queried"));
    }

    #[test]
    fn a_trusted_match_is_found_after_an_untrusted_one() {
        let source = fake().process(1, Some((USER, false)), Some(r"C:\Users\bob\EasyAntiCheat.exe")).process(
            2,
            Some(("S-1-5-18", true)),
            Some(r"C:\Program Files (x86)\EasyAntiCheat\EasyAntiCheat.exe"),
        );
        let mut guard = builtin_guard();
        let found = guard.find([(1, "EasyAntiCheat.exe"), (2, "EasyAntiCheat.exe")], &source);
        assert_eq!(found.as_deref(), Some("EasyAntiCheat.exe"));
        assert!(guard.ignored.contains(&1) && !guard.ignored.contains(&2));
    }

    #[cfg(windows)]
    #[test]
    fn system_source_reads_the_real_facts() {
        let source = SystemProcesses;
        let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\svchost.exe");
        assert_eq!(source.admin_only(&system32), Ok(()));
        let me = std::process::id();
        let elevated = fastdpi_sys::admin::is_elevated();
        assert_eq!(source.identity(me).map(|(_, e)| e), Some(elevated));
        let running = source.running().expect("process list");
        assert!(running.iter().any(|&(pid, _)| pid == me), "own process listed");
        let image = source.image(me).expect("own image");
        assert_eq!(trusted(&source, me).is_ok(), elevated || source.admin_only(&image).is_ok());
    }

    fn listing(running: &[(u32, &str)]) -> Fake {
        Fake { running: Some(running.iter().map(|&(pid, name)| (pid, name.to_string())).collect()), ..fake() }
    }

    /// A snapshot that fails says nothing about what runs: reading it as an
    /// empty list would resume (and reload the driver) while the game runs.
    #[test]
    fn a_failed_listing_keeps_the_pause() {
        let mut guard = Guard::new(&["mygame.exe".into()], Duration::from_secs(10));
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let game = listing(&[(1, "explorer.exe"), (2, "mygame.exe")]);
        assert_eq!(guard.poll(&game, t0), Some(GuardAction::Pause { process: "mygame.exe".into() }));
        let failing = fake();
        for s in [5, 20, 60] {
            assert_eq!(guard.poll(&failing, at(s)), None, "no resume while blind ({s}s)");
            assert!(guard.is_paused());
        }
        assert!(guard.blind);
        // The delay counts from the last snapshot that could not tell.
        let gone = listing(&[(1, "explorer.exe")]);
        assert_eq!(guard.poll(&gone, at(61)), None);
        assert!(!guard.blind, "the streak ended");
        assert_eq!(guard.poll(&gone, at(69)), None);
        assert_eq!(guard.poll(&gone, at(70)), Some(GuardAction::Resume));
    }

    #[test]
    fn a_failed_listing_neither_pauses_nor_resumes() {
        let mut guard = Guard::new(&["mygame.exe".into()], Duration::from_secs(10));
        let t0 = Instant::now();
        assert_eq!(guard.poll(&fake(), t0), None);
        assert!(!guard.is_paused() && guard.blind);
        let game = listing(&[(2, "MyGame.exe")]);
        assert_eq!(guard.poll(&game, t0), Some(GuardAction::Pause { process: "MyGame.exe".into() }));
        assert!(!guard.blind);
    }

    fn settings(processes: &[&str], resume_delay: u64) -> fastdpi_config::AntiCheatConfig {
        fastdpi_config::AntiCheatConfig {
            processes: processes.iter().map(|p| p.to_string()).collect(),
            resume_delay,
            ..Default::default()
        }
    }

    /// A reload while a game runs must not resume (reopening the handles
    /// and loading the driver) only to pause again in the same pass.
    #[test]
    fn a_reload_while_paused_keeps_the_pause() {
        let mut runner = GuardRunner::default();
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let game = listing(&[(1, "explorer.exe"), (2, "mygame.exe")]);
        let pause = Some(GuardAction::Pause { process: "mygame.exe".into() });
        assert_eq!(runner.pass(&settings(&["mygame.exe"], 10), &game, t0), pause);
        // Another delay, another list that still matches: nothing happens.
        assert_eq!(runner.pass(&settings(&["mygame.exe"], 30), &game, at(2)), None);
        assert_eq!(runner.pass(&settings(&["other.exe", "MyGame*"], 30), &game, at(4)), None);
        // A reload that no longer matches it resumes after the new delay.
        let other = settings(&["other.exe"], 5);
        assert_eq!(runner.pass(&other, &game, at(6)), None);
        assert_eq!(runner.pass(&other, &game, at(8)), None);
        assert_eq!(runner.pass(&other, &game, at(9)), Some(GuardAction::Resume));
        // And one that matches again pauses again.
        assert_eq!(runner.pass(&settings(&["mygame.exe"], 5), &game, at(10)), pause);
    }

    #[test]
    fn turning_the_guard_off_resumes() {
        let mut runner = GuardRunner::default();
        let t0 = Instant::now();
        let game = listing(&[(2, "mygame.exe")]);
        assert!(runner.pass(&settings(&["mygame.exe"], 10), &game, t0).is_some());
        let mut off = settings(&["mygame.exe"], 10);
        off.mode = fastdpi_config::AntiCheatMode::Off;
        assert_eq!(runner.pass(&off, &game, t0), Some(GuardAction::Resume));
        assert_eq!(runner.pass(&off, &game, t0), None);
    }

    #[test]
    fn user_entries_match_by_name_alone() {
        let source = fake().process(30, Some((USER, false)), Some(r"D:\Games\mygame.exe"));
        let processes = ["mygame.exe".to_string(), "BEService*".into(), "EasyAntiCheat.exe".into()];
        let mut guard = Guard::new(&processes, Duration::from_secs(10));
        assert_eq!(guard.find([(30, "MyGame.exe")], &source).as_deref(), Some("MyGame.exe"));
        // A prefix pattern is not a built-in name, even when it covers one.
        let source = fake().process(31, Some((USER, false)), Some(r"C:\Users\bob\BEService.exe"));
        assert_eq!(guard.find([(31, "BEService.exe")], &source).as_deref(), Some("BEService.exe"));
        // The built-in name in a user's own list keeps the trust rule.
        let source = fake().process(32, Some((USER, false)), Some(r"C:\Users\bob\EasyAntiCheat.exe"));
        assert_eq!(guard.find([(32, "EasyAntiCheat.exe")], &source), None);
        // ... unless a name-only pattern covers it too.
        let mut guard = Guard::new(&["EasyAntiCheat.exe".into(), "easyanti*".into()], Duration::from_secs(10));
        assert_eq!(guard.find([(32, "EasyAntiCheat.exe")], &source).as_deref(), Some("EasyAntiCheat.exe"));
    }
}
