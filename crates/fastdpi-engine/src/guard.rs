//! Anti-cheat guard: decides when to pause and resume interception.
//!
//! # Which processes may pause the engine
//!
//! Any program can be started under any file name, so a name alone would
//! let every standard user (or anything running as one) pause interception
//! and unload the driver by running a copy of some file renamed to
//! `EasyAntiCheat.exe`. A running process whose name is exactly one of the
//! built-in anti-cheat names ([`fastdpi_config::builtin::ANTICHEAT_PROCESSES`],
//! case-insensitive) therefore counts only when it is *trusted*, which a
//! standard user cannot arrange:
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
//! others access to its own processes). A built-in name running as a
//! standard user from a folder standard users can change (a game in a Steam
//! library, say) is ignored and logged once per process; the anti-cheat
//! service that such games start is what pauses the engine.
//!
//! Every other entry of `processes`, including `*` prefix patterns and the
//! built-in names written differently, matches by name alone, as before:
//! profiles are files only administrators can change, so whoever added
//! such an entry chose to let any program by that name pause the engine.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What the guard wants the engine to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardAction {
    Pause { process: String },
    Resume,
}

/// What the guard needs to know about a running process whose name matched
/// a built-in entry. Injectable so the trust rule is unit-tested.
pub(crate) trait ProcessSource {
    /// `(user SID, elevated)` of the process token, `None` when it cannot
    /// be queried.
    fn identity(&self, pid: u32) -> Option<(String, bool)>;
    /// Full path of the process image, `None` when unknown.
    fn image(&self, pid: u32) -> Option<PathBuf>;
    /// `Ok(())` when only SYSTEM, Administrators and TrustedInstaller can
    /// change `path` or the folders above it; otherwise why not.
    fn admin_only(&self, path: &Path) -> Result<(), String>;
}

/// The live system (Windows API; nothing is trusted off Windows, where the
/// process list is empty anyway).
pub(crate) struct SystemProcesses;

impl ProcessSource for SystemProcesses {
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
    /// By name, and only for a trusted process (a built-in name).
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
    /// PIDs of untrusted processes with a built-in name already reported,
    /// so the log says so once per process.
    ignored: HashSet<u32>,
}

impl Guard {
    pub(crate) fn new(processes: &[String], resume_delay: Duration) -> Self {
        let builtin = fastdpi_config::builtin::ANTICHEAT_PROCESSES;
        let patterns = processes
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(|p| {
                let strict = builtin.iter().any(|b| b.eq_ignore_ascii_case(p));
                Pattern { text: p.to_ascii_lowercase(), kind: if strict { Match::Trusted } else { Match::Name } }
            })
            .collect();
        Self { patterns, resume_delay, paused_by: None, last_seen: None, ignored: HashSet::new() }
    }

    /// First running process `(pid, name)` that matches a pattern and, for
    /// a built-in name, is trusted by `source`.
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
                                 change, may pause fastdpi under a built-in name"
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A user SID of a standard account.
    const USER: &str = "S-1-5-21-1-2-3-1001";

    #[derive(Default)]
    struct Fake {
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
        let list: Vec<String> = fastdpi_config::builtin::ANTICHEAT_PROCESSES.iter().map(|s| s.to_string()).collect();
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
        let source = fake().process(13, Some((USER, false)), Some(r"C:\Program Files\FACEIT\FACEIT.exe"));
        assert_eq!(guard.find([(13, "faceit.EXE")], &source).as_deref(), Some("faceit.EXE"));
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
        let image = source.image(me).expect("own image");
        assert_eq!(trusted(&source, me).is_ok(), elevated || source.admin_only(&image).is_ok());
    }

    #[test]
    fn user_entries_match_by_name_alone() {
        let source = fake().process(30, Some((USER, false)), Some(r"D:\Games\mygame.exe"));
        let processes = ["mygame.exe".to_string(), "VALORANT-Win64-Shipping*".into(), "EasyAntiCheat.exe".into()];
        let mut guard = Guard::new(&processes, Duration::from_secs(10));
        assert_eq!(guard.find([(30, "MyGame.exe")], &source).as_deref(), Some("MyGame.exe"));
        // A prefix pattern is not a built-in name, even when it covers one.
        let source = fake().process(31, Some((USER, false)), Some(r"C:\Riot Games\VALORANT-Win64-Shipping.exe"));
        let found = guard.find([(31, "VALORANT-Win64-Shipping.exe")], &source);
        assert_eq!(found.as_deref(), Some("VALORANT-Win64-Shipping.exe"));
        // The built-in name in a user's own list keeps the trust rule.
        let source = fake().process(32, Some((USER, false)), Some(r"C:\Users\bob\EasyAntiCheat.exe"));
        assert_eq!(guard.find([(32, "EasyAntiCheat.exe")], &source), None);
        // ... unless a name-only pattern covers it too.
        let mut guard = Guard::new(&["EasyAntiCheat.exe".into(), "easyanti*".into()], Duration::from_secs(10));
        assert_eq!(guard.find([(32, "EasyAntiCheat.exe")], &source).as_deref(), Some("EasyAntiCheat.exe"));
    }
}
