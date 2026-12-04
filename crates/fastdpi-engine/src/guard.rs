//! Anti-cheat guard: decides when interception must pause.
//!
//! Pure logic; the runtime feeds it a process snapshot every two seconds
//! and performs the returned [`GuardStep`].

use fastdpi_sys::process::ProcessEntry;
use std::time::{Duration, Instant};

/// Case-insensitive matcher over `anticheat.processes`.
///
/// An entry matches a process file name exactly, or — with a trailing `*` —
/// as a prefix (`EasyAntiCheat*`). An entry without an extension also
/// matches `<entry>.exe`. Paths are reduced to their file name. Matching is
/// ASCII case-insensitive (executable names are ASCII in practice).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcessMatcher {
    /// Source list the matcher was built from (to detect config changes).
    source: Vec<String>,
    exact: Vec<String>,
    prefixes: Vec<String>,
}

impl ProcessMatcher {
    pub(crate) fn new(names: &[String]) -> Self {
        let mut m = Self {
            source: names.to_vec(),
            ..Self::default()
        };
        for raw in names {
            let name = file_name(raw.trim());
            if name.is_empty() {
                continue;
            }
            match name.strip_suffix('*') {
                Some(prefix) if !prefix.is_empty() => m.prefixes.push(prefix.to_owned()),
                Some(_) => {}
                None => m.exact.push(name.to_owned()),
            }
        }
        m
    }

    /// Rebuilds the matcher when `names` changed.
    pub(crate) fn update(&mut self, names: &[String]) {
        if self.source != names {
            *self = Self::new(names);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty()
    }

    pub(crate) fn matches(&self, process: &str) -> bool {
        let process = file_name(process);
        self.exact.iter().any(|e| {
            process.eq_ignore_ascii_case(e)
                || (!has_extension(e)
                    && process.len() == e.len() + 4
                    && process
                        .get(..e.len())
                        .is_some_and(|stem| stem.eq_ignore_ascii_case(e))
                    && process
                        .get(e.len()..)
                        .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe")))
        }) || self.prefixes.iter().any(|p| {
            process
                .get(..p.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(p))
        })
    }

    /// Name of the first running process that matches.
    pub(crate) fn first_running<'a>(&self, processes: &'a [ProcessEntry]) -> Option<&'a str> {
        if self.is_empty() {
            return None;
        }
        processes
            .iter()
            .find(|p| self.matches(&p.name))
            .map(|p| p.name.as_str())
    }
}

/// Last path component (handles both separators).
fn file_name(s: &str) -> &str {
    s.rsplit(['\\', '/']).next().unwrap_or(s)
}

fn has_extension(name: &str) -> bool {
    name.rfind('.').is_some_and(|i| i > 0 && i + 1 < name.len())
}

/// What the runtime should do after a guard evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardStep {
    /// A trigger process (named) started: close every handle.
    Pause(String),
    /// The last trigger exited `resume-delay` ago: reopen.
    Resume,
    /// Nothing changes.
    Stay,
}

/// Pause/resume state machine with the resume delay.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct GuardState {
    paused: bool,
    /// Last time a trigger process was seen running.
    last_seen: Option<Instant>,
}

impl GuardState {
    #[cfg(test)]
    pub(crate) fn is_paused(&self) -> bool {
        self.paused
    }

    /// Feeds one observation: `trigger` is the running trigger process (if
    /// any). Resumes once no trigger was seen for `resume_delay`.
    pub(crate) fn step(
        &mut self,
        trigger: Option<&str>,
        now: Instant,
        resume_delay: Duration,
    ) -> GuardStep {
        if let Some(name) = trigger {
            self.last_seen = Some(now);
            if !self.paused {
                self.paused = true;
                return GuardStep::Pause(name.to_owned());
            }
            return GuardStep::Stay;
        }
        if !self.paused {
            return GuardStep::Stay;
        }
        let quiet = self
            .last_seen
            .map_or(Duration::MAX, |seen| now.saturating_duration_since(seen));
        if quiet >= resume_delay {
            self.paused = false;
            self.last_seen = None;
            return GuardStep::Resume;
        }
        GuardStep::Stay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn proc(name: &str) -> ProcessEntry {
        ProcessEntry {
            pid: 100,
            parent_pid: 4,
            name: name.to_owned(),
        }
    }

    #[test]
    fn matcher_rules() {
        let m = ProcessMatcher::new(&names(&[
            "EasyAntiCheat.exe",
            "BEService*",
            "vgc",
            r"C:\Games\FACEIT.exe",
            "  ",
            "*",
            "GameMon.des",
        ]));
        assert!(m.matches("easyanticheat.exe"));
        assert!(m.matches("EASYANTICHEAT.EXE"));
        assert!(!m.matches("EasyAntiCheat_EOS.exe"));
        assert!(m.matches("BEService_x64.exe"));
        assert!(m.matches("beservice.exe"));
        assert!(m.matches("vgc.exe"));
        assert!(m.matches("VGC"));
        assert!(!m.matches("vgc.dll"));
        assert!(!m.matches("vgcx.exe"));
        assert!(m.matches("faceit.exe"));
        assert!(m.matches(r"D:\x\FACEIT.exe"));
        assert!(m.matches("gamemon.des"));
        assert!(!m.matches("gamemon.des.exe"));
        assert!(!m.matches("chrome.exe"));
        // A lone `*` is ignored rather than matching everything.
        assert!(!m.matches("explorer.exe"));
        // Non-ASCII names never panic on char boundaries.
        assert!(!m.matches("BEServ\u{e9}"));
        assert!(!m.matches("\u{e9}"));
    }

    #[test]
    fn first_running_and_update() {
        let mut m = ProcessMatcher::new(&[]);
        assert!(m.is_empty());
        let procs = [proc("explorer.exe"), proc("BEService.exe")];
        assert_eq!(m.first_running(&procs), None);
        m.update(&names(&["beservice.exe"]));
        assert_eq!(m.first_running(&procs), Some("BEService.exe"));
        let before = m.clone();
        m.update(&names(&["beservice.exe"]));
        assert_eq!(m, before);
    }

    #[test]
    fn pause_and_delayed_resume() {
        let delay = Duration::from_secs(10);
        let mut g = GuardState::default();
        let t0 = Instant::now();
        assert_eq!(g.step(None, t0, delay), GuardStep::Stay);
        assert_eq!(
            g.step(Some("vgc.exe"), t0, delay),
            GuardStep::Pause("vgc.exe".into())
        );
        assert!(g.is_paused());
        assert_eq!(
            g.step(Some("vgc.exe"), t0 + Duration::from_secs(2), delay),
            GuardStep::Stay
        );
        // Exited at ~t0+2: wait the full delay after the last sighting.
        assert_eq!(
            g.step(None, t0 + Duration::from_secs(4), delay),
            GuardStep::Stay
        );
        assert_eq!(
            g.step(None, t0 + Duration::from_secs(11), delay),
            GuardStep::Stay
        );
        assert_eq!(
            g.step(None, t0 + Duration::from_secs(12), delay),
            GuardStep::Resume
        );
        assert!(!g.is_paused());
        assert_eq!(
            g.step(None, t0 + Duration::from_secs(14), delay),
            GuardStep::Stay
        );
    }

    #[test]
    fn reappearing_trigger_restarts_delay() {
        let delay = Duration::from_secs(10);
        let mut g = GuardState::default();
        let t0 = Instant::now();
        g.step(Some("a.exe"), t0, delay);
        g.step(None, t0 + Duration::from_secs(8), delay);
        assert_eq!(
            g.step(Some("b.exe"), t0 + Duration::from_secs(9), delay),
            GuardStep::Stay
        );
        assert_eq!(
            g.step(None, t0 + Duration::from_secs(18), delay),
            GuardStep::Stay
        );
        assert_eq!(
            g.step(None, t0 + Duration::from_secs(19), delay),
            GuardStep::Resume
        );
    }

    #[test]
    fn zero_delay_resumes_immediately() {
        let mut g = GuardState::default();
        let t0 = Instant::now();
        g.step(Some("a.exe"), t0, Duration::ZERO);
        assert_eq!(g.step(None, t0, Duration::ZERO), GuardStep::Resume);
    }
}
