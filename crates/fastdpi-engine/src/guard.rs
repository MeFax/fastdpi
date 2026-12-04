//! Anti-cheat guard: decides when to pause and resume interception.

use std::time::{Duration, Instant};

/// What the guard wants the engine to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardAction {
    Pause { process: String },
    Resume,
}

/// Executable-name patterns (case-insensitive, trailing `*` = prefix).
pub(crate) struct Guard {
    patterns: Vec<String>,
    resume_delay: Duration,
    paused_by: Option<String>,
    /// Last time a trigger process was seen while paused.
    last_seen: Option<Instant>,
}

impl Guard {
    pub(crate) fn new(processes: &[String], resume_delay: Duration) -> Self {
        Self {
            patterns: processes.iter().map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()).collect(),
            resume_delay,
            paused_by: None,
            last_seen: None,
        }
    }

    /// First running process that matches a pattern.
    pub(crate) fn find<'a>(&self, running: impl IntoIterator<Item = &'a str>) -> Option<String> {
        running.into_iter().find(|name| self.matches(name)).map(str::to_string)
    }

    fn matches(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.patterns.iter().any(|p| match p.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == *p,
        })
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
