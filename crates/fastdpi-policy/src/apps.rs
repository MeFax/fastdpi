//! Executable-name matching for `scope.apps` / `scope.exclude-apps`.

/// One normalized pattern: lowercase, with a trailing `*` turned into a
/// prefix match.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AppPattern {
    Exact(String),
    Prefix(String),
}

impl AppPattern {
    fn new(pattern: &str) -> Option<Self> {
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            return None;
        }
        Some(match p.strip_suffix('*') {
            Some(prefix) => AppPattern::Prefix(prefix.to_string()),
            None => AppPattern::Exact(p),
        })
    }

    fn matches(&self, app: &str) -> bool {
        match self {
            AppPattern::Prefix(prefix) => starts_with_ignore_case(app, prefix),
            // `chrome` also matches `chrome.exe`: profile authors often leave
            // the extension out (validation warns, matching forgives).
            AppPattern::Exact(name) => {
                app.eq_ignore_ascii_case(name)
                    || (!name.contains('.')
                        && app.len() == name.len() + 4
                        && starts_with_ignore_case(app, name)
                        && app.get(name.len()..).is_some_and(|ext| ext.eq_ignore_ascii_case(".exe")))
            }
        }
    }
}

fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Compiled `scope` section.
#[derive(Debug, Clone, Default)]
pub(crate) struct AppScope {
    /// `scope.mode = "apps"`.
    only_listed: bool,
    include: Vec<AppPattern>,
    exclude: Vec<AppPattern>,
}

impl AppScope {
    pub(crate) fn new(scope: &fastdpi_config::Scope) -> Self {
        Self {
            only_listed: scope.mode == fastdpi_config::ScopeMode::Apps,
            include: scope.apps.iter().filter_map(|p| AppPattern::new(p)).collect(),
            exclude: scope.exclude_apps.iter().filter_map(|p| AppPattern::new(p)).collect(),
        }
    }

    pub(crate) fn needs_process_info(&self) -> bool {
        self.only_listed || !self.exclude.is_empty()
    }

    /// An unknown sender is in scope only in global mode: in apps mode
    /// fastdpi must never touch traffic it cannot attribute.
    pub(crate) fn contains(&self, app: Option<&str>) -> bool {
        // Windows reports full paths in some places; match the file name.
        let app = app.map(|a| a.rsplit(['\\', '/']).next().unwrap_or(a));
        if let Some(app) = app
            && self.exclude.iter().any(|p| p.matches(app))
        {
            return false;
        }
        if !self.only_listed {
            return true;
        }
        app.is_some_and(|app| self.include.iter().any(|p| p.matches(app)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_config::{Scope, ScopeMode};

    fn scope(mode: ScopeMode, apps: &[&str], exclude: &[&str]) -> AppScope {
        AppScope::new(&Scope {
            mode,
            apps: apps.iter().map(|s| s.to_string()).collect(),
            exclude_apps: exclude.iter().map(|s| s.to_string()).collect(),
        })
    }

    #[test]
    fn global_mode() {
        let s = scope(ScopeMode::Global, &[], &["steam.exe"]);
        assert!(s.contains(Some("chrome.exe")));
        assert!(s.contains(None));
        assert!(!s.contains(Some("STEAM.EXE")));
        assert!(!s.contains(Some(r"C:\Program Files\Steam\steam.exe")));
        assert!(s.needs_process_info());
        assert!(!scope(ScopeMode::Global, &[], &[]).needs_process_info());
    }

    #[test]
    fn apps_mode() {
        let s = scope(ScopeMode::Apps, &["Discord*", "chrome", "firefox.exe"], &["DiscordPTB.exe"]);
        assert!(s.contains(Some("Discord.exe")));
        assert!(s.contains(Some("discordcanary.exe")));
        assert!(!s.contains(Some("DiscordPTB.exe")), "exclusion wins");
        assert!(s.contains(Some("chrome.exe")), "missing extension forgiven");
        assert!(s.contains(Some("Chrome")));
        assert!(!s.contains(Some("chromeX.exe")));
        assert!(s.contains(Some("FIREFOX.EXE")));
        assert!(!s.contains(Some("firefox")), "explicit extension is exact");
        assert!(!s.contains(None), "unknown sender is never in an apps scope");
        assert!(!s.contains(Some("ő.exe")), "non-ASCII names do not panic");
        assert!(s.needs_process_info());
    }
}
