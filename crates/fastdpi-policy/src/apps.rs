//! Executable-name matching for `scope.apps` / `scope.exclude-apps`.

use std::borrow::Cow;

/// A compiled list of executable-name patterns.
///
/// Patterns are lowercased at compile time. A trailing `*` makes a prefix
/// wildcard (`Discord*` matches `discord.exe` and `DiscordCanary.exe`; `*`
/// alone matches every named process). Matching is case-insensitive and
/// allocation-free for ASCII names (the norm for executables).
#[derive(Debug, Clone, Default)]
pub(crate) struct AppMatcher {
    exact: Vec<Box<str>>,
    prefixes: Vec<Box<str>>,
}

impl AppMatcher {
    pub fn new<'a>(patterns: impl IntoIterator<Item = &'a String>) -> Self {
        let mut m = Self::default();
        for p in patterns {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            let lower = p.to_lowercase();
            match lower.strip_suffix('*') {
                Some(prefix) => push_unique(&mut m.prefixes, prefix),
                None => push_unique(&mut m.exact, &lower),
            }
        }
        m
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty()
    }

    /// True when `app` (an executable file name; a full path is reduced to
    /// its file name) matches any pattern.
    pub fn matches(&self, app: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let name = file_name(app);
        if name.is_empty() {
            return false;
        }
        let name: Cow<'_, str> = if name.is_ascii() {
            Cow::Borrowed(name)
        } else {
            Cow::Owned(name.to_lowercase())
        };
        let bytes = name.as_bytes();
        self.exact
            .iter()
            .any(|p| p.as_bytes().eq_ignore_ascii_case(bytes))
            || self.prefixes.iter().any(|p| {
                bytes
                    .get(..p.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
            })
    }
}

fn push_unique(list: &mut Vec<Box<str>>, item: &str) {
    if !list.iter().any(|x| &**x == item) {
        list.push(item.into());
    }
}

/// Last path component (`C:\x\chrome.exe` → `chrome.exe`), trimmed.
fn file_name(app: &str) -> &str {
    let app = app.trim();
    app.rsplit(['\\', '/']).next().unwrap_or(app)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(patterns: &[&str]) -> AppMatcher {
        let owned: Vec<String> = patterns.iter().map(|s| (*s).to_owned()).collect();
        AppMatcher::new(&owned)
    }

    #[test]
    fn exact_case_insensitive() {
        let a = m(&["Chrome.exe", "msedge.exe"]);
        assert!(a.matches("chrome.exe"));
        assert!(a.matches("CHROME.EXE"));
        assert!(a.matches(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert!(a.matches("/usr/bin/msedge.exe"));
        assert!(!a.matches("chrome.exe.bak"));
        assert!(!a.matches("chrome"));
        assert!(!a.matches(""));
    }

    #[test]
    fn prefix_wildcard() {
        let a = m(&["Discord*"]);
        assert!(a.matches("Discord.exe"));
        assert!(a.matches("discordcanary.exe"));
        assert!(!a.matches("vesktop.exe"));
        assert!(!a.matches("Disc"));
        let all = m(&["*"]);
        assert!(all.matches("anything.exe"));
    }

    #[test]
    fn non_ascii_names() {
        let a = m(&["Програма.exe"]);
        assert!(a.matches("програма.EXE"));
        assert!(a.matches("ПРОГРАМА.exe"));
        assert!(!a.matches("other.exe"));
        // a prefix whose byte length splits a multi-byte char never panics
        let p = m(&["п*"]);
        assert!(p.matches("привет.exe"));
        assert!(!p.matches("x"));
    }

    #[test]
    fn empty_matcher() {
        let a = m(&["", "  "]);
        assert!(a.is_empty());
        assert!(!a.matches("chrome.exe"));
    }
}
