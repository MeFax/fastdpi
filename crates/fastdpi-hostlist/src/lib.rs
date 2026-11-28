//! Domain matching for fastdpi.
//!
//! Pattern syntax (one per line in list files):
//!
//! | pattern            | matches                                        |
//! |--------------------|------------------------------------------------|
//! | `example.com`      | `example.com` and every subdomain              |
//! | `.example.com`     | same as above                                  |
//! | `*.example.com`    | subdomains only (not `example.com` itself)     |
//! | `=example.com`     | exactly `example.com`                          |
//!
//! Lines are trimmed; empty lines and lines starting with `#` or `;` are
//! ignored, as is anything after whitespace + `#` on a line. Patterns are
//! lowercased and a trailing dot is removed. Invalid patterns (spaces,
//! empty labels, > 253 chars) are skipped and counted as rejected.
//!
//! [`HostList::matches`] must not allocate for hosts up to 253 bytes and
//! must run in O(number of labels).

use std::path::Path;

pub mod builtin;

/// Errors from loading lists.
#[derive(Debug, thiserror::Error)]
pub enum HostListError {
    #[error("failed to read host list {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("unknown built-in list '{0}'")]
    UnknownBuiltin(String),
}

/// Outcome of bulk loading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadStats {
    pub added: usize,
    pub duplicates: usize,
    pub rejected: usize,
}

/// A set of domain patterns.
#[derive(Debug, Clone, Default)]
pub struct HostList {
    // implementation-defined (e.g. HashSet<Box<str>> per match kind)
    _private: (),
}

impl HostList {
    pub fn new() -> Self {
        todo!("fastdpi-hostlist: HostList::new")
    }

    /// Adds one pattern. Returns false if invalid or already present.
    pub fn insert(&mut self, pattern: &str) -> bool {
        let _ = pattern;
        todo!("fastdpi-hostlist: insert")
    }

    /// Removes a pattern (same spelling rules as insert). Returns true if removed.
    pub fn remove(&mut self, pattern: &str) -> bool {
        let _ = pattern;
        todo!("fastdpi-hostlist: remove")
    }

    /// Adds every pattern in list-file syntax.
    pub fn extend_from_str(&mut self, text: &str) -> LoadStats {
        let _ = text;
        todo!("fastdpi-hostlist: extend_from_str")
    }

    /// Reads and adds a list file (UTF-8, BOM tolerated).
    pub fn load_file(&mut self, path: &Path) -> Result<LoadStats, HostListError> {
        let _ = path;
        todo!("fastdpi-hostlist: load_file")
    }

    /// Adds a built-in list by name (see [`builtin::all`]).
    pub fn load_builtin(&mut self, name: &str) -> Result<LoadStats, HostListError> {
        let _ = name;
        todo!("fastdpi-hostlist: load_builtin")
    }

    /// True when `host` (case-insensitive, trailing dot ignored) matches any pattern.
    pub fn matches(&self, host: &str) -> bool {
        let _ = host;
        todo!("fastdpi-hostlist: matches")
    }

    /// The pattern that matched `host`, in canonical spelling
    /// (`example.com`, `*.example.com` or `=example.com`). Most specific wins.
    pub fn matching_rule(&self, host: &str) -> Option<String> {
        let _ = host;
        todo!("fastdpi-hostlist: matching_rule")
    }

    pub fn len(&self) -> usize {
        todo!("fastdpi-hostlist: len")
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All patterns in canonical spelling, sorted.
    pub fn patterns(&self) -> Vec<String> {
        todo!("fastdpi-hostlist: patterns")
    }
}

impl<'a> FromIterator<&'a str> for HostList {
    fn from_iter<I: IntoIterator<Item = &'a str>>(iter: I) -> Self {
        let mut l = HostList::new();
        for p in iter {
            l.insert(p);
        }
        l
    }
}

/// Include/exclude combination used for targeting.
#[derive(Debug, Clone, Default)]
pub struct HostFilter {
    /// Match every host (exclusions still apply).
    pub all: bool,
    pub include: HostList,
    pub exclude: HostList,
}

impl HostFilter {
    /// `!exclude.matches(host) && (all || include.matches(host))`
    pub fn matches(&self, host: &str) -> bool {
        !self.exclude.matches(host) && (self.all || self.include.matches(host))
    }
}

/// Extracts the hostname from user input such as `https://Example.com:443/x`
/// → `example.com`. Returns None when nothing host-like remains.
pub fn normalize_host_input(input: &str) -> Option<String> {
    let _ = input;
    todo!("fastdpi-hostlist: normalize_host_input")
}
