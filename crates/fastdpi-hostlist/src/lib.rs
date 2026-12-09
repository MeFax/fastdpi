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
//! lowercased and a trailing dot is removed. Invalid lines in a list (spaces,
//! empty labels, > 253 chars, a URL or a port) are skipped and counted as
//! rejected, and the first few are kept in [`LoadStats::rejected_lines`] so
//! callers can say which. A single pattern is checked with
//! [`HostPattern::parse`], whose error says what is wrong with it.
//!
//! Patterns and hosts share one canonical form: ASCII lowercase, no
//! trailing dot, internationalized labels in punycode (`bücher.de` and
//! `xn--bcher-kva.de` are the same name). Labels may contain letters,
//! digits, `-` and `_`, up to 63 bytes each. A host that is not a valid name
//! under these rules never matches.
//!
//! [`HostList::matches`] must not allocate for hosts up to 253 bytes and
//! must run in O(number of labels).

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use rustc_hash::FxHashMap;

use hostname::{Name, PatternKind};

pub mod builtin;
mod hostname;

/// Errors from loading lists.
#[derive(Debug, thiserror::Error)]
pub enum HostListError {
    #[error("failed to read host list {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("unknown built-in list '{0}'")]
    UnknownBuiltin(String),
}

/// Outcome of bulk loading.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadStats {
    pub added: usize,
    pub duplicates: usize,
    /// Lines that hold no valid pattern; they are skipped.
    pub rejected: usize,
    /// The first [`MAX_REJECTED_LINES`] rejected lines, in file order.
    pub rejected_lines: Vec<RejectedLine>,
}

/// How many rejected lines [`LoadStats::rejected_lines`] keeps. Community
/// lists can be large; a handful is enough to see what went wrong.
pub const MAX_REJECTED_LINES: usize = 5;

/// A list line that holds no valid pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedLine {
    /// 1-based line number in the list.
    pub line: usize,
    /// What the error says about the pattern on it.
    pub error: InvalidPattern,
}

impl fmt::Display for RejectedLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.error)
    }
}

impl LoadStats {
    fn reject(&mut self, line: usize, pattern: &str) {
        self.rejected += 1;
        if self.rejected_lines.len() < MAX_REJECTED_LINES {
            self.rejected_lines.push(RejectedLine { line, error: InvalidPattern::new(pattern) });
        }
    }

    /// A one-line summary of the rejected lines, for warnings: their count
    /// and the first few. None when every line was valid.
    pub fn rejected_summary(&self) -> Option<String> {
        if self.rejected == 0 {
            return None;
        }
        let shown: Vec<String> = self.rejected_lines.iter().map(ToString::to_string).collect();
        let more = self.rejected - shown.len();
        let more = if more > 0 { format!(" (and {more} more)") } else { String::new() };
        let lines = if self.rejected == 1 { "line" } else { "lines" };
        Some(format!("{} {lines} skipped: {}{more}", self.rejected, shown.join("; ")))
    }
}

/// Bit per [`PatternKind`] in the rule map.
const DOMAIN: u8 = 1;
const SUBDOMAINS: u8 = 2;
const EXACT: u8 = 4;

fn kind_bit(kind: PatternKind) -> u8 {
    match kind {
        PatternKind::Domain => DOMAIN,
        PatternKind::Subdomains => SUBDOMAINS,
        PatternKind::Exact => EXACT,
    }
}

/// A set of domain patterns.
#[derive(Debug, Clone, Default)]
pub struct HostList {
    /// Canonical domain -> bit set of the pattern kinds present for it.
    /// Matching looks up each suffix of the host once, so the cost is one
    /// hash probe per label whatever the size of the list.
    rules: FxHashMap<Box<str>, u8>,
    len: usize,
}

enum Insertion {
    Added,
    Duplicate,
    Invalid,
}

impl HostList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one pattern. Returns false if invalid or already present; use
    /// [`HostList::try_insert`] where an invalid pattern must not go
    /// unnoticed.
    pub fn insert(&mut self, pattern: &str) -> bool {
        matches!(self.add(pattern), Insertion::Added)
    }

    /// Adds one pattern: true when added, false when already present, an
    /// error saying what is wrong when it is not a valid pattern.
    pub fn try_insert(&mut self, pattern: &str) -> Result<bool, InvalidPattern> {
        let parsed = HostPattern::parse(pattern)?;
        Ok(matches!(self.add_parsed(parsed), Insertion::Added))
    }

    fn add(&mut self, pattern: &str) -> Insertion {
        match hostname::parse_pattern(pattern) {
            Some((kind, domain)) => self.add_parsed(HostPattern { kind, domain }),
            None => Insertion::Invalid,
        }
    }

    fn add_parsed(&mut self, HostPattern { kind, domain }: HostPattern) -> Insertion {
        let bit = kind_bit(kind);
        match self.rules.get_mut(domain.as_str()) {
            Some(kinds) if *kinds & bit != 0 => return Insertion::Duplicate,
            Some(kinds) => *kinds |= bit,
            None => {
                self.rules.insert(domain.as_str().into(), bit);
            }
        }
        self.len += 1;
        Insertion::Added
    }

    /// Removes a pattern (same spelling rules as insert). Returns true if removed.
    pub fn remove(&mut self, pattern: &str) -> bool {
        let Some((kind, domain)) = hostname::parse_pattern(pattern) else {
            return false;
        };
        let bit = kind_bit(kind);
        let Some(kinds) = self.rules.get_mut(domain.as_str()) else {
            return false;
        };
        if *kinds & bit == 0 {
            return false;
        }
        *kinds &= !bit;
        if *kinds == 0 {
            self.rules.remove(domain.as_str());
        }
        self.len -= 1;
        true
    }

    /// Adds every pattern in list-file syntax.
    pub fn extend_from_str(&mut self, text: &str) -> LoadStats {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut stats = LoadStats::default();
        for (index, line) in text.lines().enumerate() {
            let Some(pattern) = pattern_of_line(line) else { continue };
            match self.add(pattern) {
                Insertion::Added => stats.added += 1,
                Insertion::Duplicate => stats.duplicates += 1,
                Insertion::Invalid => stats.reject(index + 1, pattern),
            }
        }
        stats
    }

    /// Reads and adds a list file (UTF-8, BOM tolerated).
    ///
    /// UTF-16 files with a byte order mark (Notepad's "Unicode" encodings)
    /// are accepted too. Bytes that do not decode only invalidate the line
    /// they are on.
    pub fn load_file(&mut self, path: &Path) -> Result<LoadStats, HostListError> {
        let bytes =
            std::fs::read(path).map_err(|source| HostListError::Io { path: path.display().to_string(), source })?;
        Ok(self.load_bytes(&bytes))
    }

    /// Adds the contents of a list file already read, decoded like
    /// [`load_file`](Self::load_file) does.
    pub fn load_bytes(&mut self, bytes: &[u8]) -> LoadStats {
        self.extend_from_str(&decode_list(bytes))
    }

    /// Adds a built-in list by name (see [`builtin::all`]).
    pub fn load_builtin(&mut self, name: &str) -> Result<LoadStats, HostListError> {
        let list = builtin::get(name).ok_or_else(|| HostListError::UnknownBuiltin(name.to_owned()))?;
        Ok(self.extend_from_str(list.content))
    }

    /// True when `host` (case-insensitive, trailing dot ignored) matches any pattern.
    pub fn matches(&self, host: &str) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        hostname::canonicalize(host).is_some_and(|name| self.lookup(name.as_str()).is_some())
    }

    /// The pattern that matched `host`, in canonical spelling
    /// (`example.com`, `*.example.com` or `=example.com`). Most specific wins.
    ///
    /// A longer domain is more specific than a shorter one. For the same
    /// domain, `=example.com` beats `example.com` for the host itself and
    /// `*.example.com` beats `example.com` for its subdomains.
    pub fn matching_rule(&self, host: &str) -> Option<String> {
        let name = hostname::canonicalize(host)?;
        let name = name.as_str();
        let (kind, start) = self.lookup(name)?;
        Some(format!("{}{}", kind.prefix(), &name[start..]))
    }

    /// The most specific rule for a canonical name, as the kind and the
    /// byte offset where the matched domain starts. Walks from the full
    /// name to its shortest suffix, one lookup per label, no allocation.
    fn lookup(&self, name: &str) -> Option<(PatternKind, usize)> {
        if let Some(&kinds) = self.rules.get(name) {
            if kinds & EXACT != 0 {
                return Some((PatternKind::Exact, 0));
            }
            if kinds & DOMAIN != 0 {
                return Some((PatternKind::Domain, 0));
            }
        }
        let mut start = 0;
        while let Some(dot) = name[start..].find('.') {
            start += dot + 1;
            if let Some(&kinds) = self.rules.get(&name[start..]) {
                if kinds & SUBDOMAINS != 0 {
                    return Some((PatternKind::Subdomains, start));
                }
                if kinds & DOMAIN != 0 {
                    return Some((PatternKind::Domain, start));
                }
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All patterns in canonical spelling, sorted.
    pub fn patterns(&self) -> Vec<String> {
        let mut patterns = Vec::with_capacity(self.len);
        for (domain, &kinds) in &self.rules {
            for kind in [PatternKind::Domain, PatternKind::Subdomains, PatternKind::Exact] {
                if kinds & kind_bit(kind) != 0 {
                    patterns.push(format!("{}{domain}", kind.prefix()));
                }
            }
        }
        patterns.sort_unstable();
        patterns
    }
}

/// Skips invalid patterns, like a list file does; for patterns that were
/// validated already (or to look up which of them match).
impl<'a> FromIterator<&'a str> for HostList {
    fn from_iter<I: IntoIterator<Item = &'a str>>(iter: I) -> Self {
        let mut l = HostList::new();
        for p in iter {
            l.insert(p);
        }
        l
    }
}

/// One host pattern, parsed: what a list line or a `domains` entry means.
/// For checking a pattern, or matching hosts against one pattern without
/// building a [`HostList`]. Parsing and matching never allocate.
#[derive(Clone, Copy)]
pub struct HostPattern {
    kind: PatternKind,
    domain: Name,
}

impl HostPattern {
    /// Parses one pattern in list syntax (`example.com`, `.example.com`,
    /// `*.example.com` or `=example.com`); surrounding whitespace is
    /// ignored. The error says what is wrong, with a suggestion when the
    /// input holds a usable host (a URL, a port, `*example.com`).
    pub fn parse(pattern: &str) -> Result<HostPattern, InvalidPattern> {
        match hostname::parse_pattern(pattern) {
            Some((kind, domain)) => Ok(HostPattern { kind, domain }),
            None => Err(InvalidPattern::new(pattern)),
        }
    }

    /// Whether `host` matches, by the rules [`HostList::matches`] applies.
    pub fn matches(&self, host: &str) -> bool {
        let Some(name) = hostname::canonicalize(host) else { return false };
        let (host, domain) = (name.as_bytes(), self.domain.as_bytes());
        let subdomain = host.len() > domain.len()
            && host.ends_with(domain)
            && host.get(host.len() - domain.len() - 1) == Some(&b'.');
        match self.kind {
            PatternKind::Exact => host == domain,
            PatternKind::Domain => host == domain || subdomain,
            PatternKind::Subdomains => subdomain,
        }
    }
}

impl PartialEq for HostPattern {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.domain.as_bytes() == other.domain.as_bytes()
    }
}

impl Eq for HostPattern {}

/// The canonical spelling: `example.com`, `*.example.com` or `=example.com`.
impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.kind.prefix(), self.domain.as_str())
    }
}

impl fmt::Debug for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostPattern({:?})", self.to_string())
    }
}

impl FromStr for HostPattern {
    type Err = InvalidPattern;

    fn from_str(pattern: &str) -> Result<Self, Self::Err> {
        HostPattern::parse(pattern)
    }
}

/// Longest host text that can still name a host: four bytes of UTF-8 per
/// character of the longest name, and a trailing dot. Callers holding
/// untrusted bytes can refuse longer input before decoding it.
pub const MAX_HOST_INPUT_LEN: usize = 4 * hostname::MAX_NAME_LEN + 1;

/// Longest pattern text an [`InvalidPattern`] repeats.
const MAX_QUOTED: usize = 100;

/// A pattern that [`HostPattern::parse`] and [`HostList`] do not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPattern {
    pattern: String,
    hint: Option<String>,
}

impl InvalidPattern {
    fn new(pattern: &str) -> InvalidPattern {
        let pattern = pattern.trim();
        let quoted = match pattern.char_indices().nth(MAX_QUOTED) {
            Some((end, _)) => format!("{}...", &pattern[..end]),
            None => pattern.to_owned(),
        };
        InvalidPattern { pattern: quoted, hint: hint(pattern) }
    }

    /// The pattern as given (trimmed, cut after 100 characters).
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// What to write instead, when that can be told.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

impl fmt::Display for InvalidPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "'{}' is not a host pattern", self.pattern)?;
        match &self.hint {
            Some(hint) => write!(f, ": {hint}"),
            None => write!(f, " (expected example.com, *.example.com or =example.com)"),
        }
    }
}

impl std::error::Error for InvalidPattern {}

/// What is wrong with an invalid `pattern` (trimmed), and what was probably
/// meant.
fn hint(pattern: &str) -> Option<String> {
    if pattern.is_empty() {
        return Some("it is empty".into());
    }
    if pattern.contains(char::is_whitespace) {
        return Some("a pattern cannot contain spaces; give one pattern per entry".into());
    }
    if pattern.parse::<IpAddr>().is_ok() || pattern.trim_matches(['[', ']']).parse::<Ipv6Addr>().is_ok() {
        return Some("IP addresses go in `ips` or an IP list".into());
    }
    let (prefix, rest) = if let Some(rest) = pattern.strip_prefix("*.") {
        ("*.", rest)
    } else if let Some(rest) = pattern.strip_prefix('=') {
        ("=", rest)
    } else {
        ("", pattern)
    };
    if prefix.is_empty()
        && let Some(rest) = pattern.strip_prefix('*')
        && !rest.contains('*')
        && let Some((_, domain)) = hostname::parse_pattern(rest)
    {
        let domain = domain.as_str();
        return Some(format!(
            "'*' must be followed by a dot: '*.{domain}' matches the subdomains, '{domain}' the domain as well"
        ));
    }
    if rest.contains('*') {
        return Some("'*' is only allowed as '*.' at the start".into());
    }
    // A URL, or a host with a port or a path.
    if rest.contains([':', '/'])
        && let Some(host) = normalize_host_input(rest)
        && hostname::parse_pattern(&host).is_some()
    {
        return Some(format!("write the host name alone, without scheme, port or path: '{prefix}{host}'"));
    }
    None
}

/// The pattern on one list-file line, or None for blank and comment lines.
fn pattern_of_line(line: &str) -> Option<&str> {
    // A byte order mark can start any line, not just the file: lists made
    // by concatenating files carry one per file. Left in, it made the name
    // an IDN label of its own, and the file and text loaders disagreed on
    // how many to drop (found by fuzzing).
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }
    // `example.com  # note`: a '#' after whitespace starts a comment, while
    // `a#b` stays one (invalid) pattern so the typo is reported.
    let mut end = line.len();
    let mut after_space = false;
    for (i, c) in line.char_indices() {
        if c == '#' && after_space {
            end = i;
            break;
        }
        after_space = c.is_whitespace();
    }
    Some(line[..end].trim_end())
}

/// Decodes a list file: UTF-8 with or without a BOM, or UTF-16 with a BOM.
/// Undecodable sequences become U+FFFD, which no pattern accepts.
fn decode_list(bytes: &[u8]) -> Cow<'_, str> {
    fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Cow<'_, str> {
        let units = bytes.as_chunks::<2>().0.iter().map(|pair| unit(*pair));
        Cow::Owned(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect())
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, u16::from_be_bytes);
    }
    String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes))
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
///
/// Accepts bare hosts, URLs with any scheme, user info and ports. The result
/// is canonical (lowercase, punycode, no trailing dot). IPv6 literals, with
/// or without brackets, come back in their standard text form.
///
/// URLs of the special schemes (`http`, `https`, `ws`, `wss`, `ftp`), bare
/// hosts and scheme-relative URLs (`//host`) parse the way browsers parse
/// them (WHATWG URL), so the result is the host a browser would contact: a
/// backslash counts as a slash (`http://a\@b/` is `a`), any number of
/// slashes may follow the scheme, and tabs and newlines are dropped.
pub fn normalize_host_input(input: &str) -> Option<String> {
    let input: Cow<'_, str> = if input.contains(['\t', '\n', '\r']) {
        Cow::Owned(input.replace(['\t', '\n', '\r'], ""))
    } else {
        Cow::Borrowed(input)
    };
    let slashes: &[char] = &['/', '\\'];
    let mut rest = input.trim();
    let mut special = true;
    if let Some((scheme, after)) = rest.split_once(':')
        && is_special_scheme(scheme)
    {
        rest = after.trim_start_matches(slashes);
    } else if let Some((scheme, after)) = rest.split_once("://")
        && is_url_scheme(scheme)
    {
        rest = after;
        special = false;
    } else if is_scheme_relative(rest) {
        rest = rest.trim_start_matches(slashes);
    }
    let delimiters: &[char] = if special { &['/', '\\', '?', '#'] } else { &['/', '?', '#'] };
    let authority = &rest[..rest.find(delimiters).unwrap_or(rest.len())];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);

    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (address, port) = bracketed.split_once(']')?;
        if !(port.is_empty() || port.strip_prefix(':').is_some_and(is_port)) {
            return None;
        }
        return address.parse::<Ipv6Addr>().ok().map(|a| a.to_string());
    }
    if host_port.matches(':').count() > 1 {
        return host_port.parse::<Ipv6Addr>().ok().map(|a| a.to_string());
    }
    let host = match host_port.split_once(':') {
        Some((host, port)) if is_port(port) => host,
        Some(_) => return None,
        None => host_port,
    };
    hostname::canonicalize(host).map(|name| name.as_str().to_owned())
}

/// `//host...`, where either slash may be a backslash: a URL that names a
/// server but takes the scheme of the page it is on.
pub fn is_scheme_relative(url: &str) -> bool {
    let slash = |b: &u8| matches!(b, b'/' | b'\\');
    url.as_bytes().get(..2).is_some_and(|two| two.iter().all(slash))
}

/// A scheme whose URLs have a host and treat `\` as `/` (WHATWG URL's
/// special schemes, but for `file`).
pub fn is_special_scheme(scheme: &str) -> bool {
    ["http", "https", "ws", "wss", "ftp"].iter().any(|s| s.eq_ignore_ascii_case(scheme))
}

/// RFC 3986 scheme: a letter followed by letters, digits, `+`, `-` or `.`.
fn is_url_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// An empty port (`host:`) is tolerated like browsers do.
fn is_port(port: &str) -> bool {
    port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(patterns: &[&str]) -> HostList {
        patterns.iter().copied().collect()
    }

    #[test]
    fn domain_patterns_match_the_domain_and_subdomains() {
        for pattern in ["example.com", ".example.com", "EXAMPLE.com."] {
            let l = list(&[pattern]);
            assert!(l.matches("example.com"), "{pattern}");
            assert!(l.matches("www.example.com"), "{pattern}");
            assert!(l.matches("a.b.c.example.com"), "{pattern}");
            assert!(!l.matches("badexample.com"), "{pattern}");
            assert!(!l.matches("example.com.evil"), "{pattern}");
            assert!(!l.matches("com"), "{pattern}");
        }
    }

    #[test]
    fn wildcard_patterns_match_subdomains_only() {
        let l = list(&["*.example.com"]);
        assert!(!l.matches("example.com"));
        assert!(l.matches("www.example.com"));
        assert!(l.matches("a.b.example.com"));
        assert!(!l.matches("badexample.com"));
    }

    #[test]
    fn exact_patterns_match_only_the_name() {
        let l = list(&["=example.com"]);
        assert!(l.matches("example.com"));
        assert!(l.matches("Example.COM."));
        assert!(!l.matches("www.example.com"));
    }

    #[test]
    fn hosts_are_case_insensitive_and_ignore_one_trailing_dot() {
        let l = list(&["example.com"]);
        assert!(l.matches("WWW.EXAMPLE.COM"));
        assert!(l.matches("www.example.com."));
        assert!(!l.matches("www.example.com.."));
    }

    #[test]
    fn idn_patterns_and_hosts_meet_in_punycode() {
        let l = list(&["bücher.de", "*.xn--mnchen-3ya.de"]);
        assert!(l.matches("xn--bcher-kva.de"));
        assert!(l.matches("shop.BÜCHER.de"));
        assert!(l.matches("www.münchen.de"));
        assert!(!l.matches("münchen.de"));
        assert_eq!(l.patterns(), ["*.xn--mnchen-3ya.de", "xn--bcher-kva.de"]);
    }

    #[test]
    fn invalid_hosts_never_match() {
        let l = list(&["example.com"]);
        for host in ["", ".", "www..example.com", "a b.example.com", "*.example.com", "example.com:443"] {
            assert!(!l.matches(host), "{host:?}");
        }
        let too_long = format!("{}.example.com", vec!["a".repeat(63); 4].join("."));
        assert!(!l.matches(&too_long));
    }

    #[test]
    fn insert_reports_invalid_and_duplicate_patterns() {
        let mut l = HostList::new();
        assert!(l.insert("example.com"));
        assert!(!l.insert(".EXAMPLE.com."), "same pattern, other spelling");
        assert!(l.insert("*.example.com"), "a different kind is a different pattern");
        assert!(l.insert("=example.com"));
        assert!(!l.insert("exa mple.com"));
        assert!(!l.insert(""));
        assert_eq!(l.len(), 3);
        assert_eq!(l.patterns(), ["*.example.com", "=example.com", "example.com"]);
    }

    #[test]
    fn remove_uses_the_same_spelling_rules() {
        let mut l = list(&["example.com", "*.example.com", "other.org"]);
        assert!(l.remove(".Example.COM."));
        assert!(!l.remove("example.com"));
        assert!(!l.remove("=example.com"));
        assert!(!l.remove("not valid"));
        assert_eq!(l.patterns(), ["*.example.com", "other.org"]);
        assert!(l.matches("www.example.com"));
        assert!(!l.matches("example.com"));
        assert!(l.remove("*.example.com"));
        assert!(l.remove("other.org"));
        assert!(l.is_empty());
        assert!(!l.matches("other.org"));
    }

    #[test]
    fn most_specific_rule_wins() {
        let l = list(&["com", "example.com", "*.example.com", "=example.com", "cdn.example.com"]);
        assert_eq!(l.matching_rule("Example.com").as_deref(), Some("=example.com"));
        assert_eq!(l.matching_rule("www.example.com").as_deref(), Some("*.example.com"));
        assert_eq!(l.matching_rule("a.cdn.example.com").as_deref(), Some("cdn.example.com"));
        assert_eq!(l.matching_rule("other.com").as_deref(), Some("com"));
        assert_eq!(l.matching_rule("other.org"), None);

        let l = list(&["example.com", "*.example.com"]);
        assert_eq!(l.matching_rule("example.com").as_deref(), Some("example.com"));
        assert_eq!(l.matching_rule("x.example.com").as_deref(), Some("*.example.com"));

        let l = list(&["example.com", "=www.example.com"]);
        assert_eq!(l.matching_rule("www.example.com").as_deref(), Some("=www.example.com"));
        assert_eq!(l.matching_rule("a.www.example.com").as_deref(), Some("example.com"));
    }

    #[test]
    fn list_syntax_comments_and_stats() {
        let text = "\u{feff}# header\r\n\
                    ; also a comment\n\
                    \n\
                    example.com\n\
                    \t Example.com.  \n\
                    *.cdn.example.net   # trailing comment\n\
                    =exact.org\t#tab comment\n\
                    a#b.com\n\
                    has space.com\n\
                    bad..label\n";
        let mut l = HostList::new();
        let stats = l.extend_from_str(text);
        assert_eq!((stats.added, stats.duplicates, stats.rejected), (3, 1, 3));
        let rejected: Vec<(usize, &str)> = stats.rejected_lines.iter().map(|r| (r.line, r.error.pattern())).collect();
        assert_eq!(rejected, [(8, "a#b.com"), (9, "has space.com"), (10, "bad..label")]);
        assert_eq!(l.patterns(), ["*.cdn.example.net", "=exact.org", "example.com"]);
    }

    #[test]
    fn rejected_lines_keep_the_first_few_and_count_the_rest() {
        let text: String = (0..12).map(|i| format!("bad{i}:x\ngood{i}.example\n")).collect();
        let stats = HostList::new().extend_from_str(&text);
        assert_eq!((stats.added, stats.rejected), (12, 12));
        assert_eq!(stats.rejected_lines.len(), MAX_REJECTED_LINES);
        assert_eq!(stats.rejected_lines[1].line, 3);
        let summary = stats.rejected_summary().expect("some rejected");
        assert!(summary.starts_with("12 lines skipped: line 1: 'bad0:x' is not a host pattern"), "{summary}");
        assert!(summary.ends_with("(and 7 more)"), "{summary}");
        assert_eq!(HostList::new().extend_from_str("example.com\n").rejected_summary(), None);
    }

    #[test]
    fn single_patterns_parse_and_match_like_lists() {
        let cases = [
            ("example.com", "example.com", true),
            ("www.example.com", "example.com", true),
            ("www.example.com", ".example.com", true),
            ("badexample.com", "example.com", false),
            ("example.com", "*.example.com", false),
            ("a.b.example.com", "*.example.com", true),
            ("example.com", "=example.com", true),
            ("www.example.com", "=example.com", false),
            ("WWW.Example.COM.", "example.com", true),
            ("shop.bücher.de", "xn--bcher-kva.de", true),
            ("xn--bcher-kva.de", "=BÜCHER.de", true),
            ("www..example.com", "example.com", false),
            ("example.com", "com", true),
        ];
        for (host, pattern, expected) in cases {
            let parsed = HostPattern::parse(pattern).expect("valid pattern");
            assert_eq!(parsed.matches(host), expected, "{host} vs {pattern}");
            assert_eq!(list(&[pattern]).matches(host), expected, "{host} vs list [{pattern}]");
        }
        assert_eq!(HostPattern::parse(" .Example.COM. ").unwrap().to_string(), "example.com");
        assert_eq!("=BÜCHER.de".parse::<HostPattern>().unwrap().to_string(), "=xn--bcher-kva.de");
        assert_eq!(HostPattern::parse("*.a.b").unwrap(), HostPattern::parse("*.A.B.").unwrap());
        assert_ne!(HostPattern::parse("*.a.b").unwrap(), HostPattern::parse("a.b").unwrap());
    }

    #[test]
    fn invalid_patterns_say_what_was_meant() {
        let has = |p: &str, text: &str| {
            let message = HostPattern::parse(p).expect_err(p).to_string();
            assert!(message.contains(text), "{p:?}: {message}");
        };
        has("https://bank.example", "'bank.example'");
        has("bank.example:443", "without scheme, port or path: 'bank.example'");
        has("bank.example/login", "'bank.example'");
        has("=https://Bank.example/", "'=bank.example'");
        has("*bank.example", "'*.bank.example' matches the subdomains, 'bank.example' the domain as well");
        has("a.*.example", "only allowed as '*.' at the start");
        has("*.*.example", "only allowed as '*.' at the start");
        has("bank example", "cannot contain spaces");
        has("2001:db8::1", "IP addresses go in `ips`");
        has("", "it is empty");
        has("a#b.com", "expected example.com, *.example.com or =example.com");
        assert_eq!(HostPattern::parse("bad..label").expect_err("empty label").hint(), None);
        let long = HostPattern::parse(&"x/".repeat(300)).expect_err("long");
        assert!(long.pattern().len() < 120 && long.pattern().ends_with("..."));
    }

    #[test]
    fn try_insert_reports_why_a_pattern_is_invalid() {
        let mut l = HostList::new();
        assert_eq!(l.try_insert("example.com"), Ok(true));
        assert_eq!(l.try_insert(".EXAMPLE.com."), Ok(false), "a duplicate is no error");
        let err = l.try_insert("https://example.org").expect_err("a URL");
        assert_eq!(err.pattern(), "https://example.org");
        assert_eq!(l.patterns(), ["example.com"]);
    }

    #[test]
    fn utf16_and_bom_files_decode() {
        let text = "example.com\r\nbücher.de\r\n";
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(text.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        let bom: Vec<u8> = b"\xEF\xBB\xBF".iter().copied().chain(text.bytes()).collect();
        for bytes in [le, be, bom, text.as_bytes().to_vec()] {
            let mut l = HostList::new();
            assert_eq!(l.extend_from_str(&decode_list(&bytes)).added, 2);
            assert!(l.matches("xn--bcher-kva.de"));
        }
        let mut l = HostList::new();
        let stats = l.extend_from_str(&decode_list(b"good.com\nbad\xFF.com\n# \xFE comment\n"));
        assert_eq!((stats.added, stats.duplicates, stats.rejected), (1, 0, 1));
    }

    #[test]
    fn host_filter_combines_include_exclude_and_all() {
        let filter =
            HostFilter { all: false, include: list(&["example.com"]), exclude: list(&["=private.example.com"]) };
        assert!(filter.matches("www.example.com"));
        assert!(!filter.matches("private.example.com"));
        assert!(!filter.matches("other.org"));
        let all = HostFilter { all: true, ..filter };
        assert!(all.matches("other.org"));
        assert!(!all.matches("private.example.com"));
    }

    #[test]
    fn normalize_extracts_hosts_from_user_input() {
        let cases = [
            ("https://Example.com:443/x", Some("example.com")),
            ("example.com", Some("example.com")),
            ("  WWW.Example.com.  ", Some("www.example.com")),
            ("http://user:pass@host.example:8080/path?q=1#frag", Some("host.example")),
            ("example.com/redirect?to=http://evil.com", Some("example.com")),
            ("//cdn.example.net/lib.js", Some("cdn.example.net")),
            ("example.com:", Some("example.com")),
            ("https://bücher.de/", Some("xn--bcher-kva.de")),
            ("1.2.3.4:80", Some("1.2.3.4")),
            ("[2001:DB8::1]:443", Some("2001:db8::1")),
            ("https://[::1]/", Some("::1")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("", None),
            ("   ", None),
            ("https://", None),
            ("hello world", None),
            ("*.example.com", None),
            ("example.com:http", None),
            ("[not-an-ip]", None),
            ("[::1]junk", None),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_host_input(input).as_deref(), expected, "{input:?}");
        }
    }

    /// URLs of the special schemes parse as browsers parse them (WHATWG
    /// URL): `\` is a `/`, any number of slashes may follow the scheme, and
    /// tabs and newlines are dropped.
    #[test]
    fn normalize_parses_special_urls_like_browsers() {
        let cases = [
            ("http://evil.example\\@good.example/", Some("evil.example")),
            ("https://evil.example\\x", Some("evil.example")),
            ("HTTP:\\\\evil.example/", Some("evil.example")),
            ("http:/\\evil.example", Some("evil.example")),
            ("https:///evil.example", Some("evil.example")),
            ("ws://a.example\\@b.example", Some("a.example")),
            ("ftp://a.example\\@b.example/", Some("a.example")),
            ("\\\\evil.example\\x", Some("evil.example")),
            ("/\\evil.example/", Some("evil.example")),
            ("http://ev\til.exa\nmple/", Some("evil.example")),
            // Other schemes keep the backslash in the authority.
            ("foo://a.example\\@b.example/", Some("b.example")),
            ("http:\\\\", None),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_host_input(input).as_deref(), expected, "{input:?}");
        }
    }

    #[test]
    fn unknown_builtin_is_an_error() {
        let mut l = HostList::new();
        assert!(matches!(l.load_builtin("nope"), Err(HostListError::UnknownBuiltin(name)) if name == "nope"));
        assert!(l.load_builtin("DISCORD").is_ok_and(|s| s.added > 0 && s.rejected == 0));
        assert!(l.matches("cdn.discordapp.com"));
    }
}
