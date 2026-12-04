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
//! Patterns and hosts share one canonical form: ASCII lowercase, no
//! trailing dot, internationalized labels in punycode (`bücher.de` and
//! `xn--bcher-kva.de` are the same name). Labels may contain letters,
//! digits, `-` and `_`, up to 63 bytes each. A host that is not a valid name
//! under these rules never matches.
//!
//! [`HostList::matches`] must not allocate for hosts up to 253 bytes and
//! must run in O(number of labels).

use std::borrow::Cow;
use std::net::Ipv6Addr;
use std::path::Path;

use rustc_hash::FxHashMap;

use hostname::PatternKind;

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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadStats {
    pub added: usize,
    pub duplicates: usize,
    pub rejected: usize,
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

    /// Adds one pattern. Returns false if invalid or already present.
    pub fn insert(&mut self, pattern: &str) -> bool {
        matches!(self.add(pattern), Insertion::Added)
    }

    fn add(&mut self, pattern: &str) -> Insertion {
        let Some((kind, domain)) = hostname::parse_pattern(pattern) else {
            return Insertion::Invalid;
        };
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
        for pattern in text.lines().filter_map(pattern_of_line) {
            match self.add(pattern) {
                Insertion::Added => stats.added += 1,
                Insertion::Duplicate => stats.duplicates += 1,
                Insertion::Invalid => stats.rejected += 1,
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
        Ok(self.extend_from_str(&decode_list(&bytes)))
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

impl<'a> FromIterator<&'a str> for HostList {
    fn from_iter<I: IntoIterator<Item = &'a str>>(iter: I) -> Self {
        let mut l = HostList::new();
        for p in iter {
            l.insert(p);
        }
        l
    }
}

/// The pattern on one list-file line, or None for blank and comment lines.
fn pattern_of_line(line: &str) -> Option<&str> {
    let line = line.trim();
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
        let units = bytes.chunks_exact(2).map(|pair| unit([pair[0], pair[1]]));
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
pub fn normalize_host_input(input: &str) -> Option<String> {
    let mut rest = input.trim();
    if let Some((scheme, after)) = rest.split_once("://")
        && is_url_scheme(scheme)
    {
        rest = after;
    } else if let Some(after) = rest.strip_prefix("//") {
        rest = after;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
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
        assert_eq!(stats, LoadStats { added: 3, duplicates: 1, rejected: 3 });
        assert_eq!(l.patterns(), ["*.cdn.example.net", "=exact.org", "example.com"]);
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
        assert_eq!(stats, LoadStats { added: 1, duplicates: 0, rejected: 1 });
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

    #[test]
    fn unknown_builtin_is_an_error() {
        let mut l = HostList::new();
        assert!(matches!(l.load_builtin("nope"), Err(HostListError::UnknownBuiltin(name)) if name == "nope"));
        assert!(l.load_builtin("DISCORD").is_ok_and(|s| s.added > 0 && s.rejected == 0));
        assert!(l.matches("cdn.discordapp.com"));
    }
}
