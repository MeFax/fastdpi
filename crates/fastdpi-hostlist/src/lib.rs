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
//!
//! # Details
//!
//! * A label may contain ASCII letters, digits, `-` and `_` and is at most
//!   63 bytes long.
//! * Labels with non-ASCII characters (`bücher.de`) are lowercased and
//!   stored as their Punycode A-label (`xn--bcher-kva.de`), the form that
//!   appears on the wire (TLS SNI, HTTP `Host`). Hosts passed to
//!   [`HostList::matches`] are expected in that wire form.
//! * IP literals (`1.2.3.4`, `2001:db8::1`, `[2001:db8::1]`) are accepted as
//!   plain or `=` patterns and only ever match the same address; IPv6 is
//!   compared in canonical RFC 5952 form. A name whose last label is
//!   numeric must be a valid IPv4 address.
//! * When several patterns match a host, the most specific one wins: the
//!   longest matching name first; for the same name `=x` beats `x` (on the
//!   name itself) and `*.x` beats `x` (on its subdomains).
//!
//! # Example
//!
//! ```
//! use fastdpi_hostlist::{HostFilter, HostList};
//!
//! let mut list = HostList::new();
//! let stats = list.extend_from_str(
//!     "# chat\n\
//!      discord.com\n\
//!      *.example.org   # subdomains only\n\
//!      =exact.net\n",
//! );
//! assert_eq!(stats.added, 3);
//!
//! assert!(list.matches("gateway.Discord.com."));
//! assert!(list.matches("cdn.example.org"));
//! assert!(!list.matches("example.org"));
//! assert!(list.matches("exact.net"));
//! assert!(!list.matches("www.exact.net"));
//! assert_eq!(list.matching_rule("a.example.org").as_deref(), Some("*.example.org"));
//!
//! let filter = HostFilter {
//!     all: true,
//!     include: HostList::new(),
//!     exclude: ["bank.example"].into_iter().collect(),
//! };
//! assert!(filter.matches("anything.test"));
//! assert!(!filter.matches("login.bank.example"));
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::Path;

pub mod builtin;
mod hash;
mod name;

use hash::HostHashState;
use name::{Kind, MAX_HOST_LEN};

/// Errors from loading lists.
#[derive(Debug, thiserror::Error)]
pub enum HostListError {
    /// A list file could not be read.
    #[error("failed to read host list {path}: {source}")]
    Io {
        /// The file that failed, as displayed to users.
        path: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// [`HostList::load_builtin`] was given a name not in [`builtin::all`].
    #[error("unknown built-in list '{0}'")]
    UnknownBuiltin(String),
}

/// Outcome of bulk loading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadStats {
    /// Patterns that were new and have been added.
    pub added: usize,
    /// Valid patterns that were already present.
    pub duplicates: usize,
    /// Lines that are not valid patterns.
    pub rejected: usize,
}

impl LoadStats {
    /// Sums two load results.
    #[must_use]
    pub fn merged(self, other: LoadStats) -> LoadStats {
        LoadStats {
            added: self.added + other.added,
            duplicates: self.duplicates + other.duplicates,
            rejected: self.rejected + other.rejected,
        }
    }
}

/// A set of domain patterns.
///
/// Internally every canonical name maps to a small bit set of the pattern
/// kinds present for it, so a lookup costs one hash probe per label of the
/// host. A bitmap of stored name lengths lets most probes be skipped without
/// hashing at all.
#[derive(Clone, Default)]
pub struct HostList {
    /// Canonical name (lowercase ASCII) -> set of [`Kind::bit`]s.
    names: HashMap<Box<[u8]>, u8, HostHashState>,
    /// Number of patterns (a name stored with two kinds counts twice).
    len: usize,
    /// Lengths of the stored names.
    lengths: LengthSet,
}

/// Set of name lengths `0..=255`, one bit each.
#[derive(Clone, Copy, Default)]
struct LengthSet([u64; 4]);

impl LengthSet {
    #[inline]
    fn insert(&mut self, len: usize) {
        if let Some(word) = self.0.get_mut(len / 64) {
            *word |= 1 << (len % 64);
        }
    }

    #[inline]
    fn contains(&self, len: usize) -> bool {
        self.0
            .get(len / 64)
            .is_some_and(|word| (word >> (len % 64)) & 1 != 0)
    }
}

/// Result of adding one pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Added {
    New,
    Duplicate,
    Invalid,
}

impl HostList {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one pattern. Returns false if invalid or already present.
    pub fn insert(&mut self, pattern: &str) -> bool {
        self.add(pattern) == Added::New
    }

    fn add(&mut self, pattern: &str) -> Added {
        let Some(p) = name::parse_pattern(pattern) else {
            return Added::Invalid;
        };
        let bit = p.kind.bit();
        match self.names.get_mut(p.name.as_bytes()) {
            Some(flags) if *flags & bit != 0 => return Added::Duplicate,
            Some(flags) => *flags |= bit,
            None => {
                self.lengths.insert(p.name.len());
                self.names
                    .insert(p.name.into_bytes().into_boxed_slice(), bit);
            }
        }
        self.len += 1;
        Added::New
    }

    /// Removes a pattern (same spelling rules as insert). Returns true if removed.
    pub fn remove(&mut self, pattern: &str) -> bool {
        let Some(p) = name::parse_pattern(pattern) else {
            return false;
        };
        let bit = p.kind.bit();
        let Some(flags) = self.names.get_mut(p.name.as_bytes()) else {
            return false;
        };
        if *flags & bit == 0 {
            return false;
        }
        *flags &= !bit;
        let name_gone = *flags == 0;
        self.len -= 1;
        if name_gone {
            self.names.remove(p.name.as_bytes());
            self.rebuild_lengths();
        }
        true
    }

    fn rebuild_lengths(&mut self) {
        let mut lengths = LengthSet::default();
        for name in self.names.keys() {
            lengths.insert(name.len());
        }
        self.lengths = lengths;
    }

    /// True when exactly this pattern (same spelling rules as insert) is in
    /// the list. Unlike [`HostList::matches`] this does not consider other
    /// patterns that would cover it.
    pub fn contains(&self, pattern: &str) -> bool {
        name::parse_pattern(pattern).is_some_and(|p| {
            self.names
                .get(p.name.as_bytes())
                .is_some_and(|flags| flags & p.kind.bit() != 0)
        })
    }

    /// Removes every pattern.
    pub fn clear(&mut self) {
        self.names.clear();
        self.len = 0;
        self.lengths = LengthSet::default();
    }

    /// Adds every pattern in list-file syntax.
    pub fn extend_from_str(&mut self, text: &str) -> LoadStats {
        let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        let mut stats = LoadStats::default();
        for line in text.lines() {
            let Some(pattern) = strip_comment(line) else {
                continue;
            };
            match self.add(pattern) {
                Added::New => stats.added += 1,
                Added::Duplicate => stats.duplicates += 1,
                Added::Invalid => stats.rejected += 1,
            }
        }
        stats
    }

    /// Reads and adds a list file (UTF-8, BOM tolerated).
    ///
    /// UTF-16 files with a byte-order mark (as saved by some Windows
    /// editors) are decoded too; invalid UTF-8 is replaced rather than
    /// failing the whole file, so a stray byte in a comment cannot make a
    /// list unusable (the affected pattern line, if any, is rejected).
    pub fn load_file(&mut self, path: &Path) -> Result<LoadStats, HostListError> {
        let bytes = std::fs::read(path).map_err(|source| HostListError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(self.extend_from_str(&decode_text(&bytes)))
    }

    /// Adds a built-in list by name (see [`builtin::all`]).
    pub fn load_builtin(&mut self, name: &str) -> Result<LoadStats, HostListError> {
        let list =
            builtin::get(name).ok_or_else(|| HostListError::UnknownBuiltin(name.to_string()))?;
        Ok(self.extend_from_str(list.content))
    }

    /// True when `host` (case-insensitive, trailing dot ignored) matches any pattern.
    ///
    /// Never allocates. Hosts longer than 253 bytes never match.
    #[inline]
    pub fn matches(&self, host: &str) -> bool {
        if self.names.is_empty() {
            return false;
        }
        let mut buf = [0u8; MAX_HOST_LEN];
        self.locate(host, &mut buf).is_some()
    }

    /// The pattern that matched `host`, in canonical spelling
    /// (`example.com`, `*.example.com` or `=example.com`). Most specific wins.
    pub fn matching_rule(&self, host: &str) -> Option<String> {
        if self.names.is_empty() {
            return None;
        }
        let mut buf = [0u8; MAX_HOST_LEN];
        let (name, kind) = self.locate(host, &mut buf)?;
        let name = String::from_utf8_lossy(name);
        let mut rule = String::with_capacity(kind.prefix().len() + name.len());
        rule.push_str(kind.prefix());
        rule.push_str(&name);
        Some(rule)
    }

    /// Finds the most specific pattern matching `host`. Returns the matched
    /// stored name (a suffix of the lowercased host, living in `buf`) and
    /// the pattern kind.
    fn locate<'b>(&self, host: &str, buf: &'b mut [u8; MAX_HOST_LEN]) -> Option<(&'b [u8], Kind)> {
        let raw = host.as_bytes();
        let raw = raw.strip_suffix(b".").unwrap_or(raw);
        if raw.is_empty() || raw.len() > MAX_HOST_LEN {
            return None;
        }

        if raw.contains(&b':') {
            // IPv6 literal: compare in canonical form, whole address only.
            let len = canonical_ipv6_into(host, buf)?;
            let buf: &'b [u8; MAX_HOST_LEN] = buf;
            let name = buf.get(..len)?;
            return self.lookup_whole(name).map(|kind| (name, kind));
        }

        for (dst, src) in buf.iter_mut().zip(raw) {
            *dst = src.to_ascii_lowercase();
        }
        let buf: &'b [u8; MAX_HOST_LEN] = buf;
        let name = buf.get(..raw.len())?;

        if let Some(kind) = self.lookup_whole(name) {
            return Some((name, kind));
        }
        if is_ipv4_like(name) {
            // An address has no parent domains.
            return None;
        }
        // Proper suffixes, longest first: everything after each dot.
        for (i, _) in name.iter().enumerate().filter(|&(_, &b)| b == b'.') {
            let parent = name.get(i + 1..)?;
            if parent.is_empty() {
                break;
            }
            if let Some(flags) = self.lookup(parent) {
                if flags & Kind::Subdomain.bit() != 0 {
                    return Some((parent, Kind::Subdomain));
                }
                if flags & Kind::Suffix.bit() != 0 {
                    return Some((parent, Kind::Suffix));
                }
            }
        }
        None
    }

    /// Patterns that match `name` itself (not as a parent domain).
    #[inline]
    fn lookup_whole(&self, name: &[u8]) -> Option<Kind> {
        let flags = self.lookup(name)?;
        if flags & Kind::Exact.bit() != 0 {
            Some(Kind::Exact)
        } else if flags & Kind::Suffix.bit() != 0 {
            Some(Kind::Suffix)
        } else {
            None
        }
    }

    #[inline]
    fn lookup(&self, name: &[u8]) -> Option<u8> {
        if !self.lengths.contains(name.len()) {
            return None;
        }
        self.names.get(name).copied()
    }

    /// Number of patterns. A name present with several kinds
    /// (`example.com` and `=example.com`) counts once per kind.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the list holds no pattern.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All patterns in canonical spelling, sorted.
    pub fn patterns(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.len);
        for (name, &flags) in &self.names {
            let name = String::from_utf8_lossy(name);
            for kind in Kind::ALL {
                if flags & kind.bit() != 0 {
                    let mut p = String::with_capacity(kind.prefix().len() + name.len());
                    p.push_str(kind.prefix());
                    p.push_str(&name);
                    out.push(p);
                }
            }
        }
        out.sort_unstable();
        out
    }
}

impl fmt::Debug for HostList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const SHOWN: usize = 8;
        let mut s = f.debug_struct("HostList");
        s.field("len", &self.len);
        if self.len <= SHOWN {
            s.field("patterns", &self.patterns());
            s.finish()
        } else {
            s.finish_non_exhaustive()
        }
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

impl<'a> Extend<&'a str> for HostList {
    fn extend<I: IntoIterator<Item = &'a str>>(&mut self, iter: I) {
        for p in iter {
            self.insert(p);
        }
    }
}

/// Include/exclude combination used for targeting.
#[derive(Debug, Clone, Default)]
pub struct HostFilter {
    /// Match every host (exclusions still apply).
    pub all: bool,
    /// Hosts to match when `all` is false.
    pub include: HostList,
    /// Hosts never matched, even with `all`.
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
/// Handles a scheme (`https://`, `//`), user info (`user:pass@`), path,
/// query and fragment, a port, bracketed or bare IPv6 literals (returned in
/// canonical form without brackets or zone), letter case, a trailing dot and
/// non-ASCII names (returned as Punycode).
pub fn normalize_host_input(input: &str) -> Option<String> {
    let s = strip_scheme(input.trim());
    let s = s.strip_prefix("//").unwrap_or(s);
    let end = s.find(['/', '?', '#', '\\']).unwrap_or(s.len());
    let authority = s.get(..end)?;
    let host_port = match authority.rfind('@') {
        Some(at) => authority.get(at + 1..)?,
        None => authority,
    };
    let host = strip_port(host_port)?;
    name::canonical_host(host).map(|h| h.name)
}

/// Removes `scheme://` when the part before `://` is a valid URI scheme.
fn strip_scheme(s: &str) -> &str {
    if let Some((scheme, rest)) = s.split_once("://") {
        let mut chars = scheme.chars();
        let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid {
            return rest;
        }
    }
    s
}

/// Splits `host[:port]` / `[v6][:port]` / bare IPv6 and returns the host
/// part. `None` when the port is not numeric or brackets are unbalanced.
fn strip_port(host_port: &str) -> Option<&str> {
    fn is_port(p: &str) -> bool {
        p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
    }
    fn strip_zone(addr: &str) -> &str {
        addr.split_once('%').map_or(addr, |(a, _)| a)
    }

    if let Some(rest) = host_port.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        if !after.is_empty() && !is_port(after.strip_prefix(':')?) {
            return None;
        }
        // Brackets only ever enclose an IPv6 literal; the colon routes the
        // result to the IPv6 parser in `canonical_host`.
        let inner = strip_zone(inner);
        return inner.contains(':').then_some(inner);
    }
    match host_port.bytes().filter(|&b| b == b':').count() {
        0 => Some(host_port),
        1 => {
            let (host, port) = host_port.split_once(':')?;
            is_port(port).then_some(host)
        }
        // More than one colon without brackets: a bare IPv6 literal.
        _ => Some(strip_zone(host_port)),
    }
}

/// Strips trailing comments and whitespace; `None` for blank/comment lines.
fn strip_comment(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }
    let bytes = line.as_bytes();
    let cut = bytes
        .windows(2)
        .position(|w| matches!(w, [ws, b'#'] if ws.is_ascii_whitespace()));
    let pattern = match cut {
        // `i` is the index of an ASCII byte, hence a char boundary.
        Some(i) => line.get(..i)?.trim_end(),
        None => line,
    };
    (!pattern.is_empty()).then_some(pattern)
}

/// Decodes a list file: UTF-8 (BOM optional, invalid bytes replaced) or
/// UTF-16 with BOM.
fn decode_text(bytes: &[u8]) -> Cow<'_, str> {
    match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest),
        [0xFF, 0xFE, rest @ ..] => Cow::Owned(decode_utf16(rest, u16::from_le_bytes)),
        [0xFE, 0xFF, rest @ ..] => Cow::Owned(decode_utf16(rest, u16::from_be_bytes)),
        _ => String::from_utf8_lossy(bytes),
    }
}

fn decode_utf16(bytes: &[u8], to_unit: fn([u8; 2]) -> u16) -> String {
    let units = bytes.chunks_exact(2).map(|pair| match *pair {
        [a, b] => to_unit([a, b]),
        _ => u16::from(b'?'),
    });
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// True when the last label is all digits (TLDs never are): the name is an
/// IPv4 literal (or garbage) and must only be compared whole.
#[inline]
fn is_ipv4_like(name: &[u8]) -> bool {
    let last = match name.iter().rposition(|&b| b == b'.') {
        Some(dot) => name.get(dot + 1..).unwrap_or_default(),
        None => name,
    };
    !last.is_empty() && last.iter().all(u8::is_ascii_digit)
}

/// Writes the canonical form of the IPv6 literal `host` (brackets and a
/// trailing dot tolerated) into `buf`; returns its length.
fn canonical_ipv6_into(host: &str, buf: &mut [u8]) -> Option<usize> {
    let h = host.strip_suffix('.').unwrap_or(host);
    let inner = match h.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']')?,
        None => h,
    };
    let addr: Ipv6Addr = inner.parse().ok()?;
    let mut w = SliceWriter { buf, len: 0 };
    fmt::write(&mut w, format_args!("{addr}")).ok()?;
    Some(w.len)
}

/// `fmt::Write` into a fixed buffer; errors instead of truncating.
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
