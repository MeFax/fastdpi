//! Destination address targeting: `targets.ips` and `targets.ip-lists`
//! (zapret's "ipset").
//!
//! Host lists need a name, and some connections carry none worth matching:
//! a ClientHello whose SNI sits in the second TCP segment, an ECH outer name
//! (`cloudflare-ech.com`), a connection to a bare IP, a QUIC Initial whose
//! SNI is in a later packet. An [`IpSet`] targets such connections by where
//! they go.
//!
//! Entries use [`fastdpi_config::IpRange`] syntax. They are kept as sorted,
//! merged, non-overlapping inclusive ranges per family, so a lookup is one
//! binary search however many entries the lists hold.
//!
//! List files hold one entry per line. Blank lines and lines starting with
//! `#` or `;` are ignored, as is anything after whitespace + `#`. Lines that
//! do not parse are skipped and counted, like invalid host patterns.

use fastdpi_config::IpRange;
use std::borrow::Cow;
use std::net::IpAddr;
use std::path::Path;

/// A set of IPv4 and IPv6 addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSet {
    /// Sorted, merged, non-overlapping inclusive ranges.
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

/// Outcome of parsing a list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpListStats {
    pub added: usize,
    pub rejected: usize,
}

impl IpSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a set from ranges in any order, overlapping or not.
    pub fn from_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for range in ranges {
            match range {
                IpRange::V4 { first, last } => v4.push((first.min(last), first.max(last))),
                IpRange::V6 { first, last } => v6.push((first.min(last), first.max(last))),
            }
        }
        Self { v4: merge(v4, |x| x.checked_add(1)), v6: merge(v6, |x| x.checked_add(1)) }
    }

    /// Whether `ip` is in the set (IPv4-mapped IPv6 counts as IPv4).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => lookup(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => lookup(&self.v6, u128::from(v6)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of merged ranges (not addresses).
    pub fn ranges(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

/// Sorts and merges overlapping or adjacent ranges; `successor` is `x + 1`
/// (None at the maximum address).
fn merge<T: Copy + Ord>(mut ranges: Vec<(T, T)>, successor: fn(T) -> Option<T>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match merged.last_mut() {
            Some(prev) if successor(prev.1).is_none_or(|next| first <= next) => prev.1 = prev.1.max(last),
            _ => merged.push((first, last)),
        }
    }
    merged.shrink_to_fit();
    merged
}

fn lookup<T: Copy + Ord>(ranges: &[(T, T)], x: T) -> bool {
    // Ranges are disjoint and sorted, so the candidate is the last one that
    // starts at or before `x`.
    let after = ranges.partition_point(|&(first, _)| first <= x);
    after > 0 && ranges[after - 1].1 >= x
}

/// Parses list-file text into ranges.
pub fn parse_list(text: &str) -> (Vec<IpRange>, IpListStats) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut ranges = Vec::new();
    let mut stats = IpListStats::default();
    for entry in text.lines().filter_map(entry_of_line) {
        match entry.parse::<IpRange>() {
            Ok(range) => {
                ranges.push(range);
                stats.added += 1;
            }
            Err(_) => stats.rejected += 1,
        }
    }
    (ranges, stats)
}

/// Reads a list file (UTF-8 with or without BOM, or UTF-16 with BOM).
pub fn load_list(path: &Path) -> std::io::Result<(Vec<IpRange>, IpListStats)> {
    let bytes = std::fs::read(path)?;
    Ok(parse_bytes(&bytes))
}

/// The contents of a list file already read, decoded like [`load_list`].
pub fn parse_bytes(bytes: &[u8]) -> (Vec<IpRange>, IpListStats) {
    parse_list(&decode(bytes))
}

/// The entry on one line, or None for blank and comment lines.
fn entry_of_line(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }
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

fn decode(bytes: &[u8]) -> Cow<'_, str> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[&str]) -> IpSet {
        IpSet::from_ranges(entries.iter().map(|e| e.parse::<IpRange>().unwrap()))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv4_membership() {
        let s = set(&["203.0.113.0/24", "198.51.100.7", "10.0.0.10-10.0.0.20"]);
        for yes in ["203.0.113.0", "203.0.113.128", "203.0.113.255", "198.51.100.7", "10.0.0.10", "10.0.0.20"] {
            assert!(s.contains(ip(yes)), "{yes}");
        }
        for no in ["203.0.112.255", "203.0.114.0", "198.51.100.6", "198.51.100.8", "10.0.0.9", "10.0.0.21", "0.0.0.0"] {
            assert!(!s.contains(ip(no)), "{no}");
        }
        assert!(s.contains(ip("::ffff:203.0.113.5")), "IPv4-mapped");
        assert!(!s.contains(ip("2001:db8::1")));
    }

    #[test]
    fn ipv6_membership() {
        let s = set(&["2001:db8::/32", "2606:4700::6810:84e5", "fe80::1-fe80::ff"]);
        assert!(s.contains(ip("2001:db8::")) && s.contains(ip("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")));
        assert!(!s.contains(ip("2001:db9::")) && !s.contains(ip("2001:db7:ffff::")));
        assert!(s.contains(ip("2606:4700::6810:84e5")) && !s.contains(ip("2606:4700::6810:84e6")));
        assert!(s.contains(ip("fe80::80")) && !s.contains(ip("fe80::100")));
        assert!(!s.contains(ip("203.0.113.1")));
    }

    #[test]
    fn ranges_are_merged() {
        let s = set(&["10.0.0.0/25", "10.0.0.128/25", "10.0.0.5", "10.0.1.0-10.0.1.9", "10.0.0.0/24"]);
        assert_eq!(s.v4, [(0x0A00_0000, 0x0A00_0109)], "adjacent and overlapping ranges merge");
        let edges = set(&["255.255.255.0/24", "255.255.255.255", "0.0.0.0", "::/0", "::1"]);
        assert_eq!(edges.v4, [(0, 0), (0xFFFF_FF00, u32::MAX)]);
        assert_eq!(edges.v6, [(0, u128::MAX)]);
        assert!(edges.contains(ip("255.255.255.255")) && edges.contains(ip("::")));
        assert_eq!(edges.ranges(), 3);
        assert!(IpSet::new().is_empty() && !IpSet::new().contains(ip("1.1.1.1")));
    }

    #[test]
    fn many_ranges() {
        // Every other /24 of 10.0.0.0/8.
        let s = IpSet::from_ranges((0..32768u32).map(|i| {
            let first = 0x0A00_0000 + i * 512;
            IpRange::V4 { first, last: first + 255 }
        }));
        assert_eq!(s.ranges(), 32768);
        assert!(s.contains(ip("10.0.0.1")) && !s.contains(ip("10.0.1.1")));
        assert!(s.contains(ip("10.255.254.255")) && !s.contains(ip("10.255.255.0")));
    }

    #[test]
    fn list_files() {
        let text = "\u{feff}# Discord voice\n66.22.192.0/18  # media\n\n; old\n2001:db8::/32\nnot-an-ip\n1.2.3.4/40\n";
        let (ranges, stats) = parse_list(text);
        assert_eq!(stats, IpListStats { added: 2, rejected: 2 });
        let s = IpSet::from_ranges(ranges);
        assert!(s.contains(ip("66.22.200.1")) && s.contains(ip("2001:db8::5")));

        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend("192.0.2.0/24\r\n".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(parse_list(&decode(&utf16)).1.added, 1);
    }
}
