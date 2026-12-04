//! Port sets such as `"443"`, `"80,8080"` or `"50000-65535"`.

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::str::FromStr;

/// A set of TCP/UDP ports made of single ports and inclusive ranges.
/// Serialized as a string (`"443, 8443, 50000-65535"`); deserialization also
/// accepts an integer (`443`) or an array of integers/strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PortSet {
    /// Normalized: sorted, merged, non-overlapping inclusive ranges.
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn single(port: u16) -> Self {
        Self {
            ranges: vec![(port, port)],
        }
    }

    /// Builds a normalized set from arbitrary inclusive ranges: reversed
    /// ranges are swapped, port 0 is dropped (it is not a usable destination
    /// port), and overlapping or adjacent ranges are merged.
    pub fn from_ranges(ranges: impl IntoIterator<Item = (u16, u16)>) -> Self {
        let mut ranges: Vec<(u16, u16)> = ranges
            .into_iter()
            .filter_map(|(a, b)| {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                (hi != 0).then_some((lo.max(1), hi))
            })
            .collect();
        normalize(&mut ranges);
        Self { ranges }
    }

    pub fn ranges(&self) -> &[(u16, u16)] {
        &self.ranges
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|&(a, b)| port >= a && port <= b)
    }

    /// Number of ports in the set.
    pub fn port_count(&self) -> u32 {
        self.ranges
            .iter()
            .map(|&(a, b)| u32::from(b) - u32::from(a) + 1)
            .sum()
    }

    /// Union of two sets.
    pub fn union(&self, other: &PortSet) -> PortSet {
        let mut ranges = Vec::with_capacity(self.ranges.len() + other.ranges.len());
        ranges.extend_from_slice(&self.ranges);
        ranges.extend_from_slice(&other.ranges);
        normalize(&mut ranges);
        PortSet { ranges }
    }

    /// WinDivert filter expression over `field` (e.g. `tcp.DstPort`):
    /// `(tcp.DstPort == 443 or (tcp.DstPort >= 50000 and tcp.DstPort <= 65535))`.
    /// Returns `false` for an empty set.
    pub fn filter_expr(&self, field: &str) -> String {
        if self.ranges.is_empty() {
            return "false".to_owned();
        }
        let mut out = String::with_capacity(2 + self.ranges.len() * (field.len() * 2 + 24));
        out.push('(');
        for (i, &(a, b)) in self.ranges.iter().enumerate() {
            if i > 0 {
                out.push_str(" or ");
            }
            // Writing into a String cannot fail.
            let _ = if a == b {
                write!(out, "{field} == {a}")
            } else {
                write!(out, "({field} >= {a} and {field} <= {b})")
            };
        }
        out.push(')');
        out
    }

    /// Adds the ports of `other` to `self` without re-normalizing; callers
    /// must normalize afterwards.
    fn extend_raw(&mut self, other: PortSet) {
        self.ranges.extend(other.ranges);
    }
}

/// Sorts and merges overlapping/adjacent ranges in place. Every input range
/// must already satisfy `lo <= hi`.
fn normalize(ranges: &mut Vec<(u16, u16)>) {
    if ranges.len() < 2 {
        return;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for &(a, b) in ranges.iter() {
        match merged.last_mut() {
            // Adjacent (`last.1 + 1 == a`) or overlapping ranges merge.
            Some(last) if u32::from(a) <= u32::from(last.1) + 1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    *ranges = merged;
}

/// Parses one port number (`1..=65535`).
fn parse_port(text: &str) -> Result<u16, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("missing port number".to_owned());
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{text}' (expected a number 1-65535)"));
    }
    match text.parse::<u32>() {
        Ok(0) => Err("port 0 is not allowed (valid ports are 1-65535)".to_owned()),
        Ok(n) => u16::try_from(n)
            .map_err(|_| format!("port {text} is out of range (valid ports are 1-65535)")),
        Err(_) => Err(format!(
            "port {text} is out of range (valid ports are 1-65535)"
        )),
    }
}

/// Parses one comma-separated item: `443` or `50000-65535`.
fn parse_item(item: &str) -> Result<(u16, u16), String> {
    match item.split_once('-') {
        None => parse_port(item).map(|p| (p, p)),
        Some((lo, hi)) => {
            let (lo, hi) = (parse_port(lo)?, parse_port(hi)?);
            if lo > hi {
                Err(format!(
                    "port range {lo}-{hi} is reversed (write {hi}-{lo})"
                ))
            } else {
                Ok((lo, hi))
            }
        }
    }
}

impl FromStr for PortSet {
    type Err = String;

    /// Parses a comma-separated list of ports and inclusive ranges, e.g.
    /// `"443"`, `"80, 8080"`, `"19294-19344,50000-65535"`. Whitespace is
    /// allowed anywhere around numbers; an empty (or blank) string is the
    /// empty set.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut ranges = Vec::new();
        for item in s.split(',') {
            if item.trim().is_empty() {
                return Err(format!("empty entry in port list '{}'", s.trim()));
            }
            ranges.push(parse_item(item)?);
        }
        normalize(&mut ranges);
        Ok(Self { ranges })
    }
}

impl fmt::Display for PortSet {
    /// `443, 8443, 50000-65535`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, &(a, b)) in self.ranges.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            if a == b {
                write!(f, "{a}")?;
            } else {
                write!(f, "{a}-{b}")?;
            }
        }
        Ok(())
    }
}

impl Serialize for PortSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

const EXPECTING: &str =
    "a port (443), a port list string (\"80, 8080, 50000-65535\") or an array of ports/ranges";

fn port_from_int<E: de::Error>(v: i128) -> Result<PortSet, E> {
    match u16::try_from(v) {
        Ok(p) if p != 0 => Ok(PortSet::single(p)),
        _ => Err(E::custom(format!(
            "port {v} is out of range (valid ports are 1-65535)"
        ))),
    }
}

/// Visitor for a scalar item: an integer port or a port-list string.
struct ItemVisitor;

impl Visitor<'_> for ItemVisitor {
    type Value = PortSet;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a port number or a port/range string")
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<PortSet, E> {
        port_from_int(i128::from(v))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<PortSet, E> {
        port_from_int(i128::from(v))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<PortSet, E> {
        v.parse().map_err(E::custom)
    }
}

/// One element of a port array.
struct Item(PortSet);

impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ItemVisitor).map(Item)
    }
}

/// Top-level visitor: scalar forms plus arrays.
struct SetVisitor;

impl<'de> Visitor<'de> for SetVisitor {
    type Value = PortSet;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(EXPECTING)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<PortSet, E> {
        ItemVisitor.visit_i64(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<PortSet, E> {
        ItemVisitor.visit_u64(v)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<PortSet, E> {
        ItemVisitor.visit_str(v)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<PortSet, A::Error> {
        let mut set = PortSet::default();
        while let Some(Item(item)) = seq.next_element()? {
            set.extend_raw(item);
        }
        normalize(&mut set.ranges);
        Ok(set)
    }
}

impl<'de> Deserialize<'de> for PortSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(SetVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ps(s: &str) -> PortSet {
        s.parse().unwrap_or_else(|e| panic!("{s:?}: {e}"))
    }

    #[test]
    fn parses_single_list_and_range() {
        assert_eq!(ps("443").ranges(), &[(443, 443)]);
        assert_eq!(ps("80,8080").ranges(), &[(80, 80), (8080, 8080)]);
        assert_eq!(ps("50000-65535").ranges(), &[(50000, 65535)]);
        assert_eq!(ps(" 80 , 8080 ").ranges(), &[(80, 80), (8080, 8080)]);
        assert_eq!(ps("50000 - 65535").ranges(), &[(50000, 65535)]);
        assert_eq!(ps("1-65535").ranges(), &[(1, 65535)]);
        assert_eq!(ps("7-7").ranges(), &[(7, 7)]);
    }

    #[test]
    fn empty_string_is_empty_set() {
        assert!(ps("").is_empty());
        assert!(ps("   ").is_empty());
        assert_eq!(ps("").to_string(), "");
    }

    #[test]
    fn normalizes_sort_and_merge() {
        assert_eq!(
            ps("8080, 80, 443").ranges(),
            &[(80, 80), (443, 443), (8080, 8080)]
        );
        assert_eq!(ps("443, 443").ranges(), &[(443, 443)]);
        assert_eq!(ps("10-20, 15-30").ranges(), &[(10, 30)]);
        assert_eq!(
            ps("10-20, 21-30").ranges(),
            &[(10, 30)],
            "adjacent ranges merge"
        );
        assert_eq!(ps("10-20, 22-30").ranges(), &[(10, 20), (22, 30)]);
        assert_eq!(ps("100, 1-200").ranges(), &[(1, 200)]);
        assert_eq!(ps("65535, 65534").ranges(), &[(65534, 65535)]);
        assert_eq!(
            ps("19294-19344,50000-65535").ranges(),
            &[(19294, 19344), (50000, 65535)]
        );
    }

    #[test]
    fn rejects_invalid_input() {
        for bad in [
            "0",
            "65536",
            "70000",
            "99999999999999999999",
            "abc",
            "80,,443",
            "80,",
            ",80",
            "100-50",
            "1-",
            "-5",
            "1-2-3",
            "+80",
            "80 443",
            "0-10",
            "4.4",
        ] {
            assert!(
                bad.parse::<PortSet>().is_err(),
                "{bad:?} should be rejected"
            );
        }
        let err = "100-50".parse::<PortSet>().unwrap_err();
        assert!(err.contains("reversed"), "{err}");
        let err = "0".parse::<PortSet>().unwrap_err();
        assert!(err.contains("port 0"), "{err}");
    }

    #[test]
    fn contains_and_count() {
        let set = ps("80, 443, 50000-50009");
        assert!(set.contains(80));
        assert!(set.contains(50000));
        assert!(set.contains(50009));
        assert!(!set.contains(50010));
        assert!(!set.contains(0));
        assert_eq!(set.port_count(), 12);
        assert_eq!(ps("1-65535").port_count(), 65535);
    }

    #[test]
    fn from_ranges_normalizes() {
        let set = PortSet::from_ranges([(443, 443), (80, 80), (90, 85), (0, 0), (0, 3), (81, 84)]);
        assert_eq!(set.ranges(), &[(1, 3), (80, 90), (443, 443)]);
        assert!(PortSet::from_ranges([]).is_empty());
        assert!(PortSet::from_ranges([(0, 0)]).is_empty());
    }

    #[test]
    fn union_merges() {
        let u = ps("80, 443").union(&ps("81-100, 8443"));
        assert_eq!(u.ranges(), &[(80, 100), (443, 443), (8443, 8443)]);
    }

    #[test]
    fn display_round_trip() {
        for s in [
            "443",
            "80, 8080",
            "443, 8443, 50000-65535",
            "1-65535",
            "19294-19344, 50000-65535",
        ] {
            let set = ps(s);
            assert_eq!(set.to_string(), s);
            assert_eq!(ps(&set.to_string()), set);
        }
        assert_eq!(ps("8080,80 ,10-20,15-25").to_string(), "10-25, 80, 8080");
    }

    #[test]
    fn filter_expr_format() {
        assert_eq!(PortSet::default().filter_expr("tcp.DstPort"), "false");
        assert_eq!(ps("443").filter_expr("tcp.DstPort"), "(tcp.DstPort == 443)");
        assert_eq!(
            ps("443, 50000-65535").filter_expr("tcp.DstPort"),
            "(tcp.DstPort == 443 or (tcp.DstPort >= 50000 and tcp.DstPort <= 65535))"
        );
        assert_eq!(
            ps("80,8080").filter_expr("udp.SrcPort"),
            "(udp.SrcPort == 80 or udp.SrcPort == 8080)"
        );
        assert_eq!(
            ps("1000-2000").filter_expr("udp.DstPort"),
            "((udp.DstPort >= 1000 and udp.DstPort <= 2000))"
        );
    }

    #[derive(Debug, Deserialize, Serialize, PartialEq)]
    struct Doc {
        ports: PortSet,
    }

    fn doc(text: &str) -> Result<PortSet, String> {
        toml::from_str::<Doc>(text)
            .map(|d| d.ports)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn serde_accepts_string_int_and_arrays() {
        assert_eq!(doc("ports = \"80, 443\"").unwrap(), ps("80,443"));
        assert_eq!(doc("ports = 443").unwrap(), ps("443"));
        assert_eq!(doc("ports = [443, 80]").unwrap(), ps("80,443"));
        assert_eq!(
            doc("ports = [\"50000-65535\", 443]").unwrap(),
            ps("443,50000-65535")
        );
        assert_eq!(
            doc("ports = [\"80, 8080\", \"1-10\"]").unwrap(),
            ps("1-10,80,8080")
        );
        assert_eq!(doc("ports = [80, 81, 82]").unwrap().ranges(), &[(80, 82)]);
        assert!(doc("ports = []").unwrap().is_empty());
        assert!(doc("ports = \"\"").unwrap().is_empty());
    }

    #[test]
    fn serde_rejects_bad_values() {
        for bad in [
            "ports = 0",
            "ports = 65536",
            "ports = -1",
            "ports = \"x\"",
            "ports = [0]",
            "ports = [\"100-50\"]",
            "ports = 4.5",
            "ports = true",
            "ports = [[80]]",
            "ports = { a = 1 }",
        ] {
            assert!(doc(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn serializes_as_string() {
        let text = toml::to_string(&Doc {
            ports: ps("50000-65535, 443"),
        })
        .unwrap();
        assert_eq!(text.trim(), "ports = \"443, 50000-65535\"");
        assert_eq!(doc(&text).unwrap(), ps("443,50000-65535"));
    }
}
