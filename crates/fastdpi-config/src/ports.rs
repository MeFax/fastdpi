//! Port sets such as `"443"`, `"80,8080"` or `"50000-65535"`.

use serde::{Deserialize, Serialize};
use std::fmt;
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
        Self { ranges: vec![(port, port)] }
    }
    /// Normalizes arbitrary ranges: reversed bounds are swapped, then the
    /// ranges are sorted and overlapping or adjacent ones merged.
    pub fn from_ranges(ranges: impl IntoIterator<Item = (u16, u16)>) -> Self {
        let mut sorted: Vec<(u16, u16)> = ranges.into_iter().map(|(a, b)| (a.min(b), a.max(b))).collect();
        sorted.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(sorted.len());
        for (start, end) in sorted {
            match merged.last_mut() {
                // `last.1 + 1` in u32 so 65535 does not overflow.
                Some(last) if u32::from(start) <= u32::from(last.1) + 1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self { ranges: merged }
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
    /// WinDivert filter expression over `field` (e.g. `tcp.DstPort`):
    /// `(tcp.DstPort == 443 or (tcp.DstPort >= 50000 and tcp.DstPort <= 65535))`.
    /// Returns `false` for an empty set.
    pub fn filter_expr(&self, field: &str) -> String {
        if self.ranges.is_empty() {
            return "false".into();
        }
        let terms: Vec<String> = self
            .ranges
            .iter()
            .map(
                |&(a, b)| {
                    if a == b { format!("{field} == {a}") } else { format!("({field} >= {a} and {field} <= {b})") }
                },
            )
            .collect();
        format!("({})", terms.join(" or "))
    }

    /// Number of ports in the set.
    pub fn len(&self) -> usize {
        self.ranges.iter().map(|&(a, b)| usize::from(b - a) + 1).sum()
    }

    /// The ports in both sets.
    pub fn intersection(&self, other: &PortSet) -> PortSet {
        let mut shared = Vec::new();
        let (mut i, mut j) = (0, 0);
        while let (Some(&(a1, b1)), Some(&(a2, b2))) = (self.ranges.get(i), other.ranges.get(j)) {
            let (start, end) = (a1.max(a2), b1.min(b2));
            if start <= end {
                shared.push((start, end));
            }
            // The range that ends first cannot overlap anything further on.
            if b1 < b2 {
                i += 1;
            } else {
                j += 1;
            }
        }
        PortSet::from_ranges(shared)
    }
}

fn parse_port(s: &str) -> Result<u16, String> {
    match s.trim().parse::<u16>() {
        Ok(0) => Err("port 0 is not a valid port".into()),
        Ok(port) => Ok(port),
        Err(_) => Err(format!("invalid port '{}' (expected 1-65535)", s.trim())),
    }
}

/// Accepts `443`, `80,8080`, `50000-65535` and combinations; whitespace is
/// ignored. An empty string is the empty set.
impl FromStr for PortSet {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut ranges = Vec::new();
        for item in s.split(',') {
            let item = item.trim();
            if item.is_empty() {
                return Err(format!("empty entry in port list '{s}'"));
            }
            let range = match item.split_once('-') {
                Some((a, b)) => {
                    let (a, b) = (parse_port(a)?, parse_port(b)?);
                    if a > b {
                        return Err(format!("port range '{item}' is reversed"));
                    }
                    (a, b)
                }
                None => {
                    let p = parse_port(item)?;
                    (p, p)
                }
            };
            ranges.push(range);
        }
        Ok(Self::from_ranges(ranges))
    }
}

impl fmt::Display for PortSet {
    /// `443, 8443, 50000-65535`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, &(a, b)) in self.ranges.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            if a == b { write!(f, "{a}")? } else { write!(f, "{a}-{b}")? }
        }
        Ok(())
    }
}

impl Serialize for PortSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PortSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(PortSetVisitor)
    }
}

struct PortSetVisitor;

impl PortSetVisitor {
    fn integer<E: serde::de::Error>(v: i64) -> Result<PortSet, E> {
        match u16::try_from(v) {
            Ok(port) if port > 0 => Ok(PortSet::single(port)),
            _ => Err(E::custom(format!("invalid port {v} (expected 1-65535)"))),
        }
    }
}

impl<'de> serde::de::Visitor<'de> for PortSetVisitor {
    type Value = PortSet;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a port (443), a port list string (\"80, 8000-8100\") or an array of those")
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<PortSet, E> {
        v.parse().map_err(E::custom)
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<PortSet, E> {
        Self::integer(v)
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<PortSet, E> {
        Self::integer(i64::try_from(v).unwrap_or(i64::MAX))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<PortSet, A::Error> {
        let mut ranges = Vec::new();
        while let Some(part) = seq.next_element::<PortSet>()? {
            ranges.extend_from_slice(part.ranges());
        }
        Ok(PortSet::from_ranges(ranges))
    }
}
