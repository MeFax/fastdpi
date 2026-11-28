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
    pub fn from_ranges(ranges: impl IntoIterator<Item = (u16, u16)>) -> Self {
        let _ = ranges;
        todo!("fastdpi-config: PortSet::from_ranges")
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
        let _ = field;
        todo!("fastdpi-config: PortSet::filter_expr")
    }
}

impl FromStr for PortSet {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let _ = s;
        todo!("fastdpi-config: PortSet::from_str")
    }
}

impl fmt::Display for PortSet {
    /// `443, 8443, 50000-65535`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!("fastdpi-config: PortSet::fmt")
    }
}

impl Serialize for PortSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PortSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let _ = d;
        todo!("fastdpi-config: PortSet::deserialize")
    }
}
