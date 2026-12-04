//! Address ranges for `targets.ips` and IP list files.
//!
//! One entry is a single address (`203.0.113.7`, `2001:db8::1`), a CIDR
//! block (`203.0.113.0/24`, `2001:db8::/32`) or an inclusive range of one
//! family (`198.51.100.10-198.51.100.20`). Host bits after the prefix are
//! ignored (`203.0.113.9/24` is `203.0.113.0/24`), as is surrounding
//! whitespace. IPv4-mapped IPv6 entries (`::ffff:203.0.113.0/120`) mean the
//! IPv4 addresses they map.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An inclusive range of addresses of one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpRange {
    V4 { first: u32, last: u32 },
    V6 { first: u128, last: u128 },
}

/// `::ffff:0.0.0.0/96`, the IPv4-mapped IPv6 block.
const MAPPED_V4: u128 = 0xffff_0000_0000;
const MAPPED_V4_MASK: u128 = !0xffff_ffff;

impl IpRange {
    /// The range holding exactly `ip` (IPv4-mapped IPv6 becomes IPv4).
    pub fn single(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => IpRange::V4 { first: v4.into(), last: v4.into() },
            IpAddr::V6(v6) => IpRange::V6 { first: v6.into(), last: v6.into() },
        }
    }

    /// Whether `ip` lies in the range. IPv4-mapped IPv6 addresses are
    /// compared as the IPv4 address they carry.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (IpRange::V4 { first, last }, IpAddr::V4(v4)) => (*first..=*last).contains(&u32::from(v4)),
            (IpRange::V6 { first, last }, IpAddr::V6(v6)) => (*first..=*last).contains(&u128::from(v6)),
            _ => false,
        }
    }

    /// An IPv6 range inside `::ffff:0:0/96` as the IPv4 range it maps.
    fn canonical(self) -> Self {
        match self {
            IpRange::V6 { first, last }
                if first & MAPPED_V4_MASK == MAPPED_V4 && last & MAPPED_V4_MASK == MAPPED_V4 =>
            {
                // Both ends are inside the /96, so the low 32 bits are the
                // IPv4 addresses (truncation intended).
                IpRange::V4 { first: first as u32, last: last as u32 }
            }
            other => other,
        }
    }
}

fn parse_ip(s: &str) -> Result<IpAddr, String> {
    s.parse::<IpAddr>().map_err(|_| {
        if s.starts_with('[') {
            format!("'{s}': write IPv6 addresses without brackets")
        } else {
            format!("'{s}' is not an IP address")
        }
    })
}

/// Accepts `a.b.c.d`, `a.b.c.d/n`, `x:y::z/n` and `first-last`.
impl FromStr for IpRange {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err("empty IP address entry".into());
        }
        if let Some((address, prefix)) = s.split_once('/') {
            let address = parse_ip(address.trim())?;
            let prefix: u32 = prefix.trim().parse().map_err(|_| format!("'{s}': '{prefix}' is not a prefix length"))?;
            let range = match address {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                    let network = u32::from(v4) & mask;
                    IpRange::V4 { first: network, last: network | !mask }
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                    let network = u128::from(v6) & mask;
                    IpRange::V6 { first: network, last: network | !mask }
                }
                IpAddr::V4(_) => return Err(format!("'{s}': an IPv4 prefix is at most 32")),
                IpAddr::V6(_) => return Err(format!("'{s}': an IPv6 prefix is at most 128")),
            };
            return Ok(range.canonical());
        }
        if let Some((first, last)) = s.split_once('-') {
            let range = match (parse_ip(first.trim())?, parse_ip(last.trim())?) {
                (IpAddr::V4(a), IpAddr::V4(b)) => IpRange::V4 { first: a.into(), last: b.into() },
                (IpAddr::V6(a), IpAddr::V6(b)) => IpRange::V6 { first: a.into(), last: b.into() },
                _ => return Err(format!("'{s}': both ends of a range must be IPv4, or both IPv6")),
            };
            let reversed = match range {
                IpRange::V4 { first, last } => first > last,
                IpRange::V6 { first, last } => first > last,
            };
            if reversed {
                return Err(format!("'{s}': the range is reversed"));
            }
            return Ok(range.canonical());
        }
        Ok(IpRange::single(parse_ip(s)?))
    }
}

/// CIDR notation when the range is a block, `first-last` otherwise.
impl fmt::Display for IpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            IpRange::V4 { first, last } => {
                let (a, b) = (Ipv4Addr::from(first), Ipv4Addr::from(last));
                match block_prefix(u128::from(first), u128::from(last), 32) {
                    Some(32) => write!(f, "{a}"),
                    Some(prefix) => write!(f, "{a}/{prefix}"),
                    None => write!(f, "{a}-{b}"),
                }
            }
            IpRange::V6 { first, last } => {
                let (a, b) = (Ipv6Addr::from(first), Ipv6Addr::from(last));
                match block_prefix(first, last, 128) {
                    Some(128) => write!(f, "{a}"),
                    Some(prefix) => write!(f, "{a}/{prefix}"),
                    None => write!(f, "{a}-{b}"),
                }
            }
        }
    }
}

/// The prefix length when `first..=last` is exactly one CIDR block of a
/// `bits`-wide family.
fn block_prefix(first: u128, last: u128, bits: u32) -> Option<u32> {
    let span = last.checked_sub(first)?;
    let host_bits = 128 - span.leading_zeros();
    let aligned = span.count_ones() == host_bits && first.trailing_zeros() >= host_bits;
    (aligned && host_bits <= bits).then_some(bits - host_bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(s: &str) -> IpRange {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn syntax() {
        assert_eq!(range("203.0.113.7"), IpRange::V4 { first: 0xCB00_7107, last: 0xCB00_7107 });
        assert_eq!(range(" 203.0.113.0/24 "), IpRange::V4 { first: 0xCB00_7100, last: 0xCB00_71FF });
        assert_eq!(range("203.0.113.9/24"), range("203.0.113.0/24"), "host bits ignored");
        assert_eq!(range("0.0.0.0/0"), IpRange::V4 { first: 0, last: u32::MAX });
        assert_eq!(range("10.0.0.5-10.0.0.9"), IpRange::V4 { first: 0x0A00_0005, last: 0x0A00_0009 });
        assert_eq!(range("2001:db8::/32").to_string(), "2001:db8::/32");
        assert_eq!(range("::/0"), IpRange::V6 { first: 0, last: u128::MAX });
        assert_eq!(range("::ffff:203.0.113.0/120"), range("203.0.113.0/24"));
        assert_eq!(range("::ffff:203.0.113.7"), range("203.0.113.7"));
        for bad in ["", "example.com", "1.2.3.4/33", "::/129", "1.2.3.4/x", "1.2.3.9-1.2.3.1", "1.2.3.4-::1", "[::1]"] {
            assert!(bad.parse::<IpRange>().is_err(), "{bad}");
        }
        assert!("[::1]".parse::<IpRange>().unwrap_err().contains("brackets"));
    }

    #[test]
    fn display_round_trips() {
        for text in ["203.0.113.7", "203.0.113.0/24", "10.0.0.5-10.0.0.9", "0.0.0.0/0", "2001:db8::/32", "::1", "::/0"]
        {
            assert_eq!(range(text).to_string(), text);
            assert_eq!(range(&range(text).to_string()), range(text));
        }
    }

    #[test]
    fn membership() {
        let block = range("203.0.113.0/24");
        assert!(block.contains(ip("203.0.113.0")) && block.contains(ip("203.0.113.255")));
        assert!(!block.contains(ip("203.0.114.0")) && !block.contains(ip("2001:db8::1")));
        assert!(block.contains(ip("::ffff:203.0.113.9")), "mapped addresses are IPv4");
        assert!(range("2001:db8::/32").contains(ip("2001:db8:ffff::1")));
        assert!(!range("2001:db8::/32").contains(ip("2001:db9::1")));
    }
}
