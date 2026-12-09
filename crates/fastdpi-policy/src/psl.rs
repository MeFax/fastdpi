//! Registrable domains ("sites") from the Public Suffix List.
//!
//! `www.example.co.uk` and `login.example.co.uk` belong to the same site,
//! `example.co.uk`, while `a.com.tr` and `b.com.tr` do not: `com.tr` is a
//! public suffix under which anyone can register a name. Comparing the last
//! two labels gets every multi-label suffix (`co.uk`, `com.tr`, `gov.tr`,
//! `com.br`, ...) wrong, so the ICANN section of the list is vendored in
//! `data/public_suffix_list.dat` (trimmed, see its header) and evaluated
//! with the algorithm from <https://github.com/publicsuffix/list/wiki/Format>:
//!
//! * the prevailing rule is an exception rule (`!city.kawasaki.jp`) if one
//!   matches, otherwise the matching rule with the most labels;
//! * a wildcard (`*.ck`) matches exactly one extra label;
//! * when no rule matches, the implicit rule `*` makes the last label the
//!   public suffix;
//! * an exception rule's public suffix is the rule without its first label.
//!
//! Host names must be canonical (lowercase, punycode), as produced by
//! [`fastdpi_hostlist::normalize_host_input`]. One trailing dot (a fully
//! qualified `x.com.`) is ignored: results never carry it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

const LIST: &str = include_str!("../data/public_suffix_list.dat");

const NORMAL: u8 = 1;
const WILDCARD: u8 = 2;
const EXCEPTION: u8 = 4;

/// Rule domain (without `*.` / `!`) -> bit set of the rule kinds present.
fn rules() -> &'static HashMap<&'static str, u8> {
    static RULES: OnceLock<HashMap<&'static str, u8>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut rules = HashMap::with_capacity(8192);
        for line in LIST.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")) {
            let (kind, domain) = if let Some(rest) = line.strip_prefix('!') {
                (EXCEPTION, rest)
            } else if let Some(rest) = line.strip_prefix("*.") {
                (WILDCARD, rest)
            } else {
                (NORMAL, line)
            };
            *rules.entry(domain).or_insert(0) |= kind;
        }
        rules
    })
}

fn has(domain: &str, kind: u8) -> bool {
    rules().get(domain).is_some_and(|&kinds| kinds & kind != 0)
}

/// Byte offsets where each suffix of `host` starts: `a.b.c` -> 0, 2, 4.
fn suffix_starts(host: &str) -> impl Iterator<Item = usize> + '_ {
    std::iter::once(0).chain(host.match_indices('.').map(|(i, _)| i + 1))
}

/// The public suffix of a canonical host name (`co.uk` for
/// `www.example.co.uk`). Never empty for a non-empty host.
pub fn public_suffix(host: &str) -> &str {
    let host = host.strip_suffix('.').unwrap_or(host);
    // Exception rules prevail over every other match.
    for start in suffix_starts(host) {
        let candidate = &host[start..];
        if has(candidate, EXCEPTION) {
            return candidate.split_once('.').map_or(candidate, |(_, parent)| parent);
        }
    }
    // Otherwise the longest match wins; suffixes are visited longest first.
    for start in suffix_starts(host) {
        let candidate = &host[start..];
        let parent = candidate.split_once('.').map(|(_, parent)| parent);
        if has(candidate, NORMAL) || parent.is_some_and(|p| has(p, WILDCARD)) {
            return candidate;
        }
    }
    // The implicit `*` rule: the last label.
    host.rsplit_once('.').map_or(host, |(_, tld)| tld)
}

/// The registrable domain of a canonical host name: its public suffix plus
/// one label (`example.co.uk` for `www.example.co.uk`). None when the host
/// is itself a public suffix (`co.uk`) or empty. IP literals are their own
/// site.
pub fn registrable_domain(host: &str) -> Option<&str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    if is_ip_literal(host) {
        return Some(host);
    }
    let suffix = public_suffix(host);
    if suffix.len() >= host.len() {
        return None;
    }
    let head = &host[..host.len() - suffix.len() - 1];
    let start = head.rfind('.').map_or(0, |dot| dot + 1);
    Some(&host[start..])
}

/// Whether two canonical host names belong to the same site. A host that is
/// a bare public suffix only matches itself.
pub fn same_site(a: &str, b: &str) -> bool {
    match (registrable_domain(a), registrable_domain(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// An address rather than a name: an IPv4 or IPv6 literal, or a host a
/// browser would parse as an IPv4 address because its last label is a
/// number (`3232235777`, `0x7f.1`; WHATWG URL "ends in a number").
pub fn is_ip_literal(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or_default();
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_canonical() {
        let rules = rules();
        assert!(rules.len() > 6000, "{}", rules.len());
        for &domain in rules.keys() {
            assert_eq!(
                fastdpi_hostlist::normalize_host_input(domain).as_deref(),
                Some(domain),
                "rule {domain} is not in canonical spelling"
            );
        }
    }

    #[test]
    fn multi_label_suffixes() {
        let cases = [
            ("www.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("com", None),
            ("www.bbc.co.uk", Some("bbc.co.uk")),
            ("co.uk", None),
            ("www.hurriyet.com.tr", Some("hurriyet.com.tr")),
            ("internet.btk.gov.tr", Some("btk.gov.tr")),
            ("gov.tr", None),
            ("e-devlet.gov.tr", Some("e-devlet.gov.tr")),
            ("www.globo.com.br", Some("globo.com.br")),
            ("a.b.example.com.au", Some("example.com.au")),
            ("blocked.mts.ru", Some("mts.ru")),
            ("warning.rt.ru", Some("rt.ru")),
            // msk.ru is in the PRIVATE section, which is not vendored.
            ("example.msk.ru", Some("msk.ru")),
            // Unknown TLD: the implicit `*` rule.
            ("www.example.unknowntld", Some("example.unknowntld")),
            ("localhost", None),
        ];
        for (host, site) in cases {
            assert_eq!(registrable_domain(host), site, "{host}");
        }
    }

    #[test]
    fn wildcards_and_exceptions() {
        // `*.ck` with `!www.ck`.
        assert_eq!(public_suffix("shop.example.ck"), "example.ck");
        assert_eq!(registrable_domain("shop.example.ck"), Some("shop.example.ck"));
        assert_eq!(registrable_domain("example.ck"), None);
        assert_eq!(registrable_domain("www.ck"), Some("www.ck"));
        assert_eq!(registrable_domain("a.www.ck"), Some("www.ck"));
        // `*.kawasaki.jp` with `!city.kawasaki.jp`.
        assert_eq!(registrable_domain("www.city.kawasaki.jp"), Some("city.kawasaki.jp"));
        assert_eq!(registrable_domain("a.b.kawasaki.jp"), Some("a.b.kawasaki.jp"));
        assert_eq!(registrable_domain("b.kawasaki.jp"), None);
    }

    #[test]
    fn internationalized_suffixes() {
        // 公司.cn and aéroport.ci, in punycode.
        assert_eq!(public_suffix("www.example.xn--55qx5d.cn"), "xn--55qx5d.cn");
        assert_eq!(registrable_domain("x.y.xn--aroport-bya.ci"), Some("y.xn--aroport-bya.ci"));
    }

    #[test]
    fn site_comparison() {
        assert!(same_site("www.example.co.uk", "login.example.co.uk"));
        assert!(!same_site("one.co.uk", "two.co.uk"));
        assert!(!same_site("a.com.tr", "b.com.tr"));
        assert!(same_site("www.example.com", "example.com"));
        assert!(!same_site("bit.ly", "example.com"));
        assert!(same_site("co.uk", "co.uk"));
        assert!(!same_site("co.uk", "x.co.uk"));
        assert!(same_site("192.0.2.1", "192.0.2.1"));
        assert!(!same_site("192.0.2.1", "192.0.2.2"));
    }

    /// A fully qualified name (`x.com.`) is the same site as `x.com`; the
    /// results leave the root dot out.
    #[test]
    fn trailing_dot() {
        assert_eq!(registrable_domain("x.com."), Some("x.com"));
        assert_eq!(registrable_domain("www.bbc.co.uk."), Some("bbc.co.uk"));
        assert_eq!(public_suffix("www.bbc.co.uk."), "co.uk");
        assert_eq!(registrable_domain("com."), None);
        assert_eq!(registrable_domain("co.uk."), None);
        assert_eq!(registrable_domain("."), None);
        assert_eq!(registrable_domain("192.0.2.1."), Some("192.0.2.1"));
        assert!(same_site("www.x.com.", "x.com"));
        assert!(!same_site("x.com.", "y.com"));
    }

    #[test]
    fn ip_literals() {
        for host in ["195.175.254.2", "10.10.34.34", "::1", "2001:db8::1", "3232235777", "0x7f.1", "127.1"] {
            assert!(is_ip_literal(host), "{host}");
        }
        for host in ["example.com", "1.example", "xn--p1ai", "", "0xzz"] {
            assert!(!is_ip_literal(host), "{host}");
        }
    }
}
