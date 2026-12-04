//! Canonicalisation and validation of host names and patterns.
//!
//! Everything here runs when lists are built or user input is parsed, never
//! on the per-packet path, so clarity wins over micro-optimisation.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Longest host name (without trailing dot) DNS allows.
pub(crate) const MAX_HOST_LEN: usize = 253;
/// Longest DNS label.
pub(crate) const MAX_LABEL_LEN: usize = 63;
/// Punycode A-label prefix.
const ACE_PREFIX: &str = "xn--";

/// How a stored name matches hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `example.com`: the name itself and every subdomain.
    Suffix,
    /// `*.example.com`: subdomains only.
    Subdomain,
    /// `=example.com`: the name only.
    Exact,
}

impl Kind {
    /// Every kind, in the order patterns are listed for one name.
    pub(crate) const ALL: [Kind; 3] = [Kind::Suffix, Kind::Subdomain, Kind::Exact];

    /// Bit used in the per-name flag set.
    #[inline]
    pub(crate) const fn bit(self) -> u8 {
        match self {
            Kind::Suffix => 1,
            Kind::Subdomain => 2,
            Kind::Exact => 4,
        }
    }

    /// Prefix of the canonical spelling.
    #[inline]
    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Kind::Suffix => "",
            Kind::Subdomain => "*.",
            Kind::Exact => "=",
        }
    }
}

/// A parsed pattern: kind plus canonical name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pattern {
    pub(crate) kind: Kind,
    pub(crate) name: String,
}

/// A canonical host name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Host {
    /// Lowercase ASCII name (A-labels for IDNs) or canonical IP literal.
    pub(crate) name: String,
    /// The name is an IPv4 or IPv6 literal.
    pub(crate) is_ip: bool,
}

/// Parses one pattern (`example.com`, `.example.com`, `*.example.com`,
/// `=example.com`). Surrounding whitespace is ignored.
pub(crate) fn parse_pattern(raw: &str) -> Option<Pattern> {
    let p = raw.trim();
    let (kind, rest) = if let Some(r) = p.strip_prefix('=') {
        (Kind::Exact, r)
    } else if let Some(r) = p.strip_prefix("*.") {
        (Kind::Subdomain, r)
    } else if let Some(r) = p.strip_prefix('.') {
        (Kind::Suffix, r)
    } else {
        (Kind::Suffix, p)
    };
    let host = canonical_host(rest)?;
    // An address has no subdomains.
    if host.is_ip && kind == Kind::Subdomain {
        return None;
    }
    Some(Pattern {
        kind,
        name: host.name,
    })
}

/// Canonicalises a bare host name: lowercase, one trailing dot removed,
/// IDN labels converted to Punycode, IPv6 literals (optionally bracketed)
/// rendered in RFC 5952 form. Returns `None` for anything that is not a
/// plausible host name.
pub(crate) fn canonical_host(s: &str) -> Option<Host> {
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') || s.contains(':') {
        return ipv6_host(s);
    }
    if s.is_ascii() {
        ascii_host(s)
    } else {
        unicode_host(s)
    }
}

fn ipv6_host(s: &str) -> Option<Host> {
    let inner = match s.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']')?,
        None => s,
    };
    let addr: Ipv6Addr = inner.parse().ok()?;
    Some(Host {
        name: addr.to_string(),
        is_ip: true,
    })
}

fn ascii_host(s: &str) -> Option<Host> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > MAX_HOST_LEN {
        return None;
    }
    finish(s.to_ascii_lowercase())
}

fn unicode_host(s: &str) -> Option<Host> {
    // Bound the work on absurd input: every output byte needs at least one
    // input character, and a UTF-8 character is at most four bytes.
    if s.len() > MAX_HOST_LEN * 4 {
        return None;
    }
    // UTS #46 maps the ideographic and full-width full stops to '.'.
    let mapped: String = s
        .chars()
        .map(|c| if is_full_stop(c) { '.' } else { c })
        .flat_map(char::to_lowercase)
        .collect();
    let mapped = mapped.strip_suffix('.').unwrap_or(&mapped);

    let mut out = String::with_capacity(mapped.len() + ACE_PREFIX.len());
    for (i, label) in mapped.split('.').enumerate() {
        if i > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            // Validated by `finish`.
            out.push_str(label);
        } else {
            if !label.chars().all(is_idn_char) {
                return None;
            }
            // Punycode emits at least one character per input character.
            if label.chars().count() > MAX_LABEL_LEN - ACE_PREFIX.len() {
                return None;
            }
            let start = out.len();
            out.push_str(ACE_PREFIX);
            punycode::encode_into(label, &mut out)?;
            if out.len() - start > MAX_LABEL_LEN {
                return None;
            }
        }
        if out.len() > MAX_HOST_LEN {
            return None;
        }
    }
    finish(out)
}

/// Validates a lowercase ASCII name label by label.
fn finish(name: String) -> Option<Host> {
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return None;
    }
    let mut last = "";
    for label in name.split('.') {
        if !is_valid_label(label) {
            return None;
        }
        last = label;
    }
    // Top-level domains are never numeric, so a numeric last label means an
    // IPv4 literal, which must then be a well-formed dotted quad.
    let is_ip = last.bytes().all(|b| b.is_ascii_digit());
    if is_ip && name.parse::<Ipv4Addr>().is_err() {
        return None;
    }
    Some(Host { name, is_ip })
}

#[inline]
fn is_valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_LEN && label.bytes().all(is_host_byte)
}

/// Characters allowed in a (lowercase) ASCII label. Underscores are not
/// valid in host names but appear in real-world service names.
#[inline]
fn is_host_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
}

#[inline]
fn is_full_stop(c: char) -> bool {
    matches!(c, '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

/// Characters accepted in a non-ASCII label. This is a pragmatic subset of
/// IDNA: it rejects what can never be part of a name, not every code point
/// IDNA2008 disallows.
fn is_idn_char(c: char) -> bool {
    if c.is_ascii() {
        is_host_byte(c as u8)
    } else {
        !(c.is_whitespace() || c.is_control() || is_disallowed_format(c))
    }
}

/// Invisible formatting characters, bidi controls, specials and
/// noncharacters - never valid in a name and a classic spoofing vector.
/// The joiners U+200C/U+200D stay allowed (IDNA CONTEXTJ).
fn is_disallowed_format(c: char) -> bool {
    let cp = u32::from(c);
    matches!(
        cp,
        0x00AD                // soft hyphen
            | 0x034F          // combining grapheme joiner
            | 0x061C          // arabic letter mark
            | 0x180E          // mongolian vowel separator
            | 0x200B          // zero width space
            | 0x200E..=0x200F // LRM / RLM
            | 0x202A..=0x202E // bidi embeddings and overrides
            | 0x2060..=0x206F // word joiner, invisible operators, bidi isolates
            | 0xFDD0..=0xFDEF // noncharacters
            | 0xFE00..=0xFE0F // variation selectors
            | 0xFEFF          // zero width no-break space / BOM
            | 0xFFF0..=0xFFFF // specials incl. U+FFFD and noncharacters
            | 0xE0000..=0xE0FFF // tags and variation selectors supplement
    ) || (cp & 0xFFFE) == 0xFFFE // per-plane noncharacters
}

/// RFC 3492 Punycode encoder.
pub(crate) mod punycode {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 0x80;

    /// Appends the Punycode encoding of `input` (without the `xn--`
    /// prefix) to `out`. Returns `None` on arithmetic overflow, which only
    /// absurdly long inputs can cause.
    pub(crate) fn encode_into(input: &str, out: &mut String) -> Option<()> {
        let mut basic = 0u32;
        let mut total = 0u32;
        for c in input.chars() {
            total = total.checked_add(1)?;
            if c.is_ascii() {
                out.push(c);
                basic += 1;
            }
        }
        if basic > 0 {
            out.push('-');
        }

        let mut n = INITIAL_N;
        let mut delta: u32 = 0;
        let mut bias = INITIAL_BIAS;
        let mut handled = basic;
        while handled < total {
            // Smallest code point not yet handled.
            let m = input.chars().map(u32::from).filter(|&c| c >= n).min()?;
            delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
            n = m;
            for c in input.chars().map(u32::from) {
                if c < n {
                    delta = delta.checked_add(1)?;
                } else if c == n {
                    let mut q = delta;
                    let mut k = BASE;
                    loop {
                        let t = threshold(k, bias);
                        if q < t {
                            break;
                        }
                        out.push(digit(t + (q - t) % (BASE - t)));
                        q = (q - t) / (BASE - t);
                        k += BASE;
                    }
                    out.push(digit(q));
                    bias = adapt(delta, handled + 1, handled == basic);
                    delta = 0;
                    handled += 1;
                }
            }
            delta = delta.checked_add(1)?;
            n = n.checked_add(1)?;
        }
        Some(())
    }

    #[inline]
    fn threshold(k: u32, bias: u32) -> u32 {
        if k <= bias {
            T_MIN
        } else if k >= bias + T_MAX {
            T_MAX
        } else {
            k - bias
        }
    }

    #[inline]
    fn digit(d: u32) -> char {
        // d < BASE by construction.
        let b = if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        };
        char::from(b)
    }

    fn adapt(delta: u32, num_points: u32, first: bool) -> u32 {
        let mut delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - T_MIN) * T_MAX) / 2 {
            delta /= BASE - T_MIN;
            k += BASE;
        }
        k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn puny(s: &str) -> String {
        let mut out = String::new();
        punycode::encode_into(s, &mut out).unwrap();
        out
    }

    fn canon(s: &str) -> Option<String> {
        canonical_host(s).map(|h| h.name)
    }

    #[test]
    fn punycode_known_vectors() {
        assert_eq!(puny("bücher"), "bcher-kva");
        assert_eq!(puny("münchen"), "mnchen-3ya");
        assert_eq!(puny("рф"), "p1ai");
        assert_eq!(puny("испытание"), "80akhbyknj4f");
        assert_eq!(puny("テスト"), "zckzah");
        assert_eq!(puny("例え"), "r8jz45g");
        assert_eq!(puny("中国"), "fiqs8s");
        // RFC 3492 section 7.1 (L) - mixed case basic code points kept.
        assert_eq!(puny("3年B組金八先生"), "3B-ww4c5e180e575a65lsy2b");
        // RFC 3492 section 7.1 (B) Chinese (simplified).
        assert_eq!(puny("他们为什么不说中文"), "ihqwcrb4cv8a8dqg056pqjye");
    }

    #[test]
    fn idn_names_become_a_labels() {
        assert_eq!(canon("Bücher.de").as_deref(), Some("xn--bcher-kva.de"));
        assert_eq!(canon("BÜCHER.DE.").as_deref(), Some("xn--bcher-kva.de"));
        assert_eq!(
            canon("例え。テスト").as_deref(),
            Some("xn--r8jz45g.xn--zckzah")
        );
        assert_eq!(canon("пример.рф").as_deref(), Some("xn--e1afmkfd.xn--p1ai"));
        assert_eq!(canon("ü..de"), None);
        assert_eq!(canon("bü cher.de"), None);
        assert_eq!(canon("b\u{FFFD}.de"), None);
        assert_eq!(canon(&"ü".repeat(70)), None);
    }

    #[test]
    fn ascii_names() {
        assert_eq!(canon("Example.COM").as_deref(), Some("example.com"));
        assert_eq!(canon("example.com.").as_deref(), Some("example.com"));
        assert_eq!(canon("localhost").as_deref(), Some("localhost"));
        assert_eq!(
            canon("_dmarc.example.com").as_deref(),
            Some("_dmarc.example.com")
        );
        assert_eq!(
            canon("xn--bcher-kva.de").as_deref(),
            Some("xn--bcher-kva.de")
        );
        assert_eq!(canon("example.com.."), None);
        assert_eq!(canon(".example.com"), None);
        assert_eq!(canon("exa mple.com"), None);
        assert_eq!(canon("ex*ample.com"), None);
        assert_eq!(canon("a/b.com"), None);
        assert_eq!(canon("."), None);
        assert_eq!(canon(""), None);
        let label = "a".repeat(63);
        assert!(canon(&format!("{label}.com")).is_some());
        assert_eq!(canon(&format!("a{label}.com")), None);
    }

    #[test]
    fn length_limits() {
        // 4 * 63 + 3 dots = 255 > 253
        let long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
        ]
        .join(".");
        assert_eq!(canon(&long), None);
        let ok = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(ok.len(), 253);
        assert_eq!(canon(&ok).as_deref(), Some(ok.as_str()));
        assert_eq!(canon(&format!("{ok}.")).as_deref(), Some(ok.as_str()));
    }

    #[test]
    fn ip_literals() {
        let v4 = canonical_host("1.2.3.4").unwrap();
        assert!(v4.is_ip);
        assert_eq!(v4.name, "1.2.3.4");
        assert_eq!(canon("1.2.3"), None);
        assert_eq!(canon("1.2.3.256"), None);
        assert_eq!(canon("example.123"), None);
        let v6 = canonical_host("[2001:DB8:0:0::1]").unwrap();
        assert!(v6.is_ip);
        assert_eq!(v6.name, "2001:db8::1");
        assert_eq!(canon("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(canon("[2001:db8::1"), None);
        assert_eq!(canon("example.com:443"), None);
    }

    #[test]
    fn pattern_kinds() {
        let p = parse_pattern("  *.Example.com. ").unwrap();
        assert_eq!(p.kind, Kind::Subdomain);
        assert_eq!(p.name, "example.com");
        assert_eq!(parse_pattern("=example.com").unwrap().kind, Kind::Exact);
        assert_eq!(parse_pattern(".example.com").unwrap().kind, Kind::Suffix);
        assert_eq!(parse_pattern("example.com").unwrap().kind, Kind::Suffix);
        assert_eq!(parse_pattern("*.1.2.3.4"), None);
        assert!(parse_pattern("=1.2.3.4").is_some());
        assert_eq!(parse_pattern("*"), None);
        assert_eq!(parse_pattern("*."), None);
        assert_eq!(parse_pattern("="), None);
        assert_eq!(parse_pattern("= example.com"), None);
        assert_eq!(parse_pattern("*.*.example.com"), None);
        assert_eq!(parse_pattern("=.example.com"), None);
        assert_eq!(parse_pattern("..example.com"), None);
    }
}
