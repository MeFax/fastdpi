//! Canonical host names and pattern parsing.
//!
//! A canonical name is ASCII, lowercase, has no trailing dot, and every
//! internationalized label is in its punycode (`xn--`) form, which is the
//! spelling that appears in SNI and `Host` headers on the wire. Unicode
//! input is lowercased and encoded label by label. Input is expected in NFC
//! (what keyboards and browsers produce); full UTS #46 mapping is not
//! applied.
//!
//! This file is kept byte-for-byte identical in `fastdpi-hostlist` and
//! `fastdpi-plugin` (a test in the plugin crate enforces it), so
//! `fastdpi.match_host` agrees with host lists without either crate
//! depending on the other. Each crate uses a different subset of it.
#![allow(dead_code)]

/// Longest name accepted, in bytes (RFC 1035, without the root dot).
pub(crate) const MAX_NAME_LEN: usize = 253;
/// Longest label accepted, in bytes.
const MAX_LABEL_LEN: usize = 63;

/// How a pattern relates to the hosts it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatternKind {
    /// `example.com` or `.example.com`: the domain and every subdomain.
    Domain,
    /// `*.example.com`: subdomains only.
    Subdomains,
    /// `=example.com`: the domain itself only.
    Exact,
}

impl PatternKind {
    /// Prefix of the canonical spelling.
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            PatternKind::Domain => "",
            PatternKind::Subdomains => "*.",
            PatternKind::Exact => "=",
        }
    }
}

/// A canonical name stored inline, so canonicalizing never allocates.
#[derive(Clone, Copy)]
pub(crate) struct Name {
    buf: [u8; MAX_NAME_LEN],
    len: usize,
}

impl Name {
    fn empty() -> Self {
        Name { buf: [0; MAX_NAME_LEN], len: 0 }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub(crate) fn as_str(&self) -> &str {
        // Only ASCII is ever written, so this never falls back.
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    fn push(&mut self, byte: u8) -> Option<()> {
        *self.buf.get_mut(self.len)? = byte;
        self.len += 1;
        Some(())
    }
}

/// Splits a pattern into its kind and canonical domain. Returns None for
/// invalid patterns (see [`canonicalize`]).
pub(crate) fn parse_pattern(pattern: &str) -> Option<(PatternKind, Name)> {
    let pattern = pattern.trim();
    let (kind, domain) = if let Some(rest) = pattern.strip_prefix("*.") {
        (PatternKind::Subdomains, rest)
    } else if let Some(rest) = pattern.strip_prefix('=') {
        (PatternKind::Exact, rest)
    } else {
        (PatternKind::Domain, pattern.strip_prefix('.').unwrap_or(pattern))
    };
    Some((kind, canonicalize(domain)?))
}

/// The canonical form of `host`, or None when it is not a usable name:
/// empty, an empty label, a label over 63 bytes, more than 253 bytes once
/// encoded, or a character other than letters, digits, `-` and `_`
/// (whitespace, control characters and U+FFFD are rejected in Unicode
/// labels too). One trailing dot is ignored.
pub(crate) fn canonicalize(host: &str) -> Option<Name> {
    let host = strip_trailing_dot(host);
    let mut name = Name::empty();
    if host.is_ascii() {
        if host.is_empty() || host.len() > MAX_NAME_LEN {
            return None;
        }
        for (i, label) in host.split('.').enumerate() {
            if i > 0 {
                name.push(b'.')?;
            }
            push_ascii_label(&mut name, label)?;
        }
    } else {
        // Every code point becomes at least one output byte, and none takes
        // more than four bytes of UTF-8, so longer input cannot fit.
        if host.len() > 4 * MAX_NAME_LEN {
            return None;
        }
        for (i, label) in host.split(is_dot).enumerate() {
            if i > 0 {
                name.push(b'.')?;
            }
            if label.is_ascii() {
                push_ascii_label(&mut name, label)?;
            } else {
                push_unicode_label(&mut name, label)?;
            }
        }
    }
    Some(name)
}

/// Dots that IDNA treats as label separators.
fn is_dot(c: char) -> bool {
    matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

fn strip_trailing_dot(host: &str) -> &str {
    match host.chars().next_back() {
        Some(c) if is_dot(c) => &host[..host.len() - c.len_utf8()],
        _ => host,
    }
}

fn is_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

fn push_ascii_label(name: &mut Name, label: &str) -> Option<()> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return None;
    }
    for byte in label.bytes() {
        let byte = byte.to_ascii_lowercase();
        if !is_label_byte(byte) {
            return None;
        }
        name.push(byte)?;
    }
    Some(())
}

fn push_unicode_label(name: &mut Name, label: &str) -> Option<()> {
    // An encoded label has at least one byte per code point, so anything
    // longer than a label cannot be valid.
    let mut chars = ['\0'; MAX_LABEL_LEN];
    let mut count = 0;
    for c in label.chars().flat_map(char::to_lowercase) {
        let valid = if c.is_ascii() {
            is_label_byte(c as u8)
        } else {
            !(c.is_whitespace() || c.is_control() || c == char::REPLACEMENT_CHARACTER)
        };
        if !valid {
            return None;
        }
        *chars.get_mut(count)? = c;
        count += 1;
    }
    let chars = &chars[..count];

    // Lowercasing can turn a label into plain ASCII (KELVIN SIGN -> 'k').
    if chars.iter().all(char::is_ascii) {
        return chars.iter().try_for_each(|&c| name.push(c as u8));
    }
    let start = name.len;
    b"xn--".iter().try_for_each(|&b| name.push(b))?;
    punycode_encode(chars, name)?;
    (name.len - start <= MAX_LABEL_LEN).then_some(())
}

const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 0x80;

/// RFC 3492 encoding of one label, appended to `out`.
fn punycode_encode(input: &[char], out: &mut Name) -> Option<()> {
    let mut basic = 0u32;
    for &c in input.iter().filter(|c| c.is_ascii()) {
        out.push(c as u8)?;
        basic += 1;
    }
    if basic > 0 {
        out.push(b'-')?;
    }

    let total = u32::try_from(input.len()).ok()?;
    let (mut n, mut delta, mut bias, mut handled) = (INITIAL_N, 0u32, INITIAL_BIAS, basic);
    while handled < total {
        let next = input.iter().map(|&c| c as u32).filter(|&c| c >= n).min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for c in input.iter().map(|&c| c as u32) {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        T_MIN
                    } else if k >= bias + T_MAX {
                        T_MAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(punycode_digit(t + (q - t) % (BASE - t)))?;
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(punycode_digit(q))?;
                bias = punycode_adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(())
}

fn punycode_adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

fn punycode_digit(d: u32) -> u8 {
    // `d` is always below BASE.
    if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(host: &str) -> Option<String> {
        canonicalize(host).map(|n| n.as_str().to_owned())
    }

    #[test]
    fn ascii_names_are_lowercased_and_lose_one_trailing_dot() {
        assert_eq!(canon("Example.COM").as_deref(), Some("example.com"));
        assert_eq!(canon("example.com.").as_deref(), Some("example.com"));
        assert_eq!(canon("_dmarc.ex-ample.com").as_deref(), Some("_dmarc.ex-ample.com"));
        assert_eq!(canon("localhost").as_deref(), Some("localhost"));
        assert_eq!(canon("1.2.3.4").as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn malformed_names_are_rejected() {
        for bad in [
            "",
            ".",
            "..",
            "example.com..",
            ".example.com",
            "a..b",
            "exa mple.com",
            "example.com:443",
            "*.example.com",
            "ex\tample.com",
            "exa/mple.com",
            "ex\u{fffd}ample.com",
            "bad\u{85}name.com",
        ] {
            assert!(canonicalize(bad).is_none(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn length_limits() {
        let label63 = "a".repeat(63);
        assert!(canonicalize(&format!("{label63}.com")).is_some());
        assert!(canonicalize(&format!("{}a.com", label63)).is_none());

        // Three 63-byte labels, a 61-byte one and three dots: exactly 253.
        let full = format!("{0}.{0}.{0}.{1}", label63, "a".repeat(61));
        assert_eq!(full.len(), 253);
        assert!(canonicalize(&full).is_some());
        assert!(canonicalize(&format!("{full}.")).is_some(), "trailing dot does not count");
        assert!(canonicalize(&format!("a{full}")).is_none());
    }

    #[test]
    fn punycode_matches_rfc_3492_and_known_domains() {
        assert_eq!(canon("bücher.de").as_deref(), Some("xn--bcher-kva.de"));
        assert_eq!(canon("München.DE").as_deref(), Some("xn--mnchen-3ya.de"));
        assert_eq!(canon("türkiye.gov.tr").as_deref(), Some("xn--trkiye-3ya.gov.tr"));
        assert_eq!(canon("日本語.jp").as_deref(), Some("xn--wgv71a119e.jp"));
        assert_eq!(canon("президент.рф").as_deref(), Some("xn--d1abbgf6aiiy.xn--p1ai"));
        assert_eq!(canon("straße.de").as_deref(), Some("xn--strae-oqa.de"));
        assert_eq!(canon("ä").as_deref(), Some("xn--4ca"));
        // Already-encoded labels pass through, case-folded.
        assert_eq!(canon("XN--BCHER-KVA.de").as_deref(), Some("xn--bcher-kva.de"));
    }

    #[test]
    fn ideographic_dots_separate_labels() {
        assert_eq!(canon("日本語。jp").as_deref(), Some("xn--wgv71a119e.jp"));
        assert_eq!(canon("bücher．de｡").as_deref(), Some("xn--bcher-kva.de"));
    }

    #[test]
    fn unicode_that_lowercases_to_ascii_stays_ascii() {
        // KELVIN SIGN lowercases to a plain 'k'.
        assert_eq!(canon("\u{212A}ilo.com").as_deref(), Some("kilo.com"));
    }

    #[test]
    fn overlong_unicode_labels_are_rejected() {
        assert!(canonicalize(&"ü".repeat(64)).is_none());
        // Repeated characters encode compactly; spread-out ones do not.
        assert!(canonicalize(&format!("{}.com", "日".repeat(30))).is_some());
        let spread: String = (0..40).filter_map(|i| char::from_u32(0x4E00 + i * 97)).collect();
        assert!(canonicalize(&format!("{spread}.com")).is_none());
    }

    #[test]
    fn patterns_split_into_kind_and_domain() {
        let parse = |p: &str| parse_pattern(p).map(|(k, n)| (k, n.as_str().to_owned()));
        assert_eq!(parse("Example.com"), Some((PatternKind::Domain, "example.com".into())));
        assert_eq!(parse(".example.com"), Some((PatternKind::Domain, "example.com".into())));
        assert_eq!(parse("*.example.com"), Some((PatternKind::Subdomains, "example.com".into())));
        assert_eq!(parse("=example.com."), Some((PatternKind::Exact, "example.com".into())));
        assert_eq!(parse("  bücher.de  "), Some((PatternKind::Domain, "xn--bcher-kva.de".into())));
        for bad in ["", ".", "*.", "=", "*", "*.*.example.com", "=.example.com", "..example.com", "**.example.com"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
