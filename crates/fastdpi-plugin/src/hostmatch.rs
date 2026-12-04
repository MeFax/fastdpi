//! Allocation-free implementation of the hostlist pattern semantics exposed to
//! plugins as `fastdpi.match_host`.
//!
//! This intentionally mirrors the `fastdpi-hostlist` crate without depending
//! on it:
//!
//! | pattern            | matches                                        |
//! |--------------------|------------------------------------------------|
//! | `example.com`      | `example.com` and every subdomain              |
//! | `.example.com`     | same as above                                  |
//! | `*.example.com`    | subdomains only (not `example.com` itself)     |
//! | `=example.com`     | exactly `example.com`                          |
//!
//! Patterns and hosts are trimmed, compared ASCII case-insensitively and a
//! single trailing dot is ignored. Invalid patterns (whitespace or control
//! characters, stray `*`, empty labels, more than 253 bytes) never match.

/// Maximum length of a DNS name (without the trailing dot).
const MAX_NAME_LEN: usize = 253;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The domain itself and every subdomain.
    Domain,
    /// Subdomains only.
    Subdomains,
    /// Exactly the domain.
    Exact,
}

/// True when `host` matches `pattern` (see the module docs).
pub(crate) fn match_host(host: &str, pattern: &str) -> bool {
    let Some(host) = normalize_host(host) else {
        return false;
    };
    let Some((kind, base)) = parse_pattern(pattern) else {
        return false;
    };
    match kind {
        Kind::Exact => host.eq_ignore_ascii_case(base),
        Kind::Domain => host.eq_ignore_ascii_case(base) || is_subdomain_of(host, base),
        Kind::Subdomains => is_subdomain_of(host, base),
    }
}

/// Trims whitespace and one trailing dot; rejects empty or oversized hosts.
fn normalize_host(host: &str) -> Option<&str> {
    let host = host.trim();
    let host = host.strip_suffix('.').unwrap_or(host);
    (!host.is_empty() && host.len() <= MAX_NAME_LEN).then_some(host)
}

/// Splits a pattern into its kind and validated base domain.
fn parse_pattern(pattern: &str) -> Option<(Kind, &str)> {
    let pattern = pattern.trim();
    let (kind, rest) = if let Some(rest) = pattern.strip_prefix('=') {
        (Kind::Exact, rest)
    } else if let Some(rest) = pattern.strip_prefix("*.") {
        (Kind::Subdomains, rest)
    } else if let Some(rest) = pattern.strip_prefix('.') {
        (Kind::Domain, rest)
    } else {
        (Kind::Domain, pattern)
    };
    let base = rest.strip_suffix('.').unwrap_or(rest);
    is_valid_base(base).then_some((kind, base))
}

/// A base domain is a non-empty dot-separated list of non-empty labels made
/// of printable, non-space characters other than `*`.
fn is_valid_base(base: &str) -> bool {
    if base.is_empty() || base.len() > MAX_NAME_LEN {
        return false;
    }
    let chars_ok = base
        .chars()
        .all(|c| !c.is_whitespace() && !c.is_control() && c != '*');
    chars_ok && base.split('.').all(|label| !label.is_empty())
}

/// True when `host` is a strict subdomain of `base` (`a.base`, `a.b.base`).
fn is_subdomain_of(host: &str, base: &str) -> bool {
    let host = host.as_bytes();
    let base = base.as_bytes();
    let Some(dot_index) = host.len().checked_sub(base.len() + 1) else {
        return false;
    };
    // `dot_index + 1 <= host.len() - base.len()`, so both lookups are in
    // bounds, but stay defensive anyway.
    host.get(dot_index) == Some(&b'.')
        && dot_index > 0
        && host
            .get(dot_index + 1..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(base))
}

#[cfg(test)]
mod tests {
    use super::match_host;

    #[test]
    fn plain_pattern_matches_domain_and_subdomains() {
        assert!(match_host("example.com", "example.com"));
        assert!(match_host("www.example.com", "example.com"));
        assert!(match_host("a.b.example.com", "example.com"));
        assert!(!match_host("badexample.com", "example.com"));
        assert!(!match_host("example.org", "example.com"));
        assert!(!match_host("com", "example.com"));
    }

    #[test]
    fn leading_dot_is_same_as_plain() {
        assert!(match_host("example.com", ".example.com"));
        assert!(match_host("x.example.com", ".example.com"));
        assert!(!match_host("xexample.com", ".example.com"));
    }

    #[test]
    fn wildcard_matches_subdomains_only() {
        assert!(!match_host("example.com", "*.example.com"));
        assert!(match_host("www.example.com", "*.example.com"));
        assert!(match_host("a.b.example.com", "*.example.com"));
        assert!(!match_host("wwwexample.com", "*.example.com"));
    }

    #[test]
    fn exact_pattern() {
        assert!(match_host("example.com", "=example.com"));
        assert!(!match_host("www.example.com", "=example.com"));
    }

    #[test]
    fn case_whitespace_and_trailing_dots_are_ignored() {
        assert!(match_host("WWW.Example.COM.", " Example.Com. "));
        assert!(match_host(
            "rr1---sn-abc.GoogleVideo.com",
            "googlevideo.com"
        ));
        assert!(match_host("example.com", "=EXAMPLE.com."));
    }

    #[test]
    fn invalid_patterns_never_match() {
        for bad in [
            "",
            " ",
            ".",
            "=",
            "*.",
            "*",
            "exa mple.com",
            "example..com",
            "*.*.example.com",
            "ex*ample.com",
            "example.com..",
            "\u{0}example.com",
        ] {
            assert!(
                !match_host("example.com", bad),
                "pattern {bad:?} must be rejected"
            );
        }
        let long = format!("{}.com", "a".repeat(260));
        assert!(!match_host(&long, &long));
    }

    #[test]
    fn invalid_hosts_never_match() {
        assert!(!match_host("", "example.com"));
        assert!(!match_host(".", "example.com"));
        assert!(!match_host(".example.com", "*.example.com"));
    }

    #[test]
    fn non_ascii_input_does_not_panic() {
        assert!(match_host("пример.рф", "пример.рф"));
        assert!(match_host("www.пример.рф", "пример.рф"));
        assert!(!match_host("é", "example.com"));
        assert!(!match_host("ü.example.com", "é.example.com"));
        assert!(!match_host("ééééé", "*.é"));
    }
}
