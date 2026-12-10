//! `dns.doh` entries: the DNS-over-HTTPS resolvers (RFC 8484) of
//! `[dns] mode = "doh"`.
//!
//! An entry is an `https://` URL. Its host is an IP address
//! (`https://1.1.1.1/dns-query`, `https://[2606:4700:4700::1111]/dns-query`)
//! or a name followed by the addresses to reach it at, after `#`
//! (`https://dns.example/dns-query#192.0.2.53,2001:db8::53`). The engine
//! never looks a DoH server's name up: that query would come back to the
//! engine itself, which needs the server to answer it. The certificate is
//! checked against the URL's host either way. (A URL fragment is never sent
//! to the server, so the addresses after `#` cannot change the request.)

use std::net::IpAddr;
use std::str::FromStr;

/// The most `dns.doh` entries a profile may list.
pub const MAX_DOH_SERVERS: usize = 8;
/// The most addresses one entry may give after `#`.
pub const MAX_DOH_ADDRS_PER_SERVER: usize = 4;
/// The most addresses all entries may have together: the kernel filter
/// leaves each one out by name (see `fastdpi_policy::filter`), and
/// WinDivert takes filters of limited length.
pub const MAX_DOH_ADDRS: usize = 16;

/// A DNS-over-HTTPS resolver of `dns.doh`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DohServer {
    /// The URL queries are posted to, without the addresses after `#`.
    pub url: String,
    /// The URL's host: an IP address (without brackets) or a lowercase name.
    pub host: String,
    pub port: u16,
    /// Where the server is reached: the URL's address, or those after `#`.
    pub addrs: Vec<IpAddr>,
}

impl FromStr for DohServer {
    type Err = String;

    fn from_str(entry: &str) -> Result<Self, String> {
        let entry = entry.trim();
        if entry.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("'{entry}': spaces and control characters are not allowed"));
        }
        let (url, bootstrap) = match entry.split_once('#') {
            Some((url, addrs)) => (url, Some(addrs)),
            None => (entry, None),
        };
        let rest = url
            .get(..8)
            .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
            .map(|_| &url[8..])
            .ok_or_else(|| format!("'{entry}' is not an https:// URL"))?;
        let Some(slash) = rest.find('/') else {
            return Err(format!("'{entry}': give the path too, e.g. \"https://1.1.1.1/dns-query\""));
        };
        let (authority, path) = rest.split_at(slash);
        if path.contains(['?', '{', '}']) {
            return Err(format!(
                "'{entry}': write the URL without a query or template, e.g. \"https://1.1.1.1/dns-query\""
            ));
        }
        if authority.contains('@') {
            return Err(format!("'{entry}': a user name is not allowed"));
        }
        let (host, port) = split_authority(authority).ok_or_else(|| format!("'{entry}': not a host[:port]"))?;
        let port = match port {
            None => 443,
            Some(port) => port.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(|| format!("'{entry}': bad port"))?,
        };
        let addrs = match (host.parse::<IpAddr>(), bootstrap) {
            (Ok(_), Some(_)) => {
                return Err(format!("'{entry}': the URL holds the address already; leave out the part after '#'"));
            }
            (Ok(ip), None) => vec![ip],
            (Err(_), _) if !is_host_name(host) => return Err(format!("'{entry}': '{host}' is not an address or name")),
            (Err(_), None) => {
                return Err(format!(
                    "'{entry}': give the server's addresses after '#', e.g. \"https://{host}/dns-query#192.0.2.53\" \
                     (looking its name up would need the DNS it is meant to answer)"
                ));
            }
            (Err(_), Some(list)) => list
                .split(',')
                .map(|ip| ip.parse::<IpAddr>().map_err(|_| format!("'{entry}': '{ip}' is not an IP address")))
                .collect::<Result<Vec<_>, _>>()?,
        };
        if addrs.len() > MAX_DOH_ADDRS_PER_SERVER {
            return Err(format!("'{entry}': at most {MAX_DOH_ADDRS_PER_SERVER} addresses after '#'"));
        }
        if let Some(ip) = addrs.iter().find(|ip| ip.is_unspecified() || ip.is_multicast()) {
            return Err(format!("'{entry}': {ip} cannot be a server's address"));
        }
        Ok(DohServer { url: format!("https://{authority}{path}"), host: host.to_ascii_lowercase(), port, addrs })
    }
}

/// `host[:port]`, `[v6]` or `[v6]:port`: the host (an IPv6 address without
/// its brackets) and the port, if one is given. An IPv6 address must be in
/// brackets.
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?))),
        };
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    (!host.is_empty()).then_some((host, port))
}

/// A DNS host name of letters, digits and hyphens whose last label is not
/// all digits (`1.2.3` is a mistyped address, not a name).
fn is_host_name(host: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    host.len() <= 253
        && host.split('.').all(label)
        && host.rsplit('.').next().is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(entry: &str) -> Result<DohServer, String> {
        entry.parse()
    }

    #[test]
    fn ip_urls_need_no_bootstrap() {
        let s = parse("https://1.1.1.1/dns-query").unwrap();
        assert_eq!((s.url.as_str(), s.host.as_str(), s.port), ("https://1.1.1.1/dns-query", "1.1.1.1", 443));
        assert_eq!(s.addrs, ["1.1.1.1".parse::<IpAddr>().unwrap()]);
        let s = parse(" HTTPS://[2606:4700:4700::1111]:8443/dns-query ").unwrap();
        assert_eq!((s.host.as_str(), s.port), ("2606:4700:4700::1111", 8443));
        assert_eq!(s.url, "https://[2606:4700:4700::1111]:8443/dns-query");
        assert_eq!(s.addrs, ["2606:4700:4700::1111".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn names_come_with_their_addresses() {
        let s = parse("https://DNS.Example/dns-query#192.0.2.53,2001:db8::53").unwrap();
        assert_eq!((s.url.as_str(), s.host.as_str(), s.port), ("https://DNS.Example/dns-query", "dns.example", 443));
        assert_eq!(s.addrs, ["192.0.2.53".parse::<IpAddr>().unwrap(), "2001:db8::53".parse().unwrap()]);
        assert!(parse("https://dns.example/dns-query").unwrap_err().contains("after '#'"));
        assert!(parse("https://1.1.1.1/dns-query#1.0.0.1").unwrap_err().contains("holds the address"));
    }

    #[test]
    fn malformed_entries_are_refused() {
        for bad in [
            "http://1.1.1.1/dns-query",
            "1.1.1.1",
            "https://1.1.1.1",
            "https://1.1.1.1/dns-query{?dns}",
            "https://1.1.1.1/dns-query?dns=x",
            "https://user@1.1.1.1/dns-query",
            "https://1.1.1.1:0/dns-query",
            "https://1.1.1.1:99999/dns-query",
            "https://2606:4700::1111/dns-query",
            "https://[1.1.1.1]/dns-query",
            "https://1.1.1/dns-query#1.1.1.1",
            "https://-bad.example/dns-query#192.0.2.1",
            "https://dns.example/dns-query#",
            "https://dns.example/dns-query#192.0.2.1,nope",
            "https://dns.example/dns-query#192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5",
            "https://dns.example/dns-query#0.0.0.0",
            "https://224.0.0.1/dns-query",
            "https://1.1.1.1/dns query",
            "https:///dns-query",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
