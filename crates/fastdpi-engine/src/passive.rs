//! Recognising what a passive DPI box injects (`advanced.drop-passive-dpi`,
//! GoodbyeDPI `-p`).
//!
//! A passive DPI box sees a copy of the traffic and cannot drop it, so it
//! races the real server: a forged TCP reset kills HTTPS and HTTP, a forged
//! `302` redirect sends an HTTP client to a block page. What it forges
//! carries an IPv4 identification of 0..=15, while real stacks use counters
//! or random values. GoodbyeDPI drops
//!
//! * inbound IPv4 resets from port 443 or 80 with such an ID, and
//! * inbound HTTP responses from port 80 that start `HTTP/1.x 302 `, contain
//!   `\r\nLocation: http://` and `\r\nConnection: close`, and come over IPv4
//!   with such an ID or over IPv6 with flow label 0;
//!
//! all only from public addresses. The kernel filter
//! ([`fastdpi_policy::filter`]) diverts candidates; [`is_injected`] makes
//! the final call with the profile's TLS/HTTP ports in place of 443/80.

use fastdpi_config::Profile;
use fastdpi_packet::{IpVersion, PacketInfo};
use fastdpi_policy::filter::PASSIVE_DPI_MAX_IP_ID;
use std::net::IpAddr;

const STATUS_302: [&[u8]; 2] = [b"HTTP/1.1 302 ", b"HTTP/1.0 302 "];
const LOCATION_HTTP: &[u8] = b"\r\nLocation: http://";
const CONNECTION_CLOSE: &[u8] = b"\r\nConnection: close";
/// GoodbyeDPI only looks at payloads longer than this.
const MIN_REDIRECT_LEN: usize = 16;

/// Whether the inbound packet `bytes` (parsed as `info`) is a reset or a
/// redirect forged by passive DPI, for a profile with `drop-passive-dpi` on.
pub(crate) fn is_injected(bytes: &[u8], info: &PacketInfo, profile: &Profile) -> bool {
    let Some(tcp) = info.tcp() else { return false };
    if info.is_fragment || !is_public(info.src) {
        return false;
    }
    let tls = profile.tls.enabled && profile.tls.ports.contains(info.src_port);
    let http = profile.http.enabled && profile.http.ports.contains(info.src_port);
    let low_id = info.version == IpVersion::V4 && info.ip_id <= PASSIVE_DPI_MAX_IP_ID;
    if tcp.flags.rst() {
        return low_id && (tls || http);
    }
    if !http || !tcp.flags.ack() || info.payload_len <= MIN_REDIRECT_LEN {
        return false;
    }
    let payload = bytes.get(info.payload_offset..info.payload_offset + info.payload_len).unwrap_or_default();
    if !is_redirect(payload) {
        return false;
    }
    match info.version {
        IpVersion::V4 => low_id,
        // There is no IP ID in IPv6; GoodbyeDPI settles for an unset flow
        // label, which DPI boxes do not bother to fill in.
        IpVersion::V6 => flow_label(bytes) == Some(0),
    }
}

/// A `302` that sends the browser to another plain-HTTP site and closes
/// the connection: the shape of a block-page redirect.
fn is_redirect(payload: &[u8]) -> bool {
    STATUS_302.iter().any(|status| payload.starts_with(status))
        && contains(payload, LOCATION_HTTP)
        && contains(payload, CONNECTION_CLOSE)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The 20-bit flow label of an IPv6 header.
fn flow_label(bytes: &[u8]) -> Option<u32> {
    match bytes {
        [b0, b1, b2, b3, ..] if b0 >> 4 == 6 => Some(u32::from_be_bytes([0, b1 & 0x0F, *b2, *b3])),
        _ => None,
    }
}

/// Outside loopback, private, link-local, unique-local, Teredo and
/// multicast space: where a DPI box on the way to the Internet sits.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let teredo = s[0] == 0x2001 && s[1] == 0;
            let unique_local = s[0] & 0xFE00 == 0xFC00;
            let link_local = s[0] & 0xFFC0 == 0xFE80;
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || teredo || unique_local || link_local)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_shape() {
        let page = b"HTTP/1.1 302 Found\r\nLocation: http://block.example/\r\nConnection: close\r\n\r\n";
        assert!(is_redirect(page));
        assert!(is_redirect(&[&b"HTTP/1.0"[..], &page[8..]].concat()));
        assert!(!is_redirect(b"HTTP/1.1 302 Found\r\nLocation: https://x.example/\r\nConnection: close\r\n\r\n"));
        assert!(!is_redirect(b"HTTP/1.1 302 Found\r\nLocation: http://x.example/\r\n\r\n"));
        assert!(!is_redirect(b"HTTP/1.1 301 Moved\r\nLocation: http://x.example/\r\nConnection: close\r\n\r\n"));
    }

    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "2a00:1450::1", "2001:db8::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.1.2.3", "192.168.0.1", "172.16.5.5", "127.0.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_public("2001:0:4136:e378::1".parse().unwrap()), "Teredo");
        assert!(!is_public("ff02::1".parse().unwrap()));
    }

    #[test]
    fn flow_labels() {
        assert_eq!(flow_label(&[0x60, 0x0A, 0xBC, 0xDE]), Some(0xABCDE));
        assert_eq!(flow_label(&[0x60, 0, 0, 0]), Some(0));
        assert_eq!(flow_label(&[0x45, 0, 0, 0]), None);
        assert_eq!(flow_label(&[0x60]), None);
    }
}
