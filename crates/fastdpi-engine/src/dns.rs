//! Transparent DNS redirection (pure logic; the engine feeds packets).
//!
//! Outbound UDP/53 queries the policy wants redirected get their destination
//! rewritten to the configured upstream (e.g. `77.88.8.8:1253`). The original
//! destination is remembered under `(client port, txid)`; when the reply comes
//! back from the upstream, its source is rewritten to the original server so
//! the OS resolver accepts it. Entries expire after 10 s.
//!
//! # Details
//!
//! * The table key also carries the address family, so an IPv4 and an IPv6
//!   socket that happen to share a port and transaction id never mix.
//! * An IPv4 query is sent to whichever configured upstream is IPv4 and an
//!   IPv6 query to the IPv6 one; a family without an upstream passes
//!   untouched. IPv4-mapped IPv6 upstreams (`[::ffff:a.b.c.d]:p`) count as
//!   IPv4.
//! * A reply is restored only when it comes from the upstream the query was
//!   sent to, answers a known `(port, txid)` and arrives within the TTL. The
//!   entry is consumed by the first matching reply.
//! * The table is bounded ([`MAX_PENDING`] entries). When it is full of live
//!   entries a new query is left alone (passed to its original server)
//!   rather than redirected without a way back.
//! * All rewrites go through `fastdpi-packet`, which recomputes the IP and
//!   UDP checksums, so the returned packets are ready to inject.

use fastdpi_config::{DnsConfig, DnsMode};
use fastdpi_packet::{Packet, PacketInfo};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// Default lifetime of a remembered query.
pub const DEFAULT_TTL: Duration = Duration::from_secs(10);

/// Maximum number of queries awaiting their reply.
pub const MAX_PENDING: usize = 16_384;

/// Lookup key of a redirected query: family, client port, transaction id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    v6: bool,
    port: u16,
    txid: u16,
}

/// A redirected query awaiting its reply.
#[derive(Debug, Clone, Copy)]
struct Pending {
    /// Server the client originally asked (becomes the reply's source).
    original: SocketAddr,
    /// Upstream the query was redirected to.
    upstream: SocketAddr,
    at: Instant,
}

/// Redirect table.
pub struct DnsRedirector {
    upstream: SocketAddr,
    upstream_v6: Option<SocketAddr>,
    ttl: Duration,
    pending: Mutex<HashMap<Key, Pending>>,
}

impl DnsRedirector {
    pub fn new(upstream: SocketAddr, upstream_v6: Option<SocketAddr>, ttl: Duration) -> Self {
        Self {
            upstream: canonical(upstream),
            upstream_v6: upstream_v6.map(canonical),
            ttl,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Redirector for a profile's `[dns]` section, `None` when the mode is
    /// not `redirect`. Uses [`DEFAULT_TTL`].
    pub fn from_config(config: &DnsConfig) -> Option<Self> {
        (config.mode == DnsMode::Redirect)
            .then(|| Self::new(config.upstream, config.upstream_v6, DEFAULT_TTL))
    }

    /// The primary upstream.
    pub fn upstream(&self) -> SocketAddr {
        self.upstream
    }

    /// The optional second (IPv6) upstream.
    pub fn upstream_v6(&self) -> Option<SocketAddr> {
        self.upstream_v6
    }

    /// Queries currently awaiting a reply (including expired ones not yet
    /// removed by [`DnsRedirector::expire`]).
    pub fn len(&self) -> usize {
        self.pending.lock().len()
    }

    /// True when no query is awaiting a reply.
    pub fn is_empty(&self) -> bool {
        self.pending.lock().is_empty()
    }

    /// Outbound query → rewritten packet (checksums fixed), or None when the
    /// address family has no upstream / payload is not a query.
    pub fn redirect_query(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        let info = packet.info();
        if !info.is_udp() || info.is_fragment {
            return None;
        }
        let (txid, is_response, _) = fastdpi_proto::dns::parse_header(packet.payload())?;
        if is_response {
            return None;
        }
        let upstream = self.upstream_for(info.dst)?;
        let original = info.dst_socket();
        if original == upstream {
            // Already asking the upstream: nothing to rewrite or restore.
            return None;
        }
        let key = Key {
            v6: info.src.is_ipv6(),
            port: info.src_port,
            txid,
        };
        {
            let mut map = self.pending.lock();
            if map.len() >= MAX_PENDING && !map.contains_key(&key) {
                retain_live(&mut map, now, self.ttl);
                if map.len() >= MAX_PENDING {
                    tracing::debug!("DNS redirect table full; query passed to its original server");
                    return None;
                }
            }
            map.insert(
                key,
                Pending {
                    original,
                    upstream,
                    at: now,
                },
            );
        }
        let mut out = packet.clone();
        if out.set_dst(upstream).is_err() {
            // Cannot happen (family checked above); keep the table clean.
            self.pending.lock().remove(&key);
            return None;
        }
        Some(out)
    }

    /// Inbound reply from the upstream → rewritten packet, or None if no
    /// matching query is known (the packet is then passed unchanged).
    pub fn restore_reply(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        let info = packet.info();
        if !self.is_upstream_reply_info(info) {
            return None;
        }
        let (txid, is_response, _) = fastdpi_proto::dns::parse_header(packet.payload())?;
        if !is_response {
            return None;
        }
        let key = Key {
            v6: info.dst.is_ipv6(),
            port: info.dst_port,
            txid,
        };
        let src = info.src_socket();
        let pending = {
            let mut map = self.pending.lock();
            let entry = *map.get(&key)?;
            if is_expired(&entry, now, self.ttl) {
                map.remove(&key);
                return None;
            }
            if entry.upstream != src {
                return None;
            }
            map.remove(&key);
            entry
        };
        let mut out = packet.clone();
        out.set_src(pending.original).ok()?;
        Some(out)
    }

    /// True when `packet` is a reply from one of the upstreams.
    pub fn is_upstream_reply(&self, packet: &Packet) -> bool {
        self.is_upstream_reply_info(packet.info())
    }

    /// [`DnsRedirector::is_upstream_reply`] on parsed packet metadata.
    pub fn is_upstream_reply_info(&self, info: &PacketInfo) -> bool {
        info.is_udp() && !info.is_fragment && self.is_upstream(info.src_socket())
    }

    pub fn expire(&self, now: Instant) {
        retain_live(&mut self.pending.lock(), now, self.ttl);
    }

    fn is_upstream(&self, addr: SocketAddr) -> bool {
        addr == self.upstream || self.upstream_v6 == Some(addr)
    }

    /// The upstream serving queries to `dst`'s address family.
    fn upstream_for(&self, dst: IpAddr) -> Option<SocketAddr> {
        let v6 = dst.is_ipv6();
        std::iter::once(self.upstream)
            .chain(self.upstream_v6)
            .find(|u| u.is_ipv6() == v6)
    }
}

impl std::fmt::Debug for DnsRedirector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsRedirector")
            .field("upstream", &self.upstream)
            .field("upstream_v6", &self.upstream_v6)
            .field("ttl", &self.ttl)
            .field("pending", &self.len())
            .finish()
    }
}

/// IPv4-mapped IPv6 socket addresses become plain IPv4 ones (packets carry
/// plain IPv4 addresses).
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

fn is_expired(entry: &Pending, now: Instant, ttl: Duration) -> bool {
    now.saturating_duration_since(entry.at) > ttl
}

fn retain_live(map: &mut HashMap<Key, Pending>, now: Instant, ttl: Duration) {
    map.retain(|_, p| !is_expired(p, now, ttl));
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_packet::UdpPacketBuilder;
    use fastdpi_proto::dns::build_query;

    const UP4: &str = "77.88.8.8:1253";
    const UP6: &str = "[2a02:6b8::feed:ff]:1253";

    fn redirector() -> DnsRedirector {
        DnsRedirector::new(
            UP4.parse().unwrap(),
            Some(UP6.parse().unwrap()),
            DEFAULT_TTL,
        )
    }

    fn query(src: &str, dst: &str, txid: u16) -> Packet {
        UdpPacketBuilder::new(src.parse().unwrap(), dst.parse().unwrap())
            .payload(build_query(txid, "discord.com", 1))
            .build()
    }

    /// A reply to `build_query`: same message with QR set.
    fn reply(src: &str, dst: &str, txid: u16) -> Packet {
        let mut msg = build_query(txid, "discord.com", 1);
        msg[2] |= 0x80;
        UdpPacketBuilder::new(src.parse().unwrap(), dst.parse().unwrap())
            .payload(msg)
            .build()
    }

    #[test]
    fn ipv4_round_trip() {
        let r = redirector();
        let now = Instant::now();
        let q = query("192.168.1.10:51000", "192.168.1.1:53", 0x1234);
        let out = r.redirect_query(&q, now).expect("redirected");
        assert_eq!(out.dst(), UP4.parse().unwrap());
        assert_eq!(out.src(), q.src());
        assert_eq!(out.payload(), q.payload());
        assert!(out.verify_checksums());
        assert_eq!(r.len(), 1);

        let rep = reply(UP4, "192.168.1.10:51000", 0x1234);
        assert!(r.is_upstream_reply(&rep));
        let restored = r.restore_reply(&rep, now).expect("restored");
        assert_eq!(restored.src(), "192.168.1.1:53".parse().unwrap());
        assert_eq!(restored.dst(), rep.dst());
        assert_eq!(restored.payload(), rep.payload());
        assert!(restored.verify_checksums());
        // Consumed by the first reply.
        assert!(r.is_empty());
        assert!(r.restore_reply(&rep, now).is_none());
    }

    #[test]
    fn ipv6_round_trip() {
        let r = redirector();
        let now = Instant::now();
        let q = query("[2001:db8::10]:40000", "[2001:db8::1]:53", 7);
        let out = r.redirect_query(&q, now).expect("redirected");
        assert_eq!(out.dst(), UP6.parse().unwrap());
        assert!(out.verify_checksums());
        let rep = reply(UP6, "[2001:db8::10]:40000", 7);
        let restored = r.restore_reply(&rep, now).expect("restored");
        assert_eq!(restored.src(), "[2001:db8::1]:53".parse().unwrap());
        assert!(restored.verify_checksums());
    }

    #[test]
    fn txid_and_port_must_match() {
        let r = redirector();
        let now = Instant::now();
        let q1 = query("10.0.0.2:50001", "10.0.0.1:53", 1);
        let q2 = query("10.0.0.2:50002", "8.8.8.8:53", 2);
        r.redirect_query(&q1, now).unwrap();
        r.redirect_query(&q2, now).unwrap();
        // Wrong txid / wrong port: untouched.
        assert!(
            r.restore_reply(&reply(UP4, "10.0.0.2:50001", 2), now)
                .is_none()
        );
        assert!(
            r.restore_reply(&reply(UP4, "10.0.0.2:50003", 1), now)
                .is_none()
        );
        // Each reply is mapped back to its own original server.
        let a = r
            .restore_reply(&reply(UP4, "10.0.0.2:50002", 2), now)
            .unwrap();
        assert_eq!(a.src(), "8.8.8.8:53".parse().unwrap());
        let b = r
            .restore_reply(&reply(UP4, "10.0.0.2:50001", 1), now)
            .unwrap();
        assert_eq!(b.src(), "10.0.0.1:53".parse().unwrap());
    }

    #[test]
    fn unknown_and_foreign_replies_untouched() {
        let r = redirector();
        let now = Instant::now();
        // Nothing redirected yet.
        assert!(
            r.restore_reply(&reply(UP4, "10.0.0.2:50001", 1), now)
                .is_none()
        );
        r.redirect_query(&query("10.0.0.2:50001", "10.0.0.1:53", 1), now)
            .unwrap();
        // Same key but not from the upstream.
        let foreign = reply("10.0.0.1:53", "10.0.0.2:50001", 1);
        assert!(!r.is_upstream_reply(&foreign));
        assert!(r.restore_reply(&foreign, now).is_none());
        // From the upstream's address but another port.
        assert!(
            r.restore_reply(&reply("77.88.8.8:53", "10.0.0.2:50001", 1), now)
                .is_none()
        );
        // A query (QR clear) from the upstream is not a reply.
        assert!(
            r.restore_reply(&query(UP4, "10.0.0.2:50001", 1), now)
                .is_none()
        );
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn non_queries_are_not_redirected() {
        let r = redirector();
        let now = Instant::now();
        assert!(
            r.redirect_query(&reply("10.0.0.2:50001", "10.0.0.1:53", 1), now)
                .is_none()
        );
        let short = UdpPacketBuilder::new(
            "10.0.0.2:50001".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
        )
        .payload(vec![0u8; 5])
        .build();
        assert!(r.redirect_query(&short, now).is_none());
        let tcp = fastdpi_packet::TcpPacketBuilder::new(
            "10.0.0.2:50001".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
        )
        .payload(build_query(1, "a.example", 1))
        .build();
        assert!(r.redirect_query(&tcp, now).is_none());
        // Already addressed to the upstream.
        assert!(
            r.redirect_query(&query("10.0.0.2:50001", UP4, 1), now)
                .is_none()
        );
        assert!(r.is_empty());
    }

    #[test]
    fn family_without_upstream_passes() {
        let r = DnsRedirector::new(UP4.parse().unwrap(), None, DEFAULT_TTL);
        let now = Instant::now();
        let q = query("[2001:db8::10]:40000", "[2001:db8::1]:53", 7);
        assert!(r.redirect_query(&q, now).is_none());
        assert!(
            r.redirect_query(&query("10.0.0.2:1", "10.0.0.1:53", 1), now)
                .is_some()
        );
    }

    #[test]
    fn expiry() {
        let r = redirector();
        let t0 = Instant::now();
        r.redirect_query(&query("10.0.0.2:50001", "10.0.0.1:53", 1), t0)
            .unwrap();
        r.redirect_query(&query("10.0.0.2:50002", "10.0.0.1:53", 2), t0)
            .unwrap();
        // A late reply is not restored (and its entry is dropped).
        let late = t0 + DEFAULT_TTL + Duration::from_millis(1);
        assert!(
            r.restore_reply(&reply(UP4, "10.0.0.2:50001", 1), late)
                .is_none()
        );
        assert_eq!(r.len(), 1);
        r.expire(t0 + DEFAULT_TTL);
        assert_eq!(r.len(), 1, "entry exactly at the TTL is still live");
        r.expire(late);
        assert!(r.is_empty());
    }

    #[test]
    fn retried_query_overwrites() {
        let r = redirector();
        let now = Instant::now();
        r.redirect_query(&query("10.0.0.2:50001", "10.0.0.1:53", 1), now)
            .unwrap();
        r.redirect_query(&query("10.0.0.2:50001", "10.0.0.9:53", 1), now)
            .unwrap();
        assert_eq!(r.len(), 1);
        let back = r
            .restore_reply(&reply(UP4, "10.0.0.2:50001", 1), now)
            .unwrap();
        assert_eq!(back.src(), "10.0.0.9:53".parse().unwrap());
    }

    #[test]
    fn mapped_upstream_is_ipv4() {
        let r = DnsRedirector::new(
            "[::ffff:77.88.8.8]:1253".parse().unwrap(),
            None,
            DEFAULT_TTL,
        );
        assert_eq!(r.upstream(), UP4.parse().unwrap());
        let out = r
            .redirect_query(&query("10.0.0.2:50001", "10.0.0.1:53", 1), Instant::now())
            .unwrap();
        assert_eq!(out.dst(), UP4.parse().unwrap());
    }

    #[test]
    fn table_is_bounded() {
        let r = redirector();
        let now = Instant::now();
        let mut n = 0usize;
        'outer: for port in 1..=u16::MAX {
            for txid in 0..2u16 {
                if n == MAX_PENDING {
                    break 'outer;
                }
                let q = query(&format!("10.0.0.2:{port}"), "10.0.0.1:53", txid);
                assert!(r.redirect_query(&q, now).is_some());
                n += 1;
            }
        }
        assert_eq!(r.len(), MAX_PENDING);
        // Full of live entries: a new query is left alone.
        let extra = query("10.0.0.3:1", "10.0.0.1:53", 9);
        assert!(r.redirect_query(&extra, now).is_none());
        // Once they expire there is room again.
        let later = now + DEFAULT_TTL + Duration::from_secs(1);
        assert!(r.redirect_query(&extra, later).is_some());
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn from_config() {
        let mut cfg = DnsConfig::default();
        assert!(DnsRedirector::from_config(&cfg).is_none());
        cfg.mode = DnsMode::Redirect;
        let r = DnsRedirector::from_config(&cfg).unwrap();
        assert_eq!(r.upstream(), cfg.upstream);
        assert_eq!(r.upstream_v6(), None);
    }
}
