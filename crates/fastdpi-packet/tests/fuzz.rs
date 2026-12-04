//! Fuzz-style robustness tests: random and mutated input must never panic,
//! and every packet that parses must survive every operation with its
//! invariants and checksums intact.

mod common;

use common::*;
use fastdpi_packet::{IpVersion, Packet, SplitMix64, TcpFlags, TcpPacketBuilder, Transport, parse};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const ITERATIONS: usize = 20_000;

fn below(rng: &mut SplitMix64, n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (rng.next_u64() % n as u64) as usize
    }
}

fn random_bytes(rng: &mut SplitMix64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rng.fill(&mut v);
    v
}

fn random_addr(rng: &mut SplitMix64, version: IpVersion) -> SocketAddr {
    let ip = match version {
        IpVersion::V4 => IpAddr::V4(Ipv4Addr::from(rng.next_u64() as u32)),
        IpVersion::V6 => IpAddr::V6(Ipv6Addr::from(
            (u128::from(rng.next_u64()) << 64) | u128::from(rng.next_u64()),
        )),
    };
    SocketAddr::new(ip, rng.next_u64() as u16)
}

fn check(p: &Packet) {
    assert_consistent(p);
    assert!(
        p.verify_checksums(),
        "checksums invalid after mutation: {p:?}"
    );
}

/// What the fuzz inputs reached, to make sure the deep paths are covered.
#[derive(Debug, Default)]
struct Coverage {
    parsed: usize,
    tcp: usize,
    udp: usize,
    fragments: usize,
    segmented: usize,
    ip_fragmented: usize,
    md5: usize,
}

/// Runs every public operation on `bytes`; panics only on a real bug.
fn exercise(bytes: &[u8], rng: &mut SplitMix64, cov: &mut Coverage) {
    let Ok(info) = parse(bytes) else {
        assert!(Packet::from_slice(bytes).is_err());
        return;
    };
    assert_invariants(&info, bytes.len());
    cov.parsed += 1;
    cov.tcp += usize::from(info.is_tcp());
    cov.udp += usize::from(info.is_udp());
    cov.fragments += usize::from(info.is_fragment);
    let p = Packet::from_slice(bytes).expect("Packet::parse agrees with parse");
    assert_eq!(p.info(), &info);
    assert_eq!(p.len(), info.total_len);
    let _ = p.payload();
    let _ = p.flow(rng.next_u64() & 1 == 0).to_string();
    let _ = p.verify_checksums();
    let _ = format!("{p:?}");

    let mut base = p.clone();
    base.recompute_checksums();
    check(&base);

    // Constructors.
    let new_len = below(rng, 80);
    let new_payload = random_bytes(rng, new_len);
    check(&base.with_payload(&new_payload));

    let len = info.payload_len;
    let start = below(rng, len + 2);
    let end = start + below(rng, len + 2 - start.min(len + 1));
    match base.tcp_segment(start, end) {
        Ok(seg) => {
            cov.segmented += 1;
            assert!(info.is_tcp() && !info.is_fragment && start < end && end <= len);
            check(&seg);
            assert_eq!(seg.payload(), &base.payload()[start..end]);
        }
        Err(_) => assert!(!info.is_tcp() || info.is_fragment || start >= end || end > len),
    }

    let ip_payload = info.total_len
        - if info.version == IpVersion::V4 {
            info.ip_header_len
        } else {
            40
        };
    if let Ok(frags) = base.ip_fragment(below(rng, ip_payload + 16)) {
        cov.ip_fragmented += 1;
        assert!(!info.is_fragment);
        for f in &frags {
            assert!(f.info().is_fragment);
            check(f);
        }
        match info.version {
            IpVersion::V4 => {
                let whole = reassemble_v4(&frags);
                let ihl = info.ip_header_len;
                assert_eq!(&whole[ihl..], &base.as_bytes()[ihl..]);
            }
            IpVersion::V6 => assert_eq!(reassemble_v6(&frags), base.as_bytes()),
        }
    }

    // In-place mutators, applied cumulatively.
    let mut m = base.clone();
    m.set_ttl(rng.next_u64() as u8);
    check(&m);
    m.set_ip_id(rng.next_u64() as u16);
    check(&m);
    m.set_tcp_seq(rng.next_u64() as u32);
    check(&m);
    m.set_tcp_ack(rng.next_u64() as u32);
    check(&m);
    m.set_tcp_flags(TcpFlags(rng.next_u64() as u8));
    check(&m);
    m.set_tcp_window(rng.next_u64() as u16);
    check(&m);
    m.set_src(random_addr(rng, info.version))
        .expect("matching family");
    check(&m);
    m.set_dst(random_addr(rng, info.version))
        .expect("matching family");
    check(&m);
    let other = match info.version {
        IpVersion::V4 => IpVersion::V6,
        IpVersion::V6 => IpVersion::V4,
    };
    assert!(m.set_src(random_addr(rng, other)).is_err());
    let before_md5 = m.clone();
    match m.add_tcp_md5_option() {
        Ok(()) => {
            cov.md5 += 1;
            assert_eq!(m.len(), before_md5.len() + 20);
            assert_eq!(m.payload(), before_md5.payload());
        }
        Err(_) => assert_eq!(m, before_md5),
    }
    check(&m);
    for b in m.payload_mut() {
        *b ^= 0xA5;
    }
    m.recompute_checksums();
    check(&m);
    m.corrupt_transport_checksum();
    assert_consistent(&m);
    let has_checksum = !m.info().is_fragment && !matches!(m.info().transport, Transport::Other(_));
    assert_eq!(m.verify_checksums(), !has_checksum);
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = SplitMix64::new(0x5EED_0001);
    let mut cov = Coverage::default();
    for _ in 0..ITERATIONS {
        let len = below(&mut rng, 120);
        let mut b = random_bytes(&mut rng, len);
        exercise(&b, &mut rng, &mut cov);

        // Steer half of the inputs past the version / length checks.
        if b.is_empty() {
            continue;
        }
        let v6 = rng.next_u64() & 1 == 1;
        let transport_at = if v6 && b.len() >= 40 {
            b[0] = 0x60 | (b[0] & 0x0F);
            let pl = (b.len() - 40) as u16;
            b[4..6].copy_from_slice(&pl.to_be_bytes());
            const NEXT: [u8; 9] = [0, 6, 17, 43, 44, 51, 60, 59, 1];
            b[6] = NEXT[below(&mut rng, NEXT.len())];
            Some((40, b[6]))
        } else if b.len() >= 20 {
            let ihl = 5 + below(&mut rng, (b.len() / 4).min(15) - 4);
            b[0] = 0x40 | ihl as u8;
            let total = b.len() as u16;
            b[2..4].copy_from_slice(&total.to_be_bytes());
            if rng.next_u64() & 1 == 0 {
                // Not a fragment (DF only).
                b[6] = 0x40;
                b[7] = 0;
            }
            b[9] = if rng.next_u64() & 1 == 0 { 6 } else { 17 };
            Some((ihl * 4, b[9]))
        } else {
            None
        };
        // Make the transport length fields plausible most of the time.
        if let Some((t, proto)) = transport_at {
            if rng.next_u64() % 4 != 0 {
                if proto == 17 && b.len() >= t + 8 {
                    let ul = (b.len() - t) as u16;
                    b[t + 4..t + 6].copy_from_slice(&ul.to_be_bytes());
                } else if proto == 6 && b.len() >= t + 20 {
                    let max_words = ((b.len() - t) / 4).min(15);
                    b[t + 12] = ((5 + below(&mut rng, max_words - 4)) as u8) << 4;
                }
            }
        }
        exercise(&b, &mut rng, &mut cov);
    }
    eprintln!("random inputs: {cov:?}");
    assert!(cov.parsed > ITERATIONS / 4, "{cov:?}");
    assert!(
        cov.tcp > ITERATIONS / 50 && cov.udp > ITERATIONS / 50,
        "{cov:?}"
    );
    assert!(
        cov.fragments > ITERATIONS / 50 && cov.ip_fragmented > ITERATIONS / 50,
        "{cov:?}"
    );
    assert!(
        cov.segmented > ITERATIONS / 100 && cov.md5 > ITERATIONS / 100,
        "{cov:?}"
    );
}

fn corpus() -> Vec<Packet> {
    let mut c = samples(0);
    c.extend(samples(1));
    c.extend(samples(77));
    c.push(
        TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
            .options(vec![2, 4, 5, 0xb4, 1, 3, 3, 8, 0])
            .payload(payload(40))
            .build(),
    );
    c.push(with_v6_ext(
        &tcp(true, 30),
        &[(0, 8), (60, 16), (43, 8), (51, 12)],
    ));
    c.push(with_v6_ext(&udp(true, 30), &[(60, 8)]));
    for p in [tcp(false, 64), udp(false, 64), tcp(true, 64), udp(true, 64)] {
        let [a, b] = p.ip_fragment(24).unwrap();
        c.push(a);
        c.push(b);
    }
    c
}

#[test]
fn mutated_packets_never_panic() {
    let corpus = corpus();
    let mut rng = SplitMix64::new(0x5EED_0002);
    let mut cov = Coverage::default();
    for _ in 0..ITERATIONS {
        let mut b = corpus[below(&mut rng, corpus.len())].as_bytes().to_vec();
        for _ in 0..1 + below(&mut rng, 4) {
            let i = below(&mut rng, b.len());
            b[i] = match rng.next_u64() % 4 {
                0 => rng.next_u64() as u8,
                1 => b[i] ^ (1 << below(&mut rng, 8)),
                2 => 0,
                _ => 0xFF,
            };
        }
        match rng.next_u64() % 4 {
            0 => b.truncate(below(&mut rng, b.len() + 1)),
            1 => {
                let extra_len = below(&mut rng, 16);
                let extra = random_bytes(&mut rng, extra_len);
                b.extend_from_slice(&extra);
            }
            _ => {}
        }
        exercise(&b, &mut rng, &mut cov);
    }
    eprintln!("mutated inputs: {cov:?}");
    assert!(cov.parsed > ITERATIONS / 3, "{cov:?}");
    assert!(
        cov.tcp > ITERATIONS / 10 && cov.udp > ITERATIONS / 10,
        "{cov:?}"
    );
    assert!(
        cov.fragments > ITERATIONS / 10 && cov.ip_fragmented > ITERATIONS / 10,
        "{cov:?}"
    );
    assert!(
        cov.segmented > ITERATIONS / 20 && cov.md5 > ITERATIONS / 20,
        "{cov:?}"
    );
}

#[test]
fn every_truncation_of_valid_packets_is_handled() {
    let mut rng = SplitMix64::new(3);
    let mut cov = Coverage::default();
    for p in corpus() {
        let b = p.as_bytes();
        for cut in 0..=b.len() {
            exercise(&b[..cut], &mut rng, &mut cov);
        }
        assert!(parse(b).is_ok());
    }
    eprintln!("truncations: {cov:?}");
}
