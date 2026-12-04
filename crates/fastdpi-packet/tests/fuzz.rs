//! Panic-freedom on hostile input. These loops are cheap enough to run on
//! every `cargo test`; they are not a substitute for coverage-guided fuzzing
//! but catch every unchecked index the parser could grow.

mod common;

use common::*;
use fastdpi_packet::{Packet, SplitMix64, parse};

fn exercise(packet: &mut Packet) {
    let info = *packet.info();
    let _ = packet.verify_checksums();
    let _ = packet.with_payload(b"0123456789");
    let _ = packet.tcp_segment(0, 1);
    let _ = packet.tcp_segment(1, info.payload_len);
    for offset in [8, 16, 64] {
        let _ = packet.ip_fragment(offset);
    }
    packet.set_ttl(1);
    packet.set_ip_id(7);
    packet.set_tcp_seq(1);
    packet.set_tcp_flags(fastdpi_packet::TcpFlags(0xff));
    let _ = packet.add_tcp_md5_option();
    packet.recompute_checksums();
    packet.corrupt_transport_checksum();
    assert_eq!(&parse(packet.as_bytes()).unwrap(), packet.info(), "info must describe the buffer");
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = SplitMix64::new(0x5eed);
    let mut buf = [0u8; 128];
    for i in 0..200_000 {
        let len = (rng.next_u64() % 128) as usize;
        rng.fill(&mut buf[..len]);
        // Bias the first byte toward valid versions so the deeper code runs.
        if len > 0 && i % 2 == 0 {
            buf[0] = if i % 4 == 0 { 0x45 } else { 0x60 };
        }
        if let Ok(mut p) = Packet::from_slice(&buf[..len]) {
            exercise(&mut p);
        }
    }
}

#[test]
fn mutated_valid_packets_never_panic() {
    let seeds = [tcp4(&pattern(120)), tcp6(&pattern(120)), udp4(&pattern(60)), udp6(&pattern(60))];
    let mut rng = SplitMix64::new(42);
    for seed in &seeds {
        let original = seed.as_bytes().to_vec();
        for _ in 0..20_000 {
            let mut bytes = original.clone();
            // Flip a few bytes, concentrated in the headers.
            for _ in 0..1 + rng.next_u64() % 4 {
                let at = (rng.next_u64() % 64) as usize % bytes.len();
                bytes[at] = rng.next_u64() as u8;
            }
            let cut = (rng.next_u64() as usize) % (bytes.len() + 1);
            for candidate in [&bytes[..], &bytes[..cut]] {
                if let Ok(mut p) = Packet::from_slice(candidate) {
                    exercise(&mut p);
                }
            }
        }
    }
}

#[test]
fn every_truncation_of_a_valid_packet_is_rejected_cleanly() {
    for packet in [tcp4(&pattern(40)), tcp6(&pattern(40)), udp4(&pattern(40)), udp6(&pattern(40))] {
        let bytes = packet.as_bytes();
        for len in 0..bytes.len() {
            assert!(parse(&bytes[..len]).is_err(), "len {len}");
        }
    }
}
