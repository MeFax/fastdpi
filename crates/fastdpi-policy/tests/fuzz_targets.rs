//! The cargo-fuzz targets of `fuzz/`, on the stable toolchain.
//!
//! Each target function runs over its seed corpus (`fuzz/corpus/<target>/`)
//! and a few thousand deterministic mutations of every seed (bit flips,
//! interesting bytes, length-field tweaks, truncations, splices; seeded
//! RNG). That is no substitute for coverage-guided fuzzing (`cargo +nightly
//! fuzz run <target>`, see `fuzz/`), but it runs on every `cargo test`, keeps
//! the targets building and checks their invariants on stable.
//!
//! Hosted here because this crate already depends on every crate the
//! targets cover; the runtime targets (`fuzz/src/runtime.rs`) need the
//! engine and the command, and are replayed by
//! `crates/fastdpi/tests/fuzz_targets.rs` with the same harness
//! (`fuzz/src/replay.rs`). A failing input is saved under the test target
//! directory (`fuzz-failures/`) and the panic names the file.
//!
//! * `FASTDPI_FUZZ_SCALE=20 cargo test -p fastdpi-policy --test fuzz_targets`
//!   runs twenty times as many mutations.
//! * `cargo test -p fastdpi-policy --test fuzz_targets -- --ignored
//!   write_seed_corpus` rewrites the seed corpus from the test fixtures.

#[path = "../../../fuzz/src/mutate.rs"]
mod mutate;
#[path = "../../../fuzz/src/replay.rs"]
mod replay;
#[path = "../../../fuzz/src/targets.rs"]
mod targets;

use arbitrary::{Arbitrary, Unstructured};
use replay::Replay;
use std::path::Path;
use targets::{Cuts, HopOp, QuicLayout, Shape, quic_seal};

/// Mutations per seed, before `FASTDPI_FUZZ_SCALE`.
macro_rules! replay_tests {
    ($($name:ident: $rounds:expr,)*) => {
        const REPLAYED: &[&str] = &[$(stringify!($name)),*];
        $(
            #[test]
            fn $name() {
                host().replay(stringify!($name), targets::$name, $rounds);
                targets::remove_scratch_dir(stringify!($name));
            }
        )*
    };
}

replay_tests! {
    packet: 3000,
    tls_client_hello: 3000,
    tls_server_hello: 3000,
    tls_reassembly: 2000,
    quic_initial: 2000,
    quic_crypto: 2000,
    http: 3000,
    dns: 3000,
    strategy: 2000,
    profile: 1500,
    hostlist: 2000,
    learned_state: 200,
    hop_cache: 300,
}

fn host() -> Replay {
    Replay {
        fuzz_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz"),
        failures: Path::new(env!("CARGO_TARGET_TMPDIR")).join("fuzz-failures"),
    }
}

#[test]
fn every_target_is_wired_up() {
    let mut names: Vec<&str> = targets::ALL.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    let mut replayed = REPLAYED.to_vec();
    replayed.sort_unstable();
    assert_eq!(replayed, names, "a target is not replayed here");
    host().check_wiring("targets", &names);
}

#[test]
fn seed_headers_decode_as_written() {
    let shape = Shape {
        ipv6: true,
        udp: false,
        port_choice: 3,
        port: 8443,
        seq: 0x0102_0304,
        ttl: 64,
        flags: 0x18,
        timestamp: true,
        hops: 9,
        fallback_ttl: 5,
        seed: 0x1122_3344_5566_7788,
        data_packet: 2,
        rel_seq: 300,
    };
    assert_eq!(Shape::arbitrary(&mut Unstructured::new(&shape.to_bytes())).unwrap(), shape);
    let layout = QuicLayout {
        v2: true,
        pn_len: 3,
        pn: 0x0a0b,
        dcid_len: 8,
        scid_len: 20,
        token_len: 5,
        datagrams: 1,
        pad_to: 1162,
    };
    assert_eq!(QuicLayout::arbitrary(&mut Unstructured::new(&layout.to_bytes())).unwrap(), layout);
    let cuts = Cuts { cuts: [1, 1460, 0xfffe], split_at: 300 };
    assert_eq!(Cuts::arbitrary(&mut Unstructured::new(&cuts.to_bytes())).unwrap(), cuts);
    let op = HopOp { kind: 0x1a, seq: 0x0102_0304, ack: 0x0506_0708, ttl: 111, arg: 4000 };
    assert_eq!(HopOp::arbitrary(&mut Unstructured::new(&op.to_bytes())).unwrap(), op);
}

/// `quic_crypto` builds its Initials with `quic_seal`, so it has to agree
/// with the RFCs, not just with `fastdpi-proto`.
#[test]
fn quic_seal_reproduces_the_rfc_vectors() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    for (version, frame, protected) in [
        (fastdpi_proto::quic::QUIC_V1, fixtures::RFC9001_CRYPTO_FRAME, fixtures::RFC9001_INITIAL),
        (fastdpi_proto::quic::QUIC_V2, fixtures::RFC9369_CRYPTO_FRAME, fixtures::RFC9369_INITIAL),
    ] {
        let mut frames = frame.to_vec();
        frames.resize(1162, 0);
        let initial =
            quic_seal::Initial { version, dcid: &dcid, scid: &[], token: &[], pn: 2, pn_len: 4, frames: &frames };
        assert_eq!(quic_seal::seal(&initial), protected, "version {version:#x}");
        let (opened, plaintext) = quic_seal::open(protected).expect("the RFC packet opens");
        assert_eq!((opened.version, opened.dcid, opened.pn, opened.pn_len), (version, &dcid[..], 2, 4));
        assert_eq!(plaintext, frames);
    }
}

/// Rewrites `fuzz/corpus/` from the test fixtures (real browser captures,
/// RFC vectors, built-in profiles and lists). Ignored: run it after
/// changing the fixtures or the input formats, then commit the result.
#[test]
#[ignore = "rewrites fuzz/corpus; run by hand"]
fn write_seed_corpus() {
    for (name, _) in targets::ALL {
        host().write_corpus(name, seeds::of(name));
    }
}

mod fixtures {
    macro_rules! data {
        ($path:literal) => {
            include_bytes!(concat!("../../fastdpi-proto/tests/data/", $path)).as_slice()
        };
    }

    pub const RFC8448_CLIENT_HELLO: &[u8] = data!("rfc/rfc8448_client_hello_record.bin");
    pub const RFC8448_SERVER_HELLO: &[u8] = data!("rfc/rfc8448_server_hello_record.bin");
    pub const RFC9001_INITIAL: &[u8] = data!("rfc/rfc9001_a2_client_initial_protected.bin");
    pub const RFC9001_CRYPTO_FRAME: &[u8] = data!("rfc/rfc9001_a2_client_initial_crypto_frame.bin");
    pub const RFC9369_INITIAL: &[u8] = data!("rfc/rfc9369_a2_client_initial_protected.bin");
    pub const RFC9369_CRYPTO_FRAME: &[u8] = data!("rfc/rfc9369_a2_client_initial_crypto_frame.bin");
    pub const TLS_CHROME_DISCORD: &[u8] = data!("captures/tls_chrome_discord_com.bin");
    pub const TLS_EDGE_YOUTUBE: &[u8] = data!("captures/tls_edge_www_youtube_com.bin");
    pub const TLS_SCHANNEL_GOOGLE: &[u8] = data!("captures/tls_schannel_www_google_com.bin");
    pub const TLS_OPENSSL_IANA: &[u8] = data!("captures/tls_openssl_iana_org.bin");
    pub const QUIC_SYNTH_LONG_CIDS: &[u8] = data!("captures/quic_synthetic_long_cids.bin");
    pub const QUIC_SYNTH_COALESCED: &[u8] = data!("captures/quic_synthetic_coalesced.bin");
    pub const QUIC_CHROME_GOOGLE_1: &[u8] = data!("captures/quic_chrome_www_google_com_1.bin");
    pub const QUIC_CHROME_GOOGLE_2: &[u8] = data!("captures/quic_chrome_www_google_com_2.bin");
    pub const QUIC_EDGE_DISCORD_1: &[u8] = data!("captures/quic_edge_discord_com_1.bin");
    pub const QUIC_EDGE_DISCORD_2: &[u8] = data!("captures/quic_edge_discord_com_2.bin");
    pub const QUIC_SHORT_HEADER: &[u8] = data!("captures/quic_short_header.bin");
    pub const HTTP_CURL_IANA: &[u8] = data!("captures/http_curl_www_iana_org.bin");
    pub const STUN: &[u8] = data!("captures/stun_binding_request.bin");
    pub const DISCORD_IP_DISCOVERY: &[u8] = data!("captures/discord_ip_discovery.bin");

    /// Every TLS ClientHello record, by seed file name.
    pub const TLS_HELLOS: [(&str, &[u8]); 5] = [
        ("rfc8448", RFC8448_CLIENT_HELLO),
        ("chrome_discord_com", TLS_CHROME_DISCORD),
        ("edge_www_youtube_com", TLS_EDGE_YOUTUBE),
        ("schannel_www_google_com", TLS_SCHANNEL_GOOGLE),
        ("openssl_iana_org", TLS_OPENSSL_IANA),
    ];

    /// Every QUIC client Initial datagram, by seed file name.
    pub const QUIC_INITIALS: [(&str, &[u8]); 8] = [
        ("rfc9001", RFC9001_INITIAL),
        ("rfc9369", RFC9369_INITIAL),
        ("synthetic_long_cids", QUIC_SYNTH_LONG_CIDS),
        ("synthetic_coalesced", QUIC_SYNTH_COALESCED),
        ("chrome_www_google_com_1", QUIC_CHROME_GOOGLE_1),
        ("chrome_www_google_com_2", QUIC_CHROME_GOOGLE_2),
        ("edge_discord_com_1", QUIC_EDGE_DISCORD_1),
        ("edge_discord_com_2", QUIC_EDGE_DISCORD_2),
    ];
}

/// The seed corpus, built from the fixtures in each target's input format.
mod seeds {
    use super::fixtures::*;
    use super::targets::{Cuts, HopOp, QuicLayout, Shape, quic_seal};
    use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
    use fastdpi_proto::{dns, http, quic, tls};
    use std::net::SocketAddr;

    type Seeds = Vec<(String, Vec<u8>)>;

    pub fn of(target: &str) -> Seeds {
        match target {
            "packet" => packet(),
            "tls_client_hello" => tls_client_hello(),
            "tls_server_hello" => tls_server_hello(),
            "tls_reassembly" => tls_reassembly(),
            "quic_initial" => quic_initial(),
            "quic_crypto" => quic_crypto(),
            "http" => http(),
            "dns" => dns(),
            "strategy" => strategy(),
            "profile" => profile(),
            "hostlist" => hostlist(),
            "learned_state" => learned_state(),
            "hop_cache" => hop_cache(),
            other => panic!("no seeds for {other}"),
        }
    }

    fn seed(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> (String, Vec<u8>) {
        (format!("{}.bin", name.into()), bytes.into())
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn tcp(v6: bool, port: u16, payload: &[u8]) -> Packet {
        let (src, dst) = if v6 { ("[2001:db8::2]:50000", "[2001:db8::9]") } else { ("10.0.0.2:50000", "203.0.113.9") };
        TcpPacketBuilder::new(addr(src), addr(&format!("{dst}:{port}")))
            .seq(0x1000_0000)
            .ack(0x2000_0000)
            .flags(TcpFlags(TcpFlags::ACK | TcpFlags::PSH))
            .ttl(128)
            .payload(payload.to_vec())
            .build()
    }

    fn udp(v6: bool, port: u16, payload: &[u8]) -> Packet {
        let (src, dst) = if v6 { ("[2001:db8::2]:50000", "[2001:db8::9]") } else { ("10.0.0.2:50000", "203.0.113.9") };
        UdpPacketBuilder::new(addr(src), addr(&format!("{dst}:{port}"))).ttl(64).payload(payload.to_vec()).build()
    }

    fn packet() -> Seeds {
        let mut out = vec![
            seed("tcp4_tls_chrome_discord_com", tcp(false, 443, TLS_CHROME_DISCORD).into_bytes()),
            seed("tcp6_tls_schannel_www_google_com", tcp(true, 443, TLS_SCHANNEL_GOOGLE).into_bytes()),
            seed("tcp4_http_curl_www_iana_org", tcp(false, 80, HTTP_CURL_IANA).into_bytes()),
            seed("udp4_quic_chrome_www_google_com", udp(false, 443, QUIC_CHROME_GOOGLE_1).into_bytes()),
            seed("udp6_dns_query", udp(true, 53, &dns::build_query(7, "discord.com", dns::TYPE_AAAA)).into_bytes()),
            seed("udp4_stun", udp(false, 3478, STUN).into_bytes()),
        ];
        // NOP NOP Timestamp, as Linux and macOS clients send.
        let timestamped = TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
            .flags(TcpFlags(TcpFlags::ACK))
            .options(vec![1, 1, 8, 10, 0, 0, 0x10, 0, 0, 0, 0, 7])
            .payload(b"\x16\x03\x01".to_vec())
            .build();
        out.push(seed("tcp4_timestamp_option", timestamped.into_bytes()));
        let syn = TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
            .flags(TcpFlags(TcpFlags::SYN))
            .options(vec![2, 4, 5, 0xb4, 1, 3, 3, 8, 4, 2, 0, 0])
            .build();
        out.push(seed("tcp4_syn", syn.into_bytes()));
        // IPv4 header options (two NOPs and an End of Options list).
        let mut options = tcp(false, 443, b"hello").into_bytes();
        options.splice(20..20, [1, 1, 1, 0]);
        options[0] = 0x46;
        let total = (options.len() as u16).to_be_bytes();
        options[2..4].copy_from_slice(&total);
        let fixed = Packet::from_slice(&options).map(|mut p| {
            p.recompute_checksums();
            p.into_bytes()
        });
        out.push(seed("ip4_options", fixed.unwrap_or(options)));
        // IPv6 hop-by-hop header (PadN) in front of UDP.
        let mut hop = udp(true, 53, &dns::build_query(9, "example.org", dns::TYPE_A)).into_bytes();
        let payload_len = u16::from_be_bytes([hop[4], hop[5]]) + 8;
        hop[4..6].copy_from_slice(&payload_len.to_be_bytes());
        hop[6] = 0;
        hop.splice(40..40, [17, 0, 1, 4, 0, 0, 0, 0]);
        out.push(seed("ip6_hop_by_hop", hop));
        // IPv6 Destination Options (PadN) in front of TCP: fragmentable,
        // unlike hop-by-hop options.
        let mut dest = tcp(true, 443, TLS_CHROME_DISCORD).into_bytes();
        let payload_len = u16::from_be_bytes([dest[4], dest[5]]) + 8;
        dest[4..6].copy_from_slice(&payload_len.to_be_bytes());
        dest[6] = 60;
        dest.splice(40..40, [6, 0, 1, 4, 0, 0, 0, 0]);
        out.push(seed("ip6_destination_options", dest));
        for (v6, name) in [(false, "ip4"), (true, "ip6")] {
            let frags = tcp(v6, 443, TLS_OPENSSL_IANA).ip_fragment(64).expect("fragments");
            for (i, frag) in frags.into_iter().enumerate() {
                out.push(seed(format!("{name}_fragment_{i}"), frag.into_bytes()));
            }
        }
        out
    }

    fn tls_client_hello() -> Seeds {
        let mut out: Seeds = TLS_HELLOS.iter().map(|(name, bytes)| seed(*name, *bytes)).collect();
        let built = tls::build_client_hello(&tls::FakeClientHelloOptions::default());
        out.push(seed("built_www_google_com", built));
        out.push(seed("openssl_iana_org_two_records", tls::split_record(TLS_OPENSSL_IANA, 150).unwrap()));
        // A record boundary inside the server name ("iana|.org").
        out.push(seed("openssl_iana_org_split_in_sni", tls::split_record(TLS_OPENSSL_IANA, 160).unwrap()));
        // A hello followed by the ChangeCipherSpec a TLS 1.3 client sends
        // in middlebox compatibility mode.
        let mut with_ccs = TLS_SCHANNEL_GOOGLE.to_vec();
        with_ccs.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        out.push(seed("schannel_www_google_com_ccs", with_ccs));
        out
    }

    fn tls_server_hello() -> Seeds {
        let mut hrr = RFC8448_SERVER_HELLO.to_vec();
        // The HelloRetryRequest random (RFC 8446 §4.1.3).
        let random = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2,
            0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
        ];
        hrr[11..43].copy_from_slice(&random);
        let mut out = vec![seed("rfc8448", RFC8448_SERVER_HELLO), seed("rfc8448_hello_retry_request", hrr)];
        let config = super::rustls_server();
        for (name, hello) in [("rustls_to_chrome", TLS_CHROME_DISCORD), ("rustls_to_openssl", TLS_OPENSSL_IANA)] {
            out.push(seed(name, super::rustls_answer(&config, hello)));
        }
        out
    }

    fn tls_reassembly() -> Seeds {
        let mut out = Seeds::new();
        for (name, hello) in TLS_HELLOS {
            let info = tls::parse_client_hello(hello).unwrap();
            let sni = info.sni.as_ref().map_or(40, |s| s.offset + s.len / 2) as u16;
            let cuts = Cuts { cuts: [1460, sni, 6], split_at: sni.saturating_sub(6) };
            out.push(seed(name, [cuts.to_bytes(), hello.to_vec()].concat()));
        }
        out
    }

    /// `quic_initial` input: the datagram count, then length-prefixed datagrams.
    fn framed(datagrams: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![(datagrams.len() - 1) as u8];
        for (i, d) in datagrams.iter().enumerate() {
            if i + 1 < datagrams.len() {
                out.extend_from_slice(&(d.len() as u16).to_le_bytes());
            }
            out.extend_from_slice(d);
        }
        out
    }

    fn quic_initial() -> Seeds {
        let mut out: Seeds = QUIC_INITIALS.iter().map(|(name, d)| seed(*name, framed(&[d]))).collect();
        out.push(seed("chrome_www_google_com_both", framed(&[QUIC_CHROME_GOOGLE_1, QUIC_CHROME_GOOGLE_2])));
        out.push(seed("edge_discord_com_both", framed(&[QUIC_EDGE_DISCORD_1, QUIC_EDGE_DISCORD_2])));
        out.push(seed("edge_discord_com_reversed", framed(&[QUIC_EDGE_DISCORD_2, QUIC_EDGE_DISCORD_1])));
        out.push(seed("short_header", framed(&[QUIC_SHORT_HEADER])));
        out.push(seed(
            "built_v2",
            framed(&[&quic::build_initial(&quic::FakeInitialOptions {
                version: quic::QUIC_V2,
                ..quic::FakeInitialOptions::default()
            })]),
        ));
        out.push(seed("fake_initial", framed(&[&quic::build_fake_initial(1200, 3)])));
        out
    }

    /// `quic_crypto` input for the decrypted first packets of `datagrams`
    /// (one connection).
    fn opened(datagrams: &[&[u8]]) -> Vec<u8> {
        let packets: Vec<_> = datagrams.iter().map(|d| quic_seal::open(d).expect("a client Initial opens")).collect();
        let (first, _) = &packets[0];
        let layout = QuicLayout {
            v2: first.version == quic::QUIC_V2,
            pn_len: first.pn_len as u8 - 1,
            pn: first.pn,
            dcid_len: first.dcid.len() as u8,
            scid_len: first.scid.len() as u8,
            token_len: first.token.len() as u8,
            datagrams: (datagrams.len() - 1) as u8,
            pad_to: 0,
        };
        let mut out = [layout.to_bytes(), first.dcid.to_vec(), first.scid.to_vec(), first.token.to_vec()].concat();
        for (i, (_, plaintext)) in packets.iter().enumerate() {
            if i + 1 < packets.len() {
                out.extend_from_slice(&(plaintext.len() as u16).to_le_bytes());
            }
            out.extend_from_slice(plaintext);
        }
        out
    }

    fn quic_crypto() -> Seeds {
        let mut out: Seeds = QUIC_INITIALS.iter().map(|(name, d)| seed(*name, opened(&[d]))).collect();
        out.push(seed("chrome_www_google_com_both", opened(&[QUIC_CHROME_GOOGLE_1, QUIC_CHROME_GOOGLE_2])));
        out.push(seed("edge_discord_com_both", opened(&[QUIC_EDGE_DISCORD_1, QUIC_EDGE_DISCORD_2])));
        out
    }

    fn http() -> Seeds {
        vec![
            seed("curl_www_iana_org", HTTP_CURL_IANA),
            seed("built", http::build_request("blocked.example.org", "/index.html")),
            seed("host_with_port", &b"GET /a?b=c HTTP/1.1\r\nUser-Agent: x\r\nhost:  Example.COM:8080 \r\n\r\n"[..]),
            seed("post_with_body", &b"POST /form HTTP/1.1\r\nHost: example.org\r\nContent-Length: 3\r\n\r\na=b"[..]),
            seed("head_cut_before_host", &b"GET / HTTP/1.1\r\nAccept: */*\r\nHo"[..]),
            seed("absolute_form", &b"GET http://user@a.example:8080/x HTTP/1.1\r\nHost: b.example\r\n\r\n"[..]),
            seed(
                "response_302",
                &b"HTTP/1.1 302 Found\r\nLocation: http://blocked.example/\r\nConnection: close\r\n\r\n"[..],
            ),
        ]
    }

    fn dns() -> Seeds {
        let hex = |s: &str| -> Vec<u8> {
            let s: String = s.split_whitespace().collect();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        // www.example.com: CNAME, A and AAAA answers with compression, EDNS.
        let response = hex("1a2b 8180 0001 0003 0000 0001 03777777 076578616d706c65 03636f6d 00 0001 0001
             c00c 0005 0001 00000e10 0002 c010 c010 0001 0001 00000e10 0004 5db8d70e
             c010 001c 0001 00000e10 0010 26062800021fcb07682080daaf6b8b2c 00 0029 04d0 00000000 0000");
        // A compression pointer to itself.
        let looping = hex("0001 8180 0001 0001 0000 0000 c00c 0001 0001 c00c 0001 0001 00000001 0004 01020304");
        // A label with a dot and a byte outside printable ASCII.
        let escaped = hex("0002 0100 0001 0000 0000 0000 03 612e62 02 ff41 00 0001 0001");
        // A query of 300 questions, each name a pointer to the one before
        // it: question n is n jumps deep.
        let mut chain = hex("0003 0100 012c 0000 0000 0000 00 0001 0001");
        let mut last = 12;
        for _ in 1..300 {
            let here = chain.len();
            chain.extend_from_slice(&[0xC0 | (last >> 8) as u8, last as u8, 0, 1, 0, 1]);
            last = here;
        }
        vec![
            seed("query_a", dns::build_query(1, "discord.com", dns::TYPE_A)),
            seed("query_https", dns::build_query(2, "www.youtube.com", dns::TYPE_HTTPS)),
            seed("query_escaped", escaped),
            seed("response_cname_a_aaaa", response),
            seed("response_pointer_loop", looping),
            seed("query_pointer_chain", chain),
        ]
    }

    fn strategy() -> Seeds {
        // Every action, option and marker at least once.
        let texts = [
            "split(1)",
            "disorder(1, midsni)",
            "split(sniext+1, endsni-1) seqovl(681)",
            "disorder(midsld, -1, 9999)",
            "fake(ttl=auto) disorder(2)",
            "fake(ttl=auto:-1:3:20, fooling=ttl|badseq, repeat=3) split(sld, endsld)",
            "fake(fooling=badsum|md5sig, payload=random) fakedsplit(1, midsni, fooling=badseq)",
            "fake(fooling=datanoack, payload=zero) fakeddisorder(sni+1, fooling=ts|badseq, ttl=4)",
            "fake(fooling=badseq, payload=sni:www.google.com, tlsmod=rnd|rndsni|dupsid|padencap, tlsrec=sni+2) split(1)",
            "fake(fooling=badseq, payload=hex:160301000100) disorder(1) cutoff(d2)",
            "split(1) ipfrag(24) cutoff(s1000)",
            "hostcase hostmixcase hostspace split(host+1, midhost, endhost-1, method+2)",
            "fake(repeat=6)",
            "drop",
            "pass",
        ];
        let mut out: Seeds = texts
            .iter()
            .enumerate()
            .map(|(i, text)| {
                assert!(text.parse::<fastdpi_desync::Strategy>().is_ok(), "{text}");
                seed(format!("text_{i:02}"), text.as_bytes())
            })
            .collect();
        let shape = |ipv6, udp, port_choice, hops| Shape {
            ipv6,
            udp,
            port_choice,
            seq: 0x1000_0000,
            ttl: 128,
            flags: TcpFlags::ACK | TcpFlags::PSH,
            hops,
            fallback_ttl: 5,
            seed: 9,
            data_packet: 1,
            rel_seq: 1,
            ..Shape::default()
        };
        let with_packet =
            |text: &str, shape: Shape, payload: &[u8]| [text.as_bytes(), &[0], &shape.to_bytes(), payload].concat();
        out.push(seed(
            "packet_chrome_discord_com",
            with_packet(
                "fake(ttl=auto) fakeddisorder(1, midsld, fooling=badseq)",
                shape(false, false, 0, 12),
                TLS_CHROME_DISCORD,
            ),
        ));
        out.push(seed(
            "packet_edge_www_youtube_com_v6",
            with_packet("disorder(1, midsni) seqovl(5)", shape(true, false, 0, 0), TLS_EDGE_YOUTUBE),
        ));
        out.push(seed(
            "packet_http",
            with_packet("hostmixcase fake(fooling=badseq) split(host+1)", shape(false, false, 1, 7), HTTP_CURL_IANA),
        ));
        out.push(seed(
            "packet_quic",
            with_packet("fake(repeat=2, ttl=auto) ipfrag(8)", shape(false, true, 0, 9), QUIC_CHROME_GOOGLE_1),
        ));
        out.push(seed(
            "packet_discord_voice",
            with_packet("fake(repeat=6, ttl=auto)", shape(false, true, 3, 4), DISCORD_IP_DISCOVERY),
        ));
        out
    }

    fn profile() -> Seeds {
        let mut out: Seeds = fastdpi_config::builtin::profiles()
            .iter()
            .map(|(name, text)| seed(format!("builtin_{name}"), *text))
            .collect();
        let user = r#"
name = "mine"
description = "turkey with Discord voice and a DNS redirect"
extends = "turkey"

[scope]
mode = "apps"
apps = ["Discord.exe", "chrome.exe"]

exclude-apps = ["steam.exe"]

[targets]
lists = ["discord", "youtube"]
domains = ["example.org", "*.example.net"]
exclude = ["=static.example.org"]
ips = ["203.0.113.0/24", "2001:db8::/32", "198.51.100.10-198.51.100.20"]

[tls]
ports = "443,8443"
strategy = "fake(ttl=auto:-1:3:20, fooling=badseq) disorder(1, midsld)"
fallback = ["split(1) seqovl(681)", "fakedsplit(sni+1, fooling=md5sig)"]

[[rules]]
name = "game"
domains = ["game.example"]
ips = ["198.51.100.0/24"]
tls.strategy = "fake(fooling=badseq) disorder(1, midsld)"
quic.action = "block"

[[rules]]
lists = ["telegram"]

[rules.http]
strategy = "hostcase split(midsld)"

[voice]
enabled = true

[dns]
mode = "redirect"
upstream = "77.88.8.8:1253"
"#;
        let parsed = fastdpi_config::parse_profile(user, "seed").expect("the user profile seed parses");
        assert!(parsed.validate().is_ok(), "{:?}", parsed.validate());
        out.push(seed("user_extends_turkey", user));
        out.push(seed("extends_itself", "name = \"fuzz\"\nextends = \"fuzz\"\n"));
        out
    }

    fn hostlist() -> Seeds {
        let mut out: Seeds = ["discord", "youtube", "telegram", "tr-blocked"]
            .iter()
            .map(|name| seed(format!("builtin_{name}"), fastdpi_hostlist::builtin::get(name).unwrap().content))
            .collect();
        let edge_cases = "# comments, kinds and spellings\n\
             example.com\n.example.org  # leading dot\n*.cdn.example.net\n=exact.example.\nBÜCHER.de\n\
             xn--bcher-kva.ch\n; also a comment\nbad host\na..b\n_srv._tcp.example\n\
             https://user@Example.com:443/path?q#f\n[2001:db8::1]:443\n";
        out.push(seed("edge_cases", edge_cases));
        out.push(seed("utf8_bom", [&[0xEF, 0xBB, 0xBF][..], edge_cases.as_bytes()].concat()));
        let utf16: Vec<u8> =
            [0xFF, 0xFE].into_iter().chain(edge_cases.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        out.push(seed("utf16le_bom", utf16));
        out
    }

    fn learned_state() -> Seeds {
        use fastdpi_policy::{DecayState, LearnedEntry, LearnedStore, LearnedStrategy, RuleKind};
        let learned = |host: &str, level: usize, chain: RuleKind, text: &str| LearnedEntry {
            host: host.into(),
            level,
            auto_listed: level > 0,
            successes: 12,
            failures: 1,
            last_success: Some(1_764_300_000),
            last_failure: Some(1_764_200_000),
            updated: 1_764_300_000,
            strategy: Some(LearnedStrategy { chain, text: text.into() }),
        };
        let decay = DecayState {
            since: Some(1_764_250_000),
            streak: 4,
            proven: Some(2),
            proven_strategy: Some("fake(fooling=md5sig) split(1)".into()),
            was_listed: false,
            backoff: 1,
            restarts: 1,
        };
        // As fastdpi writes it: two profiles, TLS and plain-HTTP keys, keys
        // under a rule, strategies and decay state.
        let dir = std::env::temp_dir().join(format!("fastdpi-learned-seed-{}", std::process::id()));
        let path = dir.join("state").join("learned.json");
        let mut store = LearnedStore::load(&path, "universal").unwrap();
        store.upsert_with(learned("discord.com", 2, RuleKind::Tls, "fake(ttl=auto) disorder(2)"), decay.clone());
        store.upsert(learned("http:discord.com", 1, RuleKind::Http, "hostcase split(2)"));
        store.upsert(learned("gateway.discord.gg#discord", 1, RuleKind::Tls, "split(1) seqovl(681)"));
        store.upsert(learned("http:www.example.co.uk#rules[1]", 0, RuleKind::Http, "hostcase"));
        store.upsert(LearnedEntry {
            strategy: None,
            ..learned("rr1---sn-4g5e6nzl.googlevideo.com", 0, RuleKind::Tls, "")
        });
        store.switch_profile("turkey");
        store.upsert_with(learned("x.com", 3, RuleKind::Tls, "fakedsplit(sni+1, fooling=md5sig)"), decay);
        store.save().unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let mut out = vec![seed("written", written.clone())];
        out.push(seed("utf8_bom", [&[0xEF, 0xBB, 0xBF][..], written.as_bytes()].concat()));
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(written.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(written.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        out.push(seed("utf16le_bom", le));
        out.push(seed("utf16be_bom", be));
        out.push(seed("truncated", &written.as_bytes()[..written.len() / 2]));
        // Written before decay and strategies were kept.
        out.push(seed(
            "before_decay",
            r#"{ "version": 1, "profiles": { "default": {
    "discord.com": { "level": 2, "auto_listed": false, "successes": 3, "failures": 1,
                     "last_success": 1700000000, "updated": 1700000000 },
    "blocked.test": { "level": 0, "auto_listed": true, "updated": 1700000000 } } } }"#,
        ));
        // Written when TLS and HTTP shared one level per host.
        out.push(seed(
            "shared_protocols",
            r#"{ "version": 1, "profiles": { "default": {
    "a.com": { "level": 1, "auto_listed": true, "updated": 1,
               "strategy": { "chain": "http", "text": "hostcase split(2)" } },
    "http:a.com": { "level": 2, "auto_listed": false, "updated": 2 },
    "b.com": { "level": 2, "auto_listed": false, "updated": 1,
               "strategy": { "chain": "tls", "text": "disorder(1)" } },
    "d.com#r": { "level": 1, "auto_listed": false, "updated": 1,
                 "strategy": { "chain": "http", "text": "split(2)" } } } } }"#,
        ));
        // Hand edits: nulls, unknown fields, extreme numbers, odd keys.
        out.push(seed(
            "hand_edited",
            r##"{ "version": 1, "comment": "mine", "profiles": { "": {}, "default": {
    "Example.COM.": { "level": 18446744073709551615, "auto_listed": true, "successes": 4294967295,
                      "failures": 4294967295, "last_success": null, "last_failure": 18446744073709551615,
                      "updated": 18446744073709551615, "backoff": 255, "restarts": 255, "streak": 7,
                      "proven": 18446744073709551615, "proven_strategy": "nonsense(", "was_listed": true,
                      "note": [1, 2] },
    "co.uk": { "level": 1 }, "192.0.2.1": { "level": 1 }, "[2001:db8::1]": { "level": 1 },
    "http:": { "level": 0 }, "#": { "level": 0 }, "\u00e9.example": { "level": 1 } } } }"##,
        ));
        // More subdomains of one site than a profile keeps.
        let flood: Vec<String> = (0..80)
            .map(|i| format!(r#""x{i}.flood.example": {{ "level": {}, "successes": 1, "updated": {i} }}"#, i % 3))
            .chain(std::iter::once(r#""keep.org": { "level": 1, "updated": 0 }"#.to_string()))
            .collect();
        out.push(seed(
            "one_site_flood",
            format!(r#"{{ "version": 1, "profiles": {{ "default": {{ {} }} }} }}"#, flood.join(", ")),
        ));
        out.push(seed("other_version", r#"{ "version": 2, "profiles": {} }"#));
        out
    }

    // hop_cache ---------------------------------------------------------

    fn hop(kind: u8, which: u8, seq: u32, ack: u32, ttl: u8, arg: u16) -> HopOp {
        HopOp { kind: kind | (which << 3), seq, ack, ttl, arg }
    }

    fn hops(ops: &[HopOp]) -> Vec<u8> {
        let mut out = vec![ops.len() as u8];
        ops.iter().for_each(|op| out.extend(op.to_bytes()));
        out
    }

    fn hop_cache() -> Seeds {
        // Client ISN 1000, server ISN 7000: the client's first data segment
        // has seq 1001 and ack 7001.
        let synack = |which| hop(HopOp::SYN_ACK, which, 7000, 1001, 111, 0);
        let answer = |which, arg| hop(HopOp::ANSWER, which, 0, 0, 0, arg);
        let flood = |n| hop(HopOp::FLOOD, 0, 0, 0, 0, n);
        let wait = |ms: u16| hop(HopOp::WAIT, 0, 0, 0, 0, ms / 4);
        vec![
            seed("genuine_pair", hops(&[synack(0), hop(HopOp::CONFIRM, 0, 1001, 7001, 0, 0)])),
            // A full table of forged SYN-ACKs, a genuine one, and more of
            // them while the client answers: the genuine one is confirmed.
            seed("flood", hops(&[flood(4000), synack(0), flood(3000), flood(500), answer(0, 0)])),
            // Forged ones for the same connection, before and after the
            // genuine one, and data answering none of them.
            seed(
                "forged_for_the_same_connection",
                hops(&[
                    hop(HopOp::SYN_ACK, 1, 123, 456, 63, 0),
                    synack(1),
                    hop(HopOp::SYN_ACK, 1, 9, 9, 50, 0),
                    answer(1, 1),
                    synack(2),
                    hop(HopOp::SYN_ACK, 2, 123, 456, 63, 0),
                    hop(HopOp::CONFIRM, 2, 5001, 9001, 0, 0),
                ]),
            ),
            // A retransmitted SYN-ACK keeps the connection waiting; one the
            // client answers too late is not taken, nor one with TTL 0.
            seed(
                "retransmitted_late_and_ttl_zero",
                hops(&[
                    synack(2),
                    wait(9000),
                    synack(2),
                    wait(5000),
                    answer(2, 0),
                    synack(3),
                    wait(10_000),
                    answer(3, 0),
                    hop(HopOp::SYN_ACK, 3, 7000, 1001, 0, 0),
                    answer(3, 0),
                ]),
            ),
        ]
    }
}

/// A TLS server built on rustls that accepts any server name. Its
/// certificate is a placeholder: only its first flight is used.
fn rustls_server() -> std::sync::Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;
    use std::sync::Arc;

    #[derive(Debug)]
    struct AnyName(Arc<CertifiedKey>);
    impl rustls::server::ResolvesServerCert for AnyName {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 =
        ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let certified = CertifiedKey::new(vec![CertificateDer::from(vec![0x30, 0x00])], signer);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AnyName(Arc::new(certified))));
    Arc::new(config)
}

/// The first flight rustls sends back for the ClientHello records in `wire`.
fn rustls_answer(config: &std::sync::Arc<rustls::ServerConfig>, wire: &[u8]) -> Vec<u8> {
    let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
    let mut reader = wire;
    while !reader.is_empty() && conn.read_tls(&mut reader).unwrap() > 0 {}
    conn.process_new_packets().unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}
