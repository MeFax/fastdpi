//! The runtime fuzz targets of `fuzz/` (`fuzz/src/runtime.rs`: the
//! engine's first-flight tables, DNS redirect and whole packet path, the
//! control-pipe protocol), on the stable toolchain, with the harness of
//! `crates/fastdpi-policy/tests/fuzz_targets.rs` (`fuzz/src/replay.rs`):
//! every target runs over its seed corpus and a few thousand deterministic
//! mutations of every seed.
//!
//! Hosted here because the targets need the engine and this crate's
//! library (`fastdpi::ipc`). A failing input is saved under the test target
//! directory (`fuzz-failures/`) and the panic names the file.
//!
//! * `FASTDPI_FUZZ_SCALE=20 cargo test -p fastdpi --test fuzz_targets`
//!   runs twenty times as many mutations.
//! * `cargo test -p fastdpi --test fuzz_targets -- --ignored
//!   write_seed_corpus` rewrites these targets' seed corpus.

#[path = "../../../fuzz/src/mutate.rs"]
mod mutate;
#[path = "../../../fuzz/src/replay.rs"]
mod replay;
#[path = "../../../fuzz/src/runtime.rs"]
mod runtime;

use arbitrary::{Arbitrary, Unstructured};
use replay::Replay;
use runtime::{DnsHeader, DnsOp, FlightsHeader, InitialOp, InitialsHeader, PacketOp, PipelineHeader, SegmentOp};
use std::path::Path;

/// Mutations per seed, before `FASTDPI_FUZZ_SCALE`.
macro_rules! replay_tests {
    ($($name:ident: $rounds:expr,)*) => {
        const REPLAYED: &[&str] = &[$(stringify!($name)),*];
        $(
            #[test]
            fn $name() {
                host().replay(stringify!($name), runtime::$name, $rounds);
            }
        )*
    };
}

replay_tests! {
    engine_flights: 1500,
    engine_initials: 1500,
    engine_dns: 2000,
    engine_pipeline: 1000,
    control_pipe: 2000,
}

fn host() -> Replay {
    Replay {
        fuzz_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz"),
        failures: Path::new(env!("CARGO_TARGET_TMPDIR")).join("fuzz-failures"),
    }
}

#[test]
fn every_target_is_wired_up() {
    let mut names: Vec<&str> = runtime::ALL.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    let mut replayed = REPLAYED.to_vec();
    replayed.sort_unstable();
    assert_eq!(replayed, names, "a target is not replayed here");
    host().check_wiring("runtime", &names);
}

#[test]
fn seed_headers_decode_as_written() {
    let flights = FlightsHeader { seq: 0x0102_0304, ops: 7, strategy: 9, hops: 12, ipv6: true };
    assert_eq!(FlightsHeader::arbitrary(&mut Unstructured::new(&flights.to_bytes())).unwrap(), flights);
    let op = SegmentOp { kind: 0x96, at: 1460, len: 555, seq: 0xbeef };
    assert_eq!(SegmentOp::arbitrary(&mut Unstructured::new(&op.to_bytes())).unwrap(), op);
    let initials = InitialsHeader { ops: 5, datagrams: 1 };
    assert_eq!(InitialsHeader::arbitrary(&mut Unstructured::new(&initials.to_bytes())).unwrap(), initials);
    let op = InitialOp { kind: 0x31, arg: 300 };
    assert_eq!(InitialOp::arbitrary(&mut Unstructured::new(&op.to_bytes())).unwrap(), op);
    let dns = DnsHeader { v6_upstream: true, v6_route: false, ops: 3 };
    assert_eq!(DnsHeader::arbitrary(&mut Unstructured::new(&dns.to_bytes())).unwrap(), dns);
    let op = DnsOp { kind: 0x23, client: 2, server: 1, id: 0x1a2b, arg: 11_000 };
    assert_eq!(DnsOp::arbitrary(&mut Unstructured::new(&op.to_bytes())).unwrap(), op);
    let pipeline = PipelineHeader { profile: 3, ops: 9, ipv6: true };
    assert_eq!(PipelineHeader::arbitrary(&mut Unstructured::new(&pipeline.to_bytes())).unwrap(), pipeline);
    let op = PacketOp { kind: 0x5a, at: 1460, len: 0x1234 };
    assert_eq!(PacketOp::arbitrary(&mut Unstructured::new(&op.to_bytes())).unwrap(), op);
}

/// Rewrites these targets' seeds in `fuzz/corpus/`. Ignored: run it after
/// changing the input formats, then commit the result.
#[test]
#[ignore = "rewrites fuzz/corpus; run by hand"]
fn write_seed_corpus() {
    for (name, _) in runtime::ALL {
        host().write_corpus(name, seeds::of(name));
    }
}

mod seeds {
    use super::runtime::{
        DnsHeader, DnsOp, FlightsHeader, InitialOp, InitialsHeader, PIPELINE_PROFILES, PacketOp, PipelineHeader,
        SegmentOp,
    };
    use fastdpi::ipc::{self, PROTOCOL_VERSION, Request, Response};
    use fastdpi_engine::{EngineEvent, EngineState, EngineStatus, EventKind, Stats};
    use fastdpi_packet::{TcpFlags, TcpPacketBuilder};
    use fastdpi_policy::{LearnedEntry, LearnedStrategy, RuleKind};
    use fastdpi_proto::dns;

    macro_rules! data {
        ($path:literal) => {
            include_bytes!(concat!("../../fastdpi-proto/tests/data/", $path)).as_slice()
        };
    }

    const TLS_CHROME_DISCORD: &[u8] = data!("captures/tls_chrome_discord_com.bin");
    const TLS_EDGE_YOUTUBE: &[u8] = data!("captures/tls_edge_www_youtube_com.bin");
    const TLS_OPENSSL_IANA: &[u8] = data!("captures/tls_openssl_iana_org.bin");
    const HTTP_CURL_IANA: &[u8] = data!("captures/http_curl_www_iana_org.bin");
    const QUIC_CHROME_GOOGLE_1: &[u8] = data!("captures/quic_chrome_www_google_com_1.bin");
    const QUIC_CHROME_GOOGLE_2: &[u8] = data!("captures/quic_chrome_www_google_com_2.bin");
    const QUIC_EDGE_DISCORD_1: &[u8] = data!("captures/quic_edge_discord_com_1.bin");
    const QUIC_EDGE_DISCORD_2: &[u8] = data!("captures/quic_edge_discord_com_2.bin");
    const RFC9001_INITIAL: &[u8] = data!("rfc/rfc9001_a2_client_initial_protected.bin");

    type Seeds = Vec<(String, Vec<u8>)>;

    pub fn of(target: &str) -> Seeds {
        match target {
            "engine_flights" => engine_flights(),
            "engine_initials" => engine_initials(),
            "engine_dns" => engine_dns(),
            "engine_pipeline" => engine_pipeline(),
            "control_pipe" => control_pipe(),
            other => panic!("no seeds for {other}"),
        }
    }

    fn seed(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> (String, Vec<u8>) {
        (format!("{}.bin", name.into()), bytes.into())
    }

    // engine_flights ----------------------------------------------------

    fn segment(at: usize, len: usize) -> SegmentOp {
        SegmentOp { kind: SegmentOp::IN_ORDER, at: at as u16, len: len as u16, seq: 0 }
    }

    fn op(kind: u8, at: u16) -> SegmentOp {
        SegmentOp { kind, at, len: 0, seq: 0 }
    }

    /// A `total`-byte stream in order, in segments of `len` bytes.
    fn small_segments(total: usize, len: usize) -> Vec<SegmentOp> {
        (0..total).step_by(len).map(|at| segment(at, len)).collect()
    }

    fn flights(strategy: u8, hops: u8, ipv6: bool, ops: &[SegmentOp], stream: &[u8]) -> Vec<u8> {
        let header = FlightsHeader { seq: 0x1000_0000, ops: ops.len() as u8, strategy, hops, ipv6 };
        let mut out = header.to_bytes();
        ops.iter().for_each(|op| out.extend(op.to_bytes()));
        out.extend_from_slice(stream);
        out
    }

    fn engine_flights() -> Seeds {
        let chrome = TLS_CHROME_DISCORD.len();
        let edge = TLS_EDGE_YOUTUBE.len();
        let other_flow = |mut op: SegmentOp| {
            op.kind |= 0x10;
            op
        };
        vec![
            seed(
                "chrome_two_segments",
                flights(3, 12, false, &[segment(0, 1460), segment(1460, chrome)], TLS_CHROME_DISCORD),
            ),
            seed(
                "edge_three_segments_v6",
                flights(30, 0, true, &[segment(0, 600), segment(600, 600), segment(1200, edge)], TLS_EDGE_YOUTUBE),
            ),
            // The second segment first (passed: it starts nothing), then the
            // first, then the second again.
            seed(
                "edge_reordered",
                flights(
                    14,
                    9,
                    false,
                    &[segment(1460, edge), segment(0, 1460), op(SegmentOp::AGAIN, 0)],
                    TLS_EDGE_YOUTUBE,
                ),
            ),
            // A repeat of held bytes, then the rest, then an RTO
            // retransmission of the first segment (completed from memory).
            seed(
                "chrome_duplicate_and_retransmission",
                flights(
                    40,
                    12,
                    false,
                    &[segment(0, 1460), op(SegmentOp::AGAIN, 0), segment(1000, chrome), op(SegmentOp::AGAIN, 0)],
                    TLS_CHROME_DISCORD,
                ),
            ),
            // A gap releases what is held; a timeout too.
            seed("chrome_gap", flights(0, 0, false, &[segment(0, 1000), segment(1460, chrome)], TLS_CHROME_DISCORD)),
            seed(
                "chrome_timeout",
                flights(
                    5,
                    0,
                    false,
                    &[segment(0, 1460), op(SegmentOp::EXPIRE, 200), segment(1460, chrome)],
                    TLS_CHROME_DISCORD,
                ),
            ),
            // The first segment of a flight released on its timeout, sent
            // again: nothing completes it, so it is decided on alone.
            seed(
                "chrome_timeout_then_retransmission",
                flights(
                    5,
                    12,
                    false,
                    &[segment(0, 1460), op(SegmentOp::EXPIRE, 200), segment(1460, chrome), op(SegmentOp::AGAIN, 0)],
                    TLS_CHROME_DISCORD,
                ),
            ),
            // A hello in 32 tiny segments, planned with fakes three times
            // (badseq) or with a TCP option (md5sig): cut to the segments'
            // size, they would make far more packets than a plan may have.
            seed(
                "chrome_in_tiny_segments_with_fakes",
                flights(17, 12, false, &small_segments(chrome, 63), TLS_CHROME_DISCORD),
            ),
            seed(
                "chrome_in_tiny_segments_with_signed_fakes",
                flights(34, 12, true, &small_segments(chrome, 63), TLS_CHROME_DISCORD),
            ),
            // Two connections at once.
            seed(
                "two_flows",
                flights(
                    22,
                    7,
                    false,
                    &[segment(0, 700), other_flow(segment(0, 500)), other_flow(segment(500, edge)), segment(700, edge)],
                    TLS_EDGE_YOUTUBE,
                ),
            ),
            // A segment moved back in sequence space, and one far ahead.
            seed(
                "out_of_place",
                flights(
                    1,
                    0,
                    false,
                    &[
                        segment(0, 1460),
                        SegmentOp { kind: SegmentOp::OUT_OF_PLACE | 0x80, at: 1460, len: 300, seq: 1460 },
                        SegmentOp { kind: SegmentOp::OUT_OF_PLACE | 0x60, at: 1460, len: 600, seq: 3 },
                        segment(1460, chrome),
                    ],
                    TLS_CHROME_DISCORD,
                ),
            ),
            // Finished flows expire; a later hello on the port starts afresh.
            seed(
                "openssl_whole_then_idle",
                flights(
                    8,
                    5,
                    false,
                    &[segment(0, 2000), op(SegmentOp::EXPIRE_DONE, 200), segment(0, 2000)],
                    TLS_OPENSSL_IANA,
                ),
            ),
            // An HTTP request cut before its Host header (planned with
            // `split(host+1) seqovl(20)`), then a second request on the
            // kept-alive connection.
            seed(
                "http_split_before_host",
                flights(
                    5,
                    0,
                    false,
                    &[segment(0, 10), segment(10, 2000), op(SegmentOp::WAIT, 1000), segment(0, 2000)],
                    HTTP_CURL_IANA,
                ),
            ),
            // The answer to a HelloRetryRequest: a ChangeCipherSpec record,
            // then a second hello right after the first.
            seed("second_hello_after_ccs", {
                let first = TLS_OPENSSL_IANA.len();
                let stream = [TLS_OPENSSL_IANA, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01], TLS_CHROME_DISCORD].concat();
                let ops = [segment(0, first), segment(first, 6), segment(first + 6, 1460), segment(first + 1466, 2000)];
                flights(11, 10, false, &ops, &stream)
            }),
            // The same answer in one piece: the ChangeCipherSpec and the
            // second hello in one segment, and in two.
            seed("ccs_and_hello_in_one_segment", {
                let stream = [&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01], TLS_OPENSSL_IANA].concat();
                flights(3, 12, false, &[segment(0, 2000), op(SegmentOp::AGAIN, 0)], &stream)
            }),
            seed("ccs_and_hello_over_two_segments", {
                let stream = [&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01], TLS_CHROME_DISCORD].concat();
                flights(30, 0, true, &[segment(0, 1460), segment(1460, 2000), op(SegmentOp::AGAIN, 0)], &stream)
            }),
            // A hello whose first segment is shorter than its record
            // header, and one behind a ChangeCipherSpec with only 3 bytes
            // of the hello in the first segment.
            seed(
                "hello_in_a_tiny_first_segment",
                flights(6, 0, false, &[segment(0, 3), segment(3, 1457), segment(1460, chrome)], TLS_CHROME_DISCORD),
            ),
            seed("ccs_and_a_tiny_hello_prefix", {
                let stream = [&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01], TLS_EDGE_YOUTUBE].concat();
                flights(3, 12, false, &[segment(0, 9), segment(9, 1451), segment(1460, 2000)], &stream)
            }),
        ]
    }

    // engine_initials ---------------------------------------------------

    fn send(datagram: u16, flow: u8, outcome: u8) -> InitialOp {
        InitialOp { kind: InitialOp::SEND | (flow << 4) | (outcome << 5), arg: datagram }
    }

    fn initials(ops: &[InitialOp], datagrams: &[&[u8]]) -> Vec<u8> {
        let header = InitialsHeader { ops: ops.len() as u8, datagrams: (datagrams.len() - 1) as u8 };
        let mut out = header.to_bytes();
        ops.iter().for_each(|op| out.extend(op.to_bytes()));
        for (i, d) in datagrams.iter().enumerate() {
            if i + 1 < datagrams.len() {
                out.extend_from_slice(&(d.len() as u16).to_le_bytes());
            }
            out.extend_from_slice(d);
        }
        out
    }

    fn engine_initials() -> Seeds {
        let chrome = [QUIC_CHROME_GOOGLE_1, QUIC_CHROME_GOOGLE_2];
        let edge = [QUIC_EDGE_DISCORD_1, QUIC_EDGE_DISCORD_2];
        let again = |arg| InitialOp { kind: InitialOp::AGAIN, arg };
        let mut cap = vec![send(0, 0, 0)];
        cap.extend((0..16).map(|_| send(0, 0, 0)));
        vec![
            seed("chrome_pair", initials(&[send(0, 0, 1), send(1, 0, 1), send(0, 0, 1), send(1, 0, 1)], &chrome)),
            seed("edge_pair_reversed", initials(&[send(1, 0, 2), send(0, 0, 2), send(1, 0, 0)], &edge)),
            // An exact copy of a held datagram is swallowed.
            seed("chrome_copy_while_held", initials(&[send(0, 0, 0), again(0), send(1, 0, 0)], &chrome)),
            seed(
                "edge_timeout_then_again",
                initials(
                    &[send(0, 0, 1), InitialOp { kind: InitialOp::EXPIRE, arg: 200 }, send(1, 0, 1), send(0, 0, 1)],
                    &edge,
                ),
            ),
            seed("two_flows", initials(&[send(0, 0, 1), send(0, 1, 2), send(1, 1, 2), send(1, 0, 1)], &chrome)),
            seed("whole_hello_alone", initials(&[send(0, 0, 1), send(0, 0, 0), send(0, 1, 2)], &[RFC9001_INITIAL])),
            seed("group_cap", initials(&cap, &chrome)),
            seed(
                "decided_then_idle",
                initials(
                    &[send(0, 0, 1), send(1, 0, 1), InitialOp { kind: InitialOp::EXPIRE_DONE, arg: 60 }, send(1, 0, 0)],
                    &edge,
                ),
            ),
        ]
    }

    // engine_dns --------------------------------------------------------

    fn dns_input(v6_upstream: bool, v6_route: bool, ops: &[DnsOp], message: &[u8]) -> Vec<u8> {
        let mut out = DnsHeader { v6_upstream, v6_route, ops: ops.len() as u8 }.to_bytes();
        ops.iter().for_each(|op| out.extend(op.to_bytes()));
        out.extend_from_slice(message);
        out
    }

    fn dns_op(kind: u8, client: u8, server: u8, id: u16, arg: u16) -> DnsOp {
        DnsOp { kind, client, server, id, arg }
    }

    fn engine_dns() -> Seeds {
        let a = dns::build_query(1, "discord.com", dns::TYPE_A);
        let aaaa = dns::build_query(1, "www.youtube.com", dns::TYPE_AAAA);
        let (q, r) = (DnsOp::QUERY, DnsOp::REPLY);
        vec![
            seed(
                "v4_query_and_answers",
                dns_input(
                    false,
                    false,
                    &[
                        dns_op(q, 0, 0, 7, 0),
                        dns_op(q, 1, 1, 7, 0),
                        dns_op(r, 1, 0, 7, 0),
                        dns_op(r, 0, 0, 7, 0),
                        dns_op(r, 0, 0, 7, 0),
                    ],
                    &a,
                ),
            ),
            // One socket asks two servers with one id, then one of them
            // again: each answer goes back as from a server asked.
            seed(
                "one_id_to_two_servers",
                dns_input(
                    false,
                    false,
                    &[
                        dns_op(q, 0, 0, 7, 0),
                        dns_op(q, 0, 1, 7, 0),
                        dns_op(q, 0, 0, 7, 0),
                        dns_op(r, 0, 0, 7, 0),
                        dns_op(r, 0, 0, 7, 0),
                        dns_op(r, 0, 0, 7, 0),
                    ],
                    &a,
                ),
            ),
            seed(
                "v6_with_route",
                dns_input(true, true, &[dns_op(q, 2, 1, 9, 0), dns_op(q, 3, 0, 9, 0), dns_op(r, 2, 0, 9, 0)], &aaaa),
            ),
            seed(
                "v6_route_comes_and_goes",
                dns_input(
                    true,
                    false,
                    &[
                        dns_op(q, 2, 0, 1, 0),
                        dns_op(DnsOp::ROUTE, 0, 0, 0, 1),
                        dns_op(q, 2, 0, 2, 0),
                        dns_op(DnsOp::ROUTE, 0, 0, 0, 0),
                        dns_op(r, 2, 0, 2, 0),
                    ],
                    &aaaa,
                ),
            ),
            seed(
                "late_and_expired_answers",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(q, 0, 0, 3, 0),
                        dns_op(r | 0x20, 0, 0, 3, 11),
                        dns_op(q, 2, 1, 4, 0),
                        dns_op(q, 2, 1, 5, 0),
                        dns_op(q, 2, 1, 6, 0),
                        dns_op(DnsOp::EXPIRE, 0, 0, 0, 11_000),
                        dns_op(r, 2, 0, 4, 0),
                        dns_op(q, 3, 0, 8, 0),
                    ],
                    &a,
                ),
            ),
            seed(
                "spoofed_and_other_ports",
                dns_input(
                    false,
                    false,
                    &[dns_op(q, 0, 1, 5, 0), dns_op(DnsOp::SPOOFED, 0, 1, 5, 0), dns_op(q | 0x08, 1, 0, 6, 5353)],
                    &a,
                ),
            ),
            // Three IPv6 queries lost in a row pause IPv6 redirection.
            seed(
                "v6_lost_queries",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(q, 2, 0, 1, 0),
                        dns_op(q, 3, 1, 2, 0),
                        dns_op(q, 2, 1, 3, 0),
                        dns_op(DnsOp::EXPIRE, 0, 0, 0, 10_500),
                        dns_op(q, 2, 0, 4, 0),
                        dns_op(q, 0, 0, 5, 0),
                        dns_op(r, 2, 0, 4, 0),
                    ],
                    &aaaa,
                ),
            ),
            // UDP to the IPv4 upstream blocked (a hotel Wi-Fi): three lost
            // queries pause IPv4 redirection; a reply to a query no longer
            // in flight (or a spoofed one) does not resume it.
            seed(
                "v4_lost_queries",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(q, 0, 0, 1, 0),
                        dns_op(q, 1, 1, 2, 0),
                        dns_op(q, 0, 1, 3, 0),
                        dns_op(q, 2, 0, 4, 0),
                        dns_op(DnsOp::EXPIRE, 0, 0, 0, 10_500),
                        dns_op(q, 0, 0, 5, 0),
                        dns_op(q, 2, 0, 6, 0),
                        dns_op(r, 1, 0, 2, 0),
                        dns_op(q, 1, 0, 7, 0),
                    ],
                    &a,
                ),
            ),
            // Test queries: the first one unanswered pauses IPv4, one a
            // minute later still unanswered keeps it paused, the next one
            // answered resumes it.
            seed(
                "probes",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(DnsOp::ROUTE, 0, 0, 0, 2),
                        dns_op(q, 0, 0, 1, 0),
                        dns_op(DnsOp::ROUTE, 0, 0, 0, 2 | 4 | 1),
                        dns_op(DnsOp::EXPIRE, 0, 0, 0, 60_000),
                        dns_op(DnsOp::ROUTE, 0, 0, 0, 2),
                        dns_op(DnsOp::EXPIRE, 0, 0, 0, 60_000),
                        dns_op(DnsOp::ROUTE, 0, 0, 0, 2 | 1),
                        dns_op(q, 1, 1, 2, 0),
                    ],
                    &a,
                ),
            ),
            // Link-local, unique-local and IPv4 link-local sources cannot
            // reach the upstream: their queries are left alone and never
            // count as lost.
            seed(
                "unreachable_sources",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(q, 4, 0, 1, 0),
                        dns_op(q, 5, 0, 2, 0),
                        dns_op(q, 4, 1, 3, 0),
                        dns_op(q, 6, 0, 4, 0),
                        dns_op(r, 4, 0, 1, 0),
                        dns_op(DnsOp::EXPIRE, 0, 0, 0, 10_500),
                        dns_op(q, 2, 0, 5, 0),
                        dns_op(q, 0, 0, 6, 0),
                    ],
                    &aaaa,
                ),
            ),
            // REFUSED without the question (bit 6: the header alone) is the
            // answer; "no error" without it is not, the full answer is.
            seed(
                "error_without_question",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(q, 0, 0, 1, 0),
                        dns_op(r | 0x40, 0, 0, 1, 0),
                        dns_op(r | 0x40, 0, 0, 1, 0),
                        dns_op(q, 2, 0, 2, 0),
                        dns_op(r | 0x40, 2, 0, 2, 0),
                        dns_op(q, 1, 1, 3, 0),
                        dns_op(r, 1, 1, 3, 0),
                    ],
                    &{
                        let mut m = a.clone();
                        m[3] |= 5;
                        m
                    },
                ),
            ),
            seed(
                "bare_answer_without_error",
                dns_input(
                    false,
                    false,
                    &[dns_op(q, 0, 0, 1, 0), dns_op(r | 0x40, 0, 0, 1, 0), dns_op(r, 0, 0, 1, 0)],
                    &a,
                ),
            ),
            seed(
                "response_as_query",
                dns_input(false, false, &[dns_op(q | 0x10, 0, 0, 1, 0)], &{
                    let mut m = a.clone();
                    m[2] |= 0x80;
                    m
                }),
            ),
            // An answer damaged on its way (bit 7) is passed on as it came
            // and answers nothing; the intact copy then does.
            seed(
                "damaged_answers",
                dns_input(
                    true,
                    true,
                    &[
                        dns_op(q, 0, 0, 1, 0),
                        dns_op(r | 0x80, 0, 0, 1, 0),
                        dns_op(r, 0, 0, 1, 0),
                        dns_op(q, 2, 1, 2, 0),
                        dns_op(r | 0x80, 2, 0, 2, 0),
                        dns_op(r, 2, 0, 2, 0),
                    ],
                    &a,
                ),
            ),
        ]
    }

    // engine_pipeline ---------------------------------------------------

    fn pop(kind: u8, which: u8, at: usize, len: usize) -> PacketOp {
        PacketOp { kind: kind | (which << 4), at: at as u16, len: len as u16 }
    }

    /// Material of [`engine_pipeline`]: the TLS and HTTP streams, two QUIC
    /// datagrams, a DNS message, raw bytes.
    struct Material<'a> {
        tls: &'a [u8],
        http: &'a [u8],
        quic: [&'a [u8]; 2],
        dns: &'a [u8],
        raw: &'a [u8],
    }

    fn pipeline_input(profile: &str, ipv6: bool, ops: &[PacketOp], m: &Material) -> Vec<u8> {
        let profile = PIPELINE_PROFILES.iter().position(|p| *p == profile).expect("a profile of the target") as u8;
        let mut out = PipelineHeader { profile, ops: ops.len() as u8, ipv6 }.to_bytes();
        ops.iter().for_each(|op| out.extend(op.to_bytes()));
        for chunk in [m.tls, m.http, m.quic[0], m.quic[1], m.dns] {
            out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(m.raw);
        out
    }

    fn engine_pipeline() -> Seeds {
        let discord = dns::build_query(7, "discord.com", dns::TYPE_A);
        let youtube = dns::build_query(9, "www.youtube.com", dns::TYPE_A);
        let chrome = Material {
            tls: TLS_CHROME_DISCORD,
            http: HTTP_CURL_IANA,
            quic: [QUIC_CHROME_GOOGLE_1, QUIC_CHROME_GOOGLE_2],
            dns: &discord,
            raw: &[],
        };
        let edge = Material {
            tls: TLS_EDGE_YOUTUBE,
            http: HTTP_CURL_IANA,
            quic: [QUIC_EDGE_DISCORD_1, QUIC_EDGE_DISCORD_2],
            dns: &youtube,
            raw: &[],
        };
        let (tls, http, again) = (PacketOp::TLS, PacketOp::HTTP, PacketOp::AGAIN);
        let (quic, query, answer) = (PacketOp::QUIC, PacketOp::DNS_QUERY, PacketOp::DNS_ANSWER);
        let other = 0x40;
        // A reset and a redirect forged by passive DPI, the second from raw
        // bytes; a hello of a connection the operations know nothing of.
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/\r\nContent-Length: 0\r\n\r\n";
        let stranger = TcpPacketBuilder::new("10.0.0.3:40000".parse().unwrap(), "93.184.216.34:443".parse().unwrap())
            .seq(5)
            .ack(9)
            .ttl(128)
            .flags(TcpFlags(TcpFlags::ACK | TcpFlags::PSH))
            .payload(TLS_OPENSSL_IANA)
            .build();
        let raw = [&redirect[..], stranger.as_bytes(), &[0x45, 0, 0, 20, 0xff, 0xff]].concat();
        let raw_ops = Material { raw: &raw, ..chrome };
        vec![
            // The SYN-ACK first (auto TTL), the hello in two segments, a QUIC
            // pair, an HTTP request cut before its Host header, DNS.
            seed(
                "default_chrome",
                pipeline_input(
                    "default",
                    false,
                    &[
                        pop(PacketOp::SYN_ACK, 0, 52, 0),
                        pop(tls, 0, 0, 1460),
                        pop(tls, 0, 1460, 4000),
                        pop(quic, 0, 0, 0),
                        pop(quic | other, 0, 0, 0),
                        pop(http, 0, 0, 10),
                        pop(http, 0, 10, 4000),
                        pop(query, 0, 0, 0),
                    ],
                    &chrome,
                ),
            ),
            // IPv6, Edge's hello in three segments, its QUIC pair reversed.
            seed(
                "default_edge_v6",
                pipeline_input(
                    "default",
                    true,
                    &[
                        pop(PacketOp::SYN_ACK, 1, 60, 0),
                        pop(tls, 1, 0, 600),
                        pop(tls, 1, 600, 600),
                        pop(tls, 1, 1200, 4000),
                        pop(quic | other, 1, 0, 0),
                        pop(quic, 1, 0, 0),
                    ],
                    &edge,
                ),
            ),
            // MD5-signed fakes and the DNS redirect: a query, its answer.
            seed(
                "turkey_dns_and_md5",
                pipeline_input(
                    "turkey",
                    false,
                    &[
                        pop(query, 2, 0, 0),
                        pop(answer, 2, 0, 0),
                        pop(PacketOp::SYN_ACK, 0, 50, 0),
                        pop(tls, 0, 0, 1460),
                        pop(tls, 0, 1460, 4000),
                        pop(http, 1, 0, 2000),
                    ],
                    &edge,
                ),
            ),
            // Host tampering on HTTP, QUIC blocked, a repeat of held bytes
            // and a retransmission of the first segment.
            seed(
                "aggressive_http_quic_repeats",
                pipeline_input(
                    "aggressive",
                    false,
                    &[
                        pop(http, 2, 0, 20),
                        pop(http, 2, 20, 4000),
                        pop(quic, 2, 0, 0),
                        pop(quic | other, 2, 0, 0),
                        pop(quic, 2, 0, 0),
                        pop(tls, 3, 0, 1460),
                        pop(again, 0, 4, 0),
                        pop(tls, 3, 1000, 4000),
                        pop(PacketOp::WAIT, 0, 1000, 0),
                        pop(again, 0, 4, 0),
                    ],
                    &chrome,
                ),
            ),
            // A held segment times out; finished flows expire.
            seed(
                "minimal_timeout",
                pipeline_input(
                    "minimal",
                    false,
                    &[
                        pop(tls, 0, 0, 1460),
                        pop(PacketOp::EXPIRE, 0, 200, 0),
                        pop(tls, 0, 1460, 4000),
                        pop(PacketOp::EXPIRE_DONE, 0, 200, 0),
                        pop(tls, 0, 0, 4000),
                    ],
                    &chrome,
                ),
            ),
            // The second segment first; the server's reset and a redirect
            // forged by passive DPI; raw packets.
            seed(
                "universal_reordered_and_raw",
                pipeline_input(
                    "universal",
                    false,
                    &[
                        pop(tls, 0, 1460, 4000),
                        pop(tls, 0, 0, 1460),
                        pop(PacketOp::FROM_SERVER, 0, 0, usize::from(TcpFlags::RST | TcpFlags::ACK)),
                        pop(
                            PacketOp::FROM_SERVER | other,
                            1,
                            redirect.len(),
                            usize::from(TcpFlags::PSH | TcpFlags::ACK),
                        ),
                        pop(PacketOp::RAW, 0, redirect.len(), stranger.len()),
                        pop(PacketOp::RAW | other, 0, redirect.len() + stranger.len(), 6),
                        pop(PacketOp::RAW, 0, 0, 3),
                    ],
                    &raw_ops,
                ),
            ),
            // An upload whose body starts like a request, sent again, then
            // the next request on the kept-alive connection: only the Host
            // lines of the two requests may change.
            seed("aggressive_http_body_lookalike", {
                let body = [HTTP_CURL_IANA, b"and the rest of the upload"].concat();
                let head = format!("POST /up HTTP/1.1\r\nHost: www.iana.org\r\nContent-Length: {}\r\n\r\n", body.len());
                let upload = [head.as_bytes(), &body, HTTP_CURL_IANA].concat();
                let (head, body) = (head.len(), body.len());
                let ops = [
                    pop(http, 0, 0, head),
                    pop(http, 0, head, body),
                    pop(again, 0, 1, 0),
                    pop(http, 0, head + body, 4000),
                    pop(http, 0, head, HTTP_CURL_IANA.len()),
                ];
                pipeline_input("aggressive", false, &ops, &Material { http: &upload, ..chrome })
            }),
            // Two requests on a kept-alive connection, the Host value of the
            // first cut by the segment edge; the host edits go out, then the
            // client sends each segment again, the first and the whole
            // stream too (the strategy may have moved up meanwhile). On a
            // second connection the first packet built cannot be sent.
            seed("aggressive_http_retransmitted_edits", {
                let twice = [HTTP_CURL_IANA, HTTP_CURL_IANA].concat();
                let end = HTTP_CURL_IANA.len();
                let fail = PacketOp::FAIL;
                let ops = [
                    pop(http, 0, 0, 26),
                    pop(http, 0, 26, end - 26),
                    pop(http, 0, end, 4000),
                    pop(again, 0, 1, 0),
                    pop(again, 0, 2, 0),
                    pop(again, 0, 0, 0),
                    pop(http, 0, 0, 4000),
                    pop(http, 1, 0, 26),
                    pop(http | fail, 1, 26, end - 26),
                    pop(http | fail, 1, end, 4000),
                    pop(again | fail, 0, 7, 0),
                ];
                pipeline_input("aggressive", false, &ops, &Material { http: &twice, ..chrome })
            }),
            // With drop-passive-dpi on: what the sniffer sees of a desynced
            // TLS connection (the server's reset, one forged by passive DPI,
            // the client's FIN) and of an HTTP one (a block-page redirect,
            // forged and not); a forged reset on the divert handle; the
            // hello sent again after what auto mode learned.
            seed("universal_sniffed_and_passive_dpi", {
                let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/\r\nConnection: close\r\n\r\n";
                let sniffed = PacketOp::SNIFFED;
                let flags = |f: u8, ip_id: u16| (usize::from(ip_id) << 8) | usize::from(f);
                let ops = [
                    pop(PacketOp::SYN_ACK, 0, 52, 0),
                    pop(tls, 0, 0, 1460),
                    pop(tls, 0, 1460, 4000),
                    pop(sniffed, 0, 0, flags(TcpFlags::RST | TcpFlags::ACK, 0x40)),
                    pop(sniffed, 0, 0, flags(TcpFlags::RST, 5)),
                    pop(sniffed | 0x80, 0, 0, flags(TcpFlags::FIN | TcpFlags::ACK, 0x40)),
                    pop(http, 1, 0, 4000),
                    pop(sniffed | other, 1, redirect.len(), flags(TcpFlags::PSH | TcpFlags::ACK, 3)),
                    pop(sniffed | other, 1, redirect.len(), flags(TcpFlags::PSH | TcpFlags::ACK, 0x40)),
                    pop(PacketOp::FROM_SERVER, 0, 0, usize::from(TcpFlags::RST)),
                    pop(again, 0, 0, 0),
                    pop(tls, 0, 0, 4000),
                ];
                let mut input = pipeline_input("universal", false, &ops, &Material { raw: redirect, ..chrome });
                input[0] |= 0x80;
                input
            }),
            // What the sniffer sees of a TLS connection: a SYN-ACK, the
            // client's write, a plaintext alert from the server.
            seed("default_sniffed_alert", {
                let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
                let sniffed = PacketOp::SNIFFED;
                let ops = [
                    pop(sniffed, 0, 0, usize::from(TcpFlags::SYN | TcpFlags::ACK)),
                    pop(tls, 0, 0, 1460),
                    pop(tls, 0, 1460, 4000),
                    pop(sniffed | 0x80, 0, 0, usize::from(TcpFlags::PSH | TcpFlags::ACK)),
                    pop(sniffed, 0, alert.len(), usize::from(TcpFlags::PSH | TcpFlags::ACK)),
                    pop(tls, 0, 0, 4000),
                ];
                pipeline_input("default", false, &ops, &Material { raw: &alert, ..chrome })
            }),
        ]
    }

    // control_pipe ------------------------------------------------------

    fn requests() -> Vec<Request> {
        vec![
            Request::Hello { version: PROTOCOL_VERSION },
            Request::Status,
            Request::Enable,
            Request::Disable { unload: true },
            Request::Toggle,
            Request::Pause,
            Request::Resume,
            Request::Use { profile: "turkey".into() },
            Request::Reload,
            Request::Learned,
            Request::Forget { host: Some("discord.com#discord".into()) },
            Request::Forget { host: None },
            Request::Subscribe,
            Request::Shutdown,
        ]
    }

    fn responses() -> Vec<Response> {
        let status = EngineStatus {
            state: EngineState::Paused { reason: "EasyAntiCheat.exe".into() },
            profile: "turkey".into(),
            uptime_secs: 42,
            stats: Stats { diverted: 10, desynced: 3, reassembled: 1, ..Stats::default() },
            windivert: Some(r"C:\ProgramData\fastdpi\driver\WinDivert.dll".into()),
            plugins: vec!["youtube-boost".into()],
            workers: 2,
            controllers: vec![],
            background: false,
        };
        let entry = LearnedEntry {
            host: "discord.com#discord".into(),
            level: 1,
            auto_listed: false,
            successes: 3,
            failures: 1,
            last_success: Some(1_700_000_000),
            last_failure: None,
            updated: 1_700_000_000,
            strategy: Some(LearnedStrategy { chain: RuleKind::Tls, text: "fake(ttl=auto) disorder(2)".into() }),
        };
        vec![
            Response::Ok { message: None },
            Response::Ok { message: Some("shutting down".into()) },
            Response::Hello { version: PROTOCOL_VERSION, daemon_version: "0.1.0".into(), pid: 1234 },
            Response::Status { status: status.clone() },
            Response::Status {
                status: EngineStatus {
                    state: EngineState::Paused { reason: ipc::PAUSED_BY_AUTO.into() },
                    ..status.clone()
                },
            },
            // As an authorized client gets it: with the controller accounts.
            Response::Status {
                status: EngineStatus {
                    controllers: vec!["S-1-5-21-1-2-3-500".into(), "S-1-5-21-1-2-3-1001".into()],
                    ..status.clone()
                },
            },
            Response::Status { status: EngineStatus { state: EngineState::Failed { error: "boom".into() }, ..status } },
            Response::Learned { entries: vec![entry] },
            Response::Error { message: ipc::DENIED.into() },
        ]
    }

    fn event() -> EngineEvent {
        EngineEvent {
            ts_ms: 1_700_000_000_000,
            kind: EventKind::Desync,
            protocol: Some("tls".into()),
            host: Some("discord.com".into()),
            app: Some("Discord.exe".into()),
            strategy: Some("fake(ttl=auto) disorder(2)".into()),
            level: Some(0),
            detail: "4 packets, 1 fake".into(),
        }
    }

    fn pipe(limit_byte: u8, lines: impl IntoIterator<Item = String>) -> Vec<u8> {
        let mut out = vec![limit_byte];
        lines.into_iter().for_each(|line| out.extend_from_slice(line.as_bytes()));
        out
    }

    fn control_pipe() -> Seeds {
        let mut out = vec![
            seed("requests", pipe(255, requests().iter().map(ipc::encode))),
            seed("responses", pipe(255, responses().iter().map(ipc::encode))),
            seed("events", pipe(255, [ipc::encode(&event()), "\n".to_string(), ipc::encode(&event())])),
        ];
        // A session as a client opens it, with Windows line endings.
        let session = [Request::Hello { version: PROTOCOL_VERSION }, Request::Status, Request::Subscribe]
            .iter()
            .map(|r| ipc::encode(r).replace('\n', "\r\n"));
        out.push(seed("session_crlf", pipe(64, session)));
        // `fastdpi auto` holding a pause, then ending it.
        let pause = [Request::Hello { version: PROTOCOL_VERSION }, Request::Pause, Request::Status, Request::Resume];
        out.push(seed("session_pause", pipe(64, pause.iter().map(ipc::encode))));
        // Malformed: missing field, unknown command, wrong types, a final
        // line without a newline.
        let malformed = [
            "{\"cmd\":\"use\"}\n",
            "{\"cmd\":\"bogus\"}\n",
            "{\"cmd\":\"hello\",\"version\":\"1\"}\n",
            "{\"type\":\"status\",\"status\":{\"state\":\"paused\"}}\n",
            "[1,2,3]\n",
            "{\"cmd\":\"forget\",\"host\":\"\\u00e9x\\ud83d\\ude00\"}",
        ];
        out.push(seed("malformed", pipe(40, malformed.map(String::from))));
        // Over the limit (1 + 4 * 4 = 17 bytes), and not UTF-8.
        let status = ipc::encode(&Request::Status);
        out.push(seed("too_long", pipe(4, [status.clone(), status])));
        let mut not_utf8 = vec![255];
        not_utf8.extend_from_slice(b"{\"cmd\":\"use\",\"profile\":\"\xff\xfe\"}\n");
        out.push(seed("not_utf8", not_utf8));
        out
    }
}
