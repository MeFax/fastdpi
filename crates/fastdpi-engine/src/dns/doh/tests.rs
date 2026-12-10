use super::*;
use fastdpi_proto::dns::{TYPE_A, TYPE_AAAA};

fn servers(urls: &[&str]) -> Vec<DohServer> {
    urls.iter().map(|url| url.parse().unwrap()).collect()
}

fn doh() -> Doh {
    Doh::new(servers(&["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]))
}

/// A query for `name` (type `qtype`), with an OPT record advertising
/// `udp_size` if given.
fn query(id: u16, name: &str, qtype: u16, udp_size: Option<u16>) -> Vec<u8> {
    let mut message = dns::build_query(id, name, qtype);
    if let Some(size) = udp_size {
        message[11] = 1; // ARCOUNT
        message.extend_from_slice(&[0, 0, 41]);
        message.extend_from_slice(&size.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    }
    message
}

/// The response to `query` (id 0, as a DoH server gives it) with `count`
/// A records of 192.0.2.x.
fn response(query: &[u8], count: u16) -> Vec<u8> {
    let question_end = 12 + query[12..].iter().position(|&b| b == 0).unwrap() + 1 + 4;
    let mut message = query[..question_end].to_vec();
    message[..2].copy_from_slice(&[0, 0]);
    message[2] |= 0x80; // QR
    message[3] |= 0x80; // RA
    message[6..8].copy_from_slice(&count.to_be_bytes());
    message[10..12].copy_from_slice(&[0, 0]);
    for i in 0..count {
        message.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, i as u8]);
    }
    message
}

fn packet(client: &str, server: &str, payload: Vec<u8>) -> Packet {
    UdpPacketBuilder::new(client.parse().unwrap(), server.parse().unwrap()).payload(payload).build()
}

fn job(client: &str, server: &str, payload: Vec<u8>, at: Instant) -> Job {
    let mut addr = Address::default();
    addr.set_outbound(true);
    Job::new(packet(client, server, payload), addr, at)
}

#[test]
fn an_answer_gets_the_client_id_and_must_echo_the_question() {
    let asked = query(0x1234, "Discord.com", TYPE_A, None);
    let got = answer(&asked, &response(&asked, 2)).unwrap();
    assert_eq!(&got[..2], &[0x12, 0x34]);
    assert_eq!(&got[2..], &response(&asked, 2)[2..], "nothing else changes");
    assert_eq!(dns::parse_response_addrs(&got).unwrap().len(), 2);

    let mut with_id = response(&asked, 1);
    with_id[1] = 7;
    let not_a_response = query(0, "discord.com", TYPE_A, None);
    for (bad, why) in [
        (with_id, "another id"),
        (not_a_response, "a query"),
        (response(&query(0, "discord.gg", TYPE_A, None), 1), "another name"),
        (response(&query(0, "discord.com", TYPE_AAAA, None), 1), "another type"),
        (vec![0; 5], "garbage"),
        (response(&asked, 1)[..12].to_vec(), "no question"),
    ] {
        assert!(answer(&asked, &bad).is_err(), "{why}");
    }
    let mut chaos = response(&asked, 0);
    let class = chaos.len() - 1;
    chaos[class] = 3;
    assert!(answer(&asked, &chaos).is_err(), "another class");
}

/// The client takes 512 bytes without EDNS, else what it advertises
/// (512 at least, [`MAX_UDP_ANSWER`], 1232, at most); a larger answer comes back
/// empty and truncated, with the client's id and question.
#[test]
fn answers_are_cut_to_what_the_client_takes_over_udp() {
    let check_truncated = |asked: &[u8], got: &[u8], opt: Option<u16>| {
        assert_eq!(&got[..2], &asked[..2]);
        assert_ne!(got[2] & 0x02, 0, "TC");
        assert_eq!(&got[4..10], &[0, 1, 0, 0, 0, 0], "the question, no answers");
        assert_eq!(
            dns::parse_question(got).unwrap(),
            dns::parse_question(&response(asked, 0))
                .map(|mut q| {
                    q.id = u16::from_be_bytes([asked[0], asked[1]]);
                    q.flags |= 0x0200;
                    q
                })
                .unwrap()
        );
        assert_eq!(dns::extensions(got).unwrap().udp_size.map(|(size, _)| size), opt);
    };
    // A question of 27 bytes and 50 records of 16: 827 bytes.
    let plain = query(1, "a.example", TYPE_A, None);
    assert_eq!(answer(&plain, &response(&plain, 30)).unwrap().len(), 507, "fits 512");
    check_truncated(&plain, &answer(&plain, &response(&plain, 50)).unwrap(), None);
    let edns = query(2, "a.example", TYPE_A, Some(1232));
    assert_eq!(answer(&edns, &response(&edns, 50)).unwrap().len(), 827);
    check_truncated(&edns, &answer(&edns, &response(&edns, 100)).unwrap(), Some(1232));
    let small = query(3, "a.example", TYPE_A, Some(100));
    check_truncated(&small, &answer(&small, &response(&small, 50)).unwrap(), Some(512));
    // However much more a client advertises, the injected packet fits a
    // 1280-byte MTU: 75 records make 1227 bytes, 76 1243.
    assert_eq!(MAX_UDP_ANSWER, 1232);
    let huge = query(4, "a.example", TYPE_A, Some(4096));
    assert_eq!(answer(&huge, &response(&huge, 75)).unwrap().len(), 1227);
    check_truncated(&huge, &answer(&huge, &response(&huge, 76)).unwrap(), Some(MAX_UDP_ANSWER));
}

/// An error answer without a question (RFC 1035 allows it) is given back
/// as the redirect gives it back; any other answer must repeat the
/// question. An answer to another question rejects the message, not the
/// server; one that is not a response with id 0 counts against the server.
#[test]
fn error_answers_without_a_question_are_given_back() {
    let asked = query(0x1234, "a.example", TYPE_A, None);
    let mut refused = response(&asked, 0)[..12].to_vec();
    refused[3] |= 5; // REFUSED
    refused[4..6].copy_from_slice(&[0, 0]);
    let got = answer(&asked, &refused).unwrap();
    assert_eq!(&got[..2], &[0x12, 0x34]);
    assert_eq!(&got[2..], &refused[2..]);
    let mut no_error = refused.clone();
    no_error[3] &= 0xF0;
    assert!(matches!(answer(&asked, &no_error), Err(Failure::Down(_))), "no question, no error");
    let other = response(&query(0, "b.example", TYPE_A, None), 1);
    assert!(matches!(answer(&asked, &other), Err(Failure::Message(_))));
    let mut with_id = refused;
    with_id[1] = 1;
    assert!(matches!(answer(&asked, &with_id), Err(Failure::Down(_))));
}

/// The answer comes from the server the client asked, to its address and
/// port, with valid checksums; the query went out with id 0.
#[test]
fn the_answer_packet_comes_from_the_server_asked() {
    let doh = doh();
    let now = Instant::now();
    for (client, server) in [("10.0.0.2:53000", "192.168.1.1:53"), ("[2001:db8::2]:53000", "[fe80::1]:53")] {
        let asked = query(0xBEEF, "a.example", TYPE_A, Some(1232));
        let job = job(client, server, asked.clone(), now);
        let (reply, url) = doh
            .resolve_with(
                &job,
                || true,
                |_, message, timeout| {
                    assert_eq!(&message[..2], &[0, 0]);
                    assert_eq!(&message[2..], &asked[2..]);
                    assert!(timeout <= TIMEOUT);
                    Ok(response(message, 1))
                },
            )
            .unwrap();
        assert_eq!(url, "https://1.1.1.1/dns-query");
        assert_eq!((reply.src(), reply.dst()), (server.parse().unwrap(), client.parse().unwrap()));
        assert!(reply.info().is_udp() && reply.verify_checksums(), "{client}");
        assert_eq!(reply.payload(), answer(&asked, &response(&asked, 1)).unwrap());
    }
    assert_eq!(doh.stats(now).answered, 2);
}

/// A server that fails hands the query to the next one; after
/// [`STRIKES`] failures in a row it is paused, and queries go to the next
/// one first. A 4xx status does not count against it.
#[test]
fn failing_servers_hand_over_to_the_next_and_are_paused() {
    let doh = doh();
    let now = Instant::now();
    let asked = query(1, "a.example", TYPE_A, None);
    let mut tried = Vec::new();
    let mut ask = |first: Result<(), Failure>| {
        let mut first = Some(first);
        tried.clear();
        let got = doh.resolve_with(
            &job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), Instant::now()),
            || true,
            |s, m, _| {
                tried.push(s.url.clone());
                match first.take() {
                    Some(Err(failure)) => Err(failure),
                    _ => Ok(response(m, 1)),
                }
            },
        );
        got.map(|(_, url)| url.to_string())
    };
    for _ in 0..5 {
        assert_eq!(ask(Err(Failure::Message("HTTP 400".into()))).as_deref(), Some("https://8.8.8.8/dns-query"));
    }
    assert_eq!(doh.stats(now).server.as_deref(), Some("https://1.1.1.1/dns-query"), "4xx: still in use");
    for round in 1..=STRIKES {
        assert_eq!(ask(Err(Failure::Down("timed out".into()))).as_deref(), Some("https://8.8.8.8/dns-query"));
        let in_use = doh.stats(Instant::now()).server;
        let expected = if round < STRIKES { "https://1.1.1.1/dns-query" } else { "https://8.8.8.8/dns-query" };
        assert_eq!(in_use.as_deref(), Some(expected), "round {round}");
    }
    // Paused: queries go to the second server only.
    assert_eq!(ask(Ok(())).as_deref(), Some("https://8.8.8.8/dns-query"));
    assert_eq!(tried, ["https://8.8.8.8/dns-query"]);
    let stats = doh.stats(Instant::now());
    assert_eq!((stats.answered, stats.failed, stats.fallback), (9, 8, 0));
    // A wrong answer counts as a failure as well.
    let wrong = doh.resolve_with(
        &job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), Instant::now()),
        || true,
        |_, m, _| {
            let mut other = response(m, 1);
            other[1] = 9;
            Ok(other)
        },
    );
    assert!(wrong.is_none());
    assert_eq!(doh.stats(Instant::now()).fallback, 1);
}

/// Answers to another question reject the message, not the server; so
/// does a timeout in a request that had less than the whole [`TIMEOUT`],
/// what was left of its query's budget. A timeout with the whole of it
/// counts.
#[test]
fn only_failures_of_the_server_count_against_it() {
    let doh = Doh::new(servers(&["https://1.1.1.1/dns-query"]));
    let asked = query(1, "a.example", TYPE_A, None);
    let other = response(&query(0, "b.example", TYPE_A, None), 1);
    for _ in 0..2 * STRIKES {
        let job = job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), Instant::now());
        assert!(doh.resolve_with(&job, || true, |_, _, _| Ok(other.clone())).is_none());
        let late = Instant::now().checked_sub(BUDGET - TIMEOUT + Duration::from_millis(500)).unwrap();
        let job = self::job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), late);
        let got = doh.resolve_with(
            &job,
            || true,
            |_, _, timeout| {
                assert!(timeout < TIMEOUT);
                Err(Failure::Timeout)
            },
        );
        assert!(got.is_none());
    }
    assert!(doh.stats(Instant::now()).server.is_some(), "still in use");
    for _ in 0..STRIKES {
        let job = job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), Instant::now());
        assert!(doh.resolve_with(&job, || true, |_, _, _| Err(Failure::Timeout)).is_none());
    }
    assert_eq!(doh.stats(Instant::now()).server, None, "paused");
}

/// A stopping engine starts no request.
#[test]
fn no_request_once_the_engine_stops() {
    let doh = doh();
    let job = job("10.0.0.2:5000", "192.168.1.1:53", query(1, "a.example", TYPE_A, None), Instant::now());
    assert!(doh.resolve_with(&job, || false, |_, _, _| panic!("a request while stopping")).is_none());
    assert_eq!(doh.stats(Instant::now()).fallback, 1);
}

/// While every server is paused, queries go to the fallback, but for one a
/// [`PROBE_EVERY`] that tries a server again: an answer ends its pause,
/// a failure renews it.
#[test]
fn paused_servers_are_tried_again_now_and_then() {
    let doh = doh();
    let now = Instant::now();
    for i in 0..2 {
        for _ in 0..STRIKES {
            doh.down(i, now);
        }
    }
    let stats = doh.stats(now);
    assert_eq!(stats.server, None);
    let asked = packet("10.0.0.2:5000", "192.168.1.1:53", query(1, "a.example", TYPE_A, None));
    assert_eq!(doh.submit(&asked, Address::default(), now), Submit::Fallback);
    assert!(doh.order(now).is_empty());
    assert_eq!(doh.stats(now).fallback, 1);
    // A minute later one query tries the first server, and only one.
    let later = now + PROBE_EVERY;
    assert!(doh.available(later));
    assert_eq!(doh.order(later), [0]);
    assert_eq!(doh.order(later), [1], "the next query the second");
    assert!(doh.order(later).is_empty());
    assert!(!doh.available(later));
    // It fails: paused for another PAUSE from then.
    doh.down(0, later);
    assert!(!doh.available(later + PROBE_EVERY - Duration::from_secs(1)));
    assert!(doh.servers[0].health.lock().paused(later + PAUSE - Duration::from_secs(1)));
    // The second one answers: in use again.
    doh.succeeded(1, later);
    assert_eq!(doh.stats(later).server.as_deref(), Some("https://8.8.8.8/dns-query"));
    assert_eq!(doh.order(later), [1]);
    // After the pause the first is back, first, but one failure pauses it again.
    let after = later + PAUSE;
    assert_eq!(doh.order(after), [0, 1]);
    doh.down(0, after);
    assert_eq!(doh.order(after), [1]);
}

/// No server answers within the query's budget: it goes to the fallback,
/// and a query older than the budget tries no server at all.
#[test]
fn queries_without_an_answer_go_to_the_fallback() {
    let doh = doh();
    let now = Instant::now();
    let asked = query(1, "a.example", TYPE_A, None);
    let mut calls = 0;
    let got = doh.resolve_with(
        &job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), now),
        || true,
        |_, _, _| {
            calls += 1;
            Err(Failure::Down("connection refused".into()))
        },
    );
    assert!(got.is_none());
    assert_eq!(calls, 2, "every server once");
    let old = Instant::now().checked_sub(BUDGET).unwrap();
    let got = doh.resolve_with(
        &job("10.0.0.2:5000", "192.168.1.1:53", asked, old),
        || true,
        |_, _, _| panic!("no time left for a request"),
    );
    assert!(got.is_none());
    let stats = doh.stats(Instant::now());
    assert_eq!((stats.answered, stats.failed, stats.fallback), (0, 2, 2));
}

/// A query is taken once until it is done; a retransmission meanwhile is
/// answered by its answer. The queue is bounded, and what does not fit,
/// is not a query or is too long goes to the fallback.
#[test]
fn queries_are_taken_once_and_the_queue_is_bounded() {
    let doh = doh();
    let now = Instant::now();
    let addr = Address::default();
    let asked = packet("10.0.0.2:5000", "192.168.1.1:53", query(7, "a.example", TYPE_A, None));
    assert_eq!(doh.submit(&asked, addr, now), Submit::Queued);
    assert_eq!(doh.submit(&asked, addr, now), Submit::InFlight);
    let other_server = packet("10.0.0.2:5000", "8.8.8.8:53", query(7, "a.example", TYPE_A, None));
    assert_eq!(doh.submit(&other_server, addr, now), Submit::Queued);
    // The same id for another question is another query.
    let other_question = packet("10.0.0.2:5000", "192.168.1.1:53", query(7, "a.example", TYPE_AAAA, None));
    assert_eq!(doh.submit(&other_question, addr, now), Submit::Queued);
    let job = doh.next(Duration::ZERO).unwrap();
    assert_eq!(job.packet.as_bytes(), asked.as_bytes());
    assert_eq!(doh.submit(&asked, addr, now), Submit::InFlight, "not done yet");
    doh.done(&job);
    assert_eq!(doh.submit(&asked, addr, now), Submit::Queued);
    // A thread that died: the entry goes stale.
    let stale = now + BUDGET + TIMEOUT + Duration::from_secs(1);
    assert_eq!(doh.submit(&other_server, addr, stale), Submit::Queued);

    let mut answer = query(8, "a.example", TYPE_A, None);
    answer[2] |= 0x80;
    let not_a_query = packet("10.0.0.2:5000", "192.168.1.1:53", answer);
    let too_long =
        packet("10.0.0.2:5000", "192.168.1.1:53", [query(9, "a.example", TYPE_A, None), vec![0; MAX_QUERY]].concat());
    assert_eq!(doh.submit(&not_a_query, addr, now), Submit::Fallback);
    assert_eq!(doh.submit(&too_long, addr, now), Submit::Fallback);
    // Four wait in the queue.
    let mut queued = 4;
    for id in 100.. {
        let q = packet("10.0.0.2:5000", "192.168.1.1:53", query(id, "a.example", TYPE_A, None));
        match doh.submit(&q, addr, now) {
            Submit::Queued => queued += 1,
            other => {
                assert_eq!(other, Submit::Fallback);
                break;
            }
        }
    }
    assert_eq!(queued, QUEUE);
    assert_eq!(doh.stats(now).fallback, 3);
}

/// The resolver only knows the addresses of the profile's entries.
#[test]
fn servers_are_reached_at_their_configured_addresses() {
    use ureq::unversioned::resolver::Resolver;
    let list = servers(&["https://1.1.1.1/dns-query", "https://dns.example:8443/q#192.0.2.53,2001:db8::53"]);
    let addresses = Addresses(
        list.iter()
            .map(|s| ((s.host.clone(), s.port), s.addrs.iter().map(|&ip| SocketAddr::new(ip, s.port)).collect()))
            .collect(),
    );
    let config = ureq::config::Config::default();
    let resolve = |uri: &str| -> Result<Vec<SocketAddr>, ureq::Error> {
        let timeout = ureq::unversioned::transport::NextTimeout {
            after: ureq::unversioned::transport::time::Duration::from_secs(1),
            reason: ureq::Timeout::Global,
            per_read: None,
            per_write: None,
        };
        addresses.resolve(&uri.parse().unwrap(), &config, timeout).map(|addrs| addrs.iter().copied().collect())
    };
    assert_eq!(resolve("https://1.1.1.1/dns-query").unwrap(), ["1.1.1.1:443".parse().unwrap()]);
    assert_eq!(
        resolve("https://DNS.example:8443/q").unwrap(),
        ["192.0.2.53:8443".parse().unwrap(), "[2001:db8::53]:8443".parse().unwrap()]
    );
    assert!(matches!(resolve("https://dns.example/q"), Err(ureq::Error::HostNotFound)), "another port");
    assert!(matches!(resolve("https://example.com/"), Err(ureq::Error::HostNotFound)));
}

/// Asks the real servers of the defaults (needs the Internet).
#[test]
#[ignore = "needs the Internet: posts queries to 1.1.1.1 and 8.8.8.8"]
fn real_servers_answer() {
    for url in fastdpi_config::DnsConfig::default().doh {
        let doh = Doh::new(servers(&[&url]));
        let asked = query(0x4242, "example.com", TYPE_A, Some(1232));
        let job = job("10.0.0.2:5000", "192.168.1.1:53", asked.clone(), Instant::now());
        // Twice: the second goes over the connection the first left open.
        for _ in 0..2 {
            let (reply, _) = doh.resolve(&job, || true).unwrap_or_else(|| panic!("{url} did not answer"));
            assert_eq!(&reply.payload()[..2], &[0x42, 0x42]);
            assert!(!dns::parse_response_addrs(reply.payload()).unwrap().is_empty(), "{url}");
        }
    }
}
