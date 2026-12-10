use fastdpi_desync::presets;
use fastdpi_desync::{
    Action, Cutoff, FakeOpts, FakePayload, FlowPosition, Fooling, MAX_PLAN_FAKES, MAX_PLAN_PACKETS, Marker, Pos,
    Strategy, TtlSpec,
};

fn parse(s: &str) -> Strategy {
    s.parse().unwrap_or_else(|e| panic!("'{s}': {e}"))
}

fn error(s: &str) -> (usize, String) {
    let e = s.parse::<Strategy>().expect_err(s);
    (e.column, e.msg)
}

#[test]
fn documented_examples_parse() {
    for text in [
        "fake(ttl=auto) disorder(2)",
        "fake(fooling=badseq|badsum, repeat=2) split(1, midsni)",
        "fakedsplit(midsni, fooling=md5sig)",
        "hostcase hostmixcase split(host+1)",
        "drop",
        "fake(fooling=badseq) fakeddisorder(sni+1, fooling=badseq) ipfrag(24)",
        "hostspace",
        "pass",
        "",
        "   ",
    ] {
        parse(text);
    }
}

#[test]
fn positions() {
    let cases = [
        ("2", Pos::abs(2)),
        ("-5", Pos::abs(-5)),
        ("0", Pos::abs(0)),
        ("sni", Pos::marker(Marker::Sni, 0)),
        ("sni+1", Pos::marker(Marker::Sni, 1)),
        ("midsni-2", Pos::marker(Marker::MidSni, -2)),
        ("endsni", Pos::marker(Marker::EndSni, 0)),
        ("sniext+4", Pos::marker(Marker::SniExt, 4)),
        ("host", Pos::marker(Marker::Host, 0)),
        ("midhost", Pos::marker(Marker::MidHost, 0)),
        ("endhost-1", Pos::marker(Marker::EndHost, -1)),
        ("method+2", Pos::marker(Marker::Method, 2)),
        ("SNI+1", Pos::marker(Marker::Sni, 1)),
    ];
    for (text, pos) in cases {
        assert_eq!(text.parse::<Pos>().unwrap(), pos, "{text}");
        let canonical = pos.to_string();
        assert_eq!(canonical.parse::<Pos>().unwrap(), pos);
    }
    assert_eq!(Pos::marker(Marker::Sni, 1).to_string(), "sni+1");
    assert_eq!(Pos::marker(Marker::MidSni, -2).to_string(), "midsni-2");
    assert_eq!(Pos::abs(-5).to_string(), "-5");
    for bad in ["", "sni+", "sni+x", "foo", "+5", "sni++1", "99999999999", "1.5", "mid sni"] {
        assert!(bad.parse::<Pos>().is_err(), "{bad:?} should not parse");
    }
}

#[test]
fn fake_defaults_and_normalization() {
    let plain = parse("fake");
    assert_eq!(plain.actions, [Action::Fake(FakeOpts::default())]);
    assert_eq!(parse("fake(ttl=auto, fooling=ttl, repeat=1, payload=auto)"), plain);
    assert_eq!(parse("fake()"), plain);

    // An explicit ttl implies ttl fooling; lists are sorted and deduplicated.
    let Action::Fake(opts) = &parse("fake(fooling=badsum|badsum, ttl=4)").actions[0] else { panic!() };
    assert_eq!(opts.fooling, [Fooling::Ttl, Fooling::BadSum]);
    assert_eq!(opts.ttl, Some(TtlSpec::Fixed(4)));

    // ttl fooling without a value means auto.
    let Action::Fake(opts) = &parse("fake(fooling=md5sig|ttl)").actions[0] else { panic!() };
    assert_eq!(opts.ttl, Some(TtlSpec::AUTO));
    assert_eq!(opts.fooling, [Fooling::Ttl, Fooling::Md5Sig]);

    // No ttl fooling: no ttl.
    let Action::Fake(opts) = &parse("fake(fooling=badseq)").actions[0] else { panic!() };
    assert_eq!(opts.ttl, None);

    let Action::Fake(opts) = &parse("fake(ttl=auto:-2:4:16, repeat=5, payload=sni:Example.COM)").actions[0] else {
        panic!()
    };
    assert_eq!(opts.ttl, Some(TtlSpec::AutoDelta { delta: -2, min: 4, max: 16 }));
    assert_eq!(opts.repeat, 5);
    assert_eq!(opts.payload, FakePayload::Sni("example.com".into()));

    // The explicit form keeps its meaning, also when it spells out the old
    // default: only the bare `auto` scales the margin.
    let Action::Fake(opts) = &parse("fake(ttl=auto:-1:3:20)").actions[0] else { panic!() };
    assert_eq!(opts.ttl, Some(TtlSpec::AutoDelta { delta: -1, min: 3, max: 20 }));
    assert_eq!(parse("fake(ttl=AUTO)").to_string(), "fake");

    let Action::Fake(opts) = &parse("fake(payload=hex:16030100FF)").actions[0] else { panic!() };
    assert_eq!(opts.payload, FakePayload::Hex(vec![0x16, 0x03, 0x01, 0x00, 0xff]));
}

#[test]
fn canonical_printing() {
    let cases = [
        ("fake(ttl=auto) disorder(2)", "fake disorder(2)"),
        ("fake(ttl=4,fooling=badsum)", "fake(ttl=4, fooling=ttl|badsum)"),
        (
            "fake(fooling=badseq|badsum, repeat=2) split(1, midsni)",
            "fake(fooling=badsum|badseq, repeat=2) split(1, midsni)",
        ),
        ("fakedsplit( midsni , fooling = md5sig )", "fakedsplit(midsni, fooling=md5sig)"),
        ("  hostcase   hostmixcase\tsplit(host+1)  ", "hostcase hostmixcase split(host+1)"),
        ("fakeddisorder(1)", "fakeddisorder(1)"),
        ("fake(payload=hex:AbCd)", "fake(payload=hex:abcd)"),
        ("fake(ttl=auto:-1:3:20)", "fake(ttl=auto:-1:3:20)"),
        ("fake(ttl=auto:2:1:9)", "fake(ttl=auto:2:1:9)"),
        ("ipfrag(sni-3)", "ipfrag(sni-3)"),
        ("SPLIT(SNI+1)", "split(sni+1)"),
        ("split(1) seqovl(336)", "split(1) seqovl(336)"),
        ("fake(fooling=ts|badseq)", "fake(fooling=badseq|ts)"),
        (
            "fake(fooling=badseq, tlsmod=dupsid|rnd|rnd, tlsrec=sni)",
            "fake(fooling=badseq, tlsmod=rnd|dupsid, tlsrec=sni)",
        ),
        ("fakeddisorder(1, tlsmod=padencap)", "fakeddisorder(1, tlsmod=padencap)"),
        ("", ""),
    ];
    for (input, expected) in cases {
        let printed = parse(input).to_string();
        assert_eq!(printed, expected, "{input}");
        assert_eq!(parse(&printed), parse(input), "re-parse of {printed}");
    }
}

#[test]
fn printing_is_idempotent_for_presets() {
    let all = [presets::tls_candidates(), presets::http_candidates(), presets::quic_candidates()].concat();
    for strategy in all {
        let printed = strategy.to_string();
        let reparsed = parse(&printed);
        assert_eq!(reparsed, strategy, "{printed}");
        assert_eq!(reparsed.to_string(), printed);
        strategy.validate().unwrap();
    }
}

#[test]
fn preset_sizes_and_coverage() {
    let tls = presets::tls_candidates();
    assert!((25..=50).contains(&tls.len()), "{} TLS candidates", tls.len());
    let text: Vec<String> = tls.iter().map(ToString::to_string).collect();
    for needle in ["split(1)", "split(2)", "split(sni+1)", "split(midsni)", "disorder(1)", "ipfrag", "fakedsplit"] {
        assert!(text.iter().any(|t| t.contains(needle)), "missing {needle}");
    }
    for fooling in ["badsum", "badseq", "md5sig", "datanoack"] {
        assert!(text.iter().any(|t| t.contains(fooling)), "missing {fooling}");
    }
    for ttl in 3..=8 {
        assert!(text.iter().any(|t| t.contains(&format!("ttl={ttl}"))), "missing ttl={ttl}");
    }
    assert!(
        text.iter().any(|t| t.starts_with("fake ") || t.contains("fake split") || t == "fake"),
        "missing ttl=auto fake"
    );
    assert!(!presets::http_candidates().is_empty());
    let quic = presets::quic_candidates();
    assert!(quic.last().unwrap().is_drop(), "drop is the last resort");
    assert!(quic.iter().all(|s| s.segmentation().is_none()), "segmentation means nothing for UDP");
}

#[test]
fn md5_only_candidates_come_after_the_ttl_limited_fakes() {
    // The tuner stops at the first candidate that works and the winner
    // leads the tuned chain. An MD5-only fake breaks every Windows server,
    // so it must not win over a TTL-limited fake that works as well.
    for candidates in [presets::tls_candidates(), presets::http_candidates()] {
        let ttl_fake = |s: &Strategy| {
            s.actions.iter().any(|a| matches!(a, Action::Fake(fake) if fake.has(Fooling::Ttl)))
                && !s.actions.iter().any(|a| matches!(a, Action::IpFrag(_)))
        };
        let last_ttl = candidates.iter().rposition(ttl_fake).unwrap();
        let first_md5 = candidates.iter().position(Strategy::md5_only_fakes).unwrap();
        assert!(first_md5 > last_ttl, "{} comes before {}", candidates[first_md5], candidates[last_ttl]);
    }
}

#[test]
fn the_field_tested_openers_are_candidates() {
    // `universal`'s first level (t6 in docs/field-tests.md, joint best
    // there) and GoodbyeDPI -5 as it sends it (its second), both
    // TTL-limited: the first TTL-limited fakes tried, in that order, and
    // before any fake only an MD5 option protects.
    let tls = presets::tls_candidates();
    let at = |text: &str| tls.iter().position(|s| *s == parse(text)).unwrap_or_else(|| panic!("missing {text}"));
    let opener = at("fake(ttl=auto, fooling=md5sig) split(1)");
    let goodbyedpi = at("fake(ttl=auto) disorder(2)");
    let ttl_fake = |s: &Strategy| s.actions.iter().any(|a| matches!(a, Action::Fake(fake) if fake.has(Fooling::Ttl)));
    assert_eq!(tls.iter().position(ttl_fake), Some(opener), "{}", tls[opener]);
    assert_eq!(goodbyedpi, opener + 1, "{}", tls[goodbyedpi]);
    assert!(goodbyedpi < tls.iter().position(Strategy::md5_only_fakes).unwrap());
    assert!(!tls[opener].md5_only_fakes() && !tls[goodbyedpi].md5_only_fakes());
}

#[test]
fn structural_rules() {
    assert_eq!(error("split(1) disorder(2)").0, 9);
    assert!(error("split(1) disorder(2)").1.contains("only one"));
    assert!(error("fakedsplit(1) split(2)").1.contains("only one"));
    assert_eq!(error("drop split(1)").0, 0);
    assert!(error("pass fake").1.contains("only action"));
    assert!(error("ipfrag(1) ipfrag(2)").1.contains("only one ipfrag"));
    assert!(error("split").1.contains("at least one position"));
    assert!(error("split()").1.contains("at least one position"));
    assert!(error("ipfrag").1.contains("exactly one"));
    assert!(error("ipfrag(1, 2)").1.contains("exactly one"));
}

#[test]
fn a_strategy_cannot_plan_more_than_the_packet_caps() {
    assert_eq!((MAX_PLAN_FAKES, MAX_PLAN_PACKETS), (32, 64));
    // Fakes add up across actions; the error points at the one that
    // goes over.
    parse("fake(repeat=20) fake(repeat=12)");
    let (column, msg) = error("fake(repeat=20) fake(repeat=13)");
    assert_eq!(column, 16);
    assert!(msg.contains("fake packets"), "{msg}");
    // What a plugin could return within its 4096-byte limit.
    let flood = vec!["fake(repeat=20)"; 256].join(" ");
    assert!(error(&flood).1.contains("fake packets"));
    // A faked split sends `repeat` fakes in front of every segment.
    parse("fakedsplit(1, repeat=16)");
    assert!(error("fakedsplit(1, 2, repeat=11)").1.contains("fake packets"));
    assert!(error("fake(repeat=6) fakeddisorder(1, repeat=14)").1.contains("fake packets"));
    // Segments (and the extra fragment) count toward the total.
    let positions = |n: usize| (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    parse(&format!("split({})", positions(63)));
    assert!(error(&format!("split({})", positions(64))).1.contains("packets"));
    assert!(error(&format!("split({}) ipfrag(8)", positions(63))).1.contains("packets"));
    assert!(error(&format!("fake(repeat=20) disorder({})", positions(44))).1.contains("packets"));
    // Hand-built strategies are held to the same caps.
    let fake = Action::Fake(FakeOpts { repeat: 20, ..FakeOpts::default() });
    let built = Strategy { actions: vec![fake; 3] };
    assert_eq!(built.validate().unwrap_err().column, 1);
}

#[test]
fn argument_errors_point_at_the_argument() {
    assert_eq!(error("split(1) frobnicate"), (9, error("frobnicate").1));
    assert!(error("frobnicate").1.contains("unknown action 'frobnicate'"));
    assert_eq!(error("split(1").0, 5);
    assert!(error("split(1").1.contains("missing ')'"));
    assert_eq!(error("split(1, bogus)").0, 9);
    assert_eq!(error("split(1,,2)").0, 8);
    assert_eq!(error("split(1)x").0, 8);
    assert_eq!(error("fake(1)").0, 5);
    assert_eq!(error("split(ttl=3)").0, 6);
    assert_eq!(error("fake(colour=red)").0, 5);
    assert_eq!(error("hostcase(1)").0, 9);
    assert!(error("fake(repeat=21)").1.contains("repeat"));
    assert!(error("fake(repeat=0)").1.contains("repeat"));
    assert!(error("fake(repeat=x)").1.contains("repeat"));
    assert!(error("fake(ttl=0)").1.contains("ttl"));
    assert!(error("fake(ttl=256)").1.contains("ttl"));
    assert!(error("fake(ttl=auto:1:9:3)").1.contains("larger"));
    assert!(error("fake(ttl=auto:1:0:3)").1.contains("at least 1"));
    assert!(error("fake(ttl=auto:1:3)").1.contains("auto:<delta>"));
    assert!(error("fake(fooling=)").1.contains("unknown fooling"));
    assert!(error("fake(fooling=ttl|nope)").1.contains("unknown fooling"));
    assert!(error("fake(payload=hex:abc)").1.contains("even"));
    assert!(error("fake(payload=hex:zz)").1.contains("invalid hex"));
    assert!(error("fake(payload=sni:)").1.contains("host name"));
    assert!(error("fake(payload=sni:bad host)").1.contains("host name"));
    assert!(error(&format!("fake(payload=hex:{})", "00".repeat(1401))).1.contains("longer"));
    assert!(error("fake(payload=gzip)").1.contains("invalid fake payload"));
    assert!(error("seqovl(10)").1.contains("needs a split"));
    assert!(error("disorder(1) seqovl(10)").1.contains("needs a split"));
    assert!(error("split(1) seqovl(0)").1.contains("between 1 and 1000"));
    assert!(error("split(1) seqovl(5000)").1.contains("between 1 and 1000"));
    assert!(error("split(1) seqovl(x)").1.contains("byte count"));
    assert!(error("split(1) seqovl(1) seqovl(2)").1.contains("only one seqovl"));
    assert!(error("fake(tlsmod=shiny)").1.contains("unknown tlsmod"));
    assert!(error("fake(tlsrec=nowhere)").1.contains("unknown position"));
    assert!(error("(1)").1.contains("expected an action"));
    // Column in the message is 1-based for humans.
    let e = "split(1) frobnicate".parse::<Strategy>().unwrap_err();
    assert!(e.to_string().starts_with("invalid strategy at column 10:"), "{e}");
}

#[test]
fn predicates() {
    assert!(parse("").is_noop());
    assert!(parse("pass").is_noop());
    assert!(!parse("drop").is_noop());
    assert!(parse("drop").is_drop());
    assert!(!parse("fake").is_drop());
    assert!(parse("fake split(1)").uses_fakes());
    assert!(parse("fakedsplit(1)").uses_fakes());
    assert!(!parse("disorder(1) ipfrag(8)").uses_fakes());
    assert_eq!(parse("fake disorder(1)").segmentation(), Some(&Action::Disorder(vec![Pos::abs(1)])));
}

#[test]
fn fakes_only_an_md5_option_protects() {
    // Windows servers accept such fakes as stream data.
    for text in [
        "fake(fooling=md5sig) split(1)",
        "fake(fooling=md5sig) disorder(1, midsld)",
        "fakedsplit(midsld, fooling=md5sig)",
        "fakeddisorder(1, fooling=md5sig|ts)",
        "fake(ttl=auto) fake(fooling=md5sig) split(1)",
    ] {
        assert!(parse(text).md5_only_fakes(), "{text}");
    }
    for text in [
        "fake(ttl=auto, fooling=md5sig) split(1)",
        "fake(fooling=badseq|md5sig) disorder(1)",
        "fake(fooling=md5sig|badsum) disorder(1)",
        "fake(fooling=md5sig|datanoack) disorder(1)",
        "fake(ttl=auto) disorder(2)",
        "split(1)",
        "",
    ] {
        assert!(!parse(text).md5_only_fakes(), "{text}");
    }
}

#[test]
fn validate_catches_hand_built_mistakes() {
    let no_fooling = FakeOpts { ttl: None, fooling: vec![], ..FakeOpts::default() };
    assert!(Strategy { actions: vec![Action::Fake(no_fooling)] }.validate().is_err());
    let ttl_without_value = FakeOpts { ttl: None, ..FakeOpts::default() };
    assert!(Strategy { actions: vec![Action::Fake(ttl_without_value)] }.validate().is_err());
    let two_splits = Strategy { actions: vec![Action::Split(vec![Pos::abs(1)]), Action::Disorder(vec![Pos::abs(2)])] };
    assert_eq!(two_splits.validate().unwrap_err().column, 1);
    assert!(Strategy::default().validate().is_ok());
}

#[test]
fn serde_uses_the_text_form() {
    let strategy = parse("fake(fooling=badseq) disorder(1, midsni)");
    let json = serde_json::to_string(&strategy).unwrap();
    assert_eq!(json, "\"fake(fooling=badseq) disorder(1, midsni)\"");
    assert_eq!(serde_json::from_str::<Strategy>(&json).unwrap(), strategy);
    assert!(serde_json::from_str::<Strategy>("\"split(\"").is_err());
}

#[test]
fn cutoff_parses_prints_and_validates() {
    let strategy = parse("fake split(1) cutoff(d3)");
    assert_eq!(strategy.cutoff(), Some(Cutoff::Data(3)));
    assert_eq!(strategy.to_string(), "fake split(1) cutoff(d3)");
    assert_eq!(parse("cutoff(3) split(1)").to_string(), "cutoff(d3) split(1)", "a bare number counts data packets");
    assert_eq!(parse("split(1) CUTOFF(S1000)").cutoff(), Some(Cutoff::Seq(1000)));
    assert_eq!(parse("split(1) cutoff(s1000)").to_string(), "split(1) cutoff(s1000)");
    assert_eq!(parse("split(1)").cutoff(), None);
    assert!(parse("cutoff(d5)").is_noop(), "nothing to limit");

    for (text, needle) in [
        ("split(1) cutoff(n3)", "not supported"),
        ("split(1) cutoff(d1)", "never applies"),
        ("split(1) cutoff(s0)", "never applies"),
        ("split(1) cutoff()", "exactly one limit"),
        ("split(1) cutoff(d3, s9)", "exactly one limit"),
        ("split(1) cutoff(x3)", "invalid cutoff"),
        ("split(1) cutoff(d99999999999)", "invalid cutoff"),
        ("split(1) cutoff(d3) cutoff(d4)", "only one cutoff"),
        ("drop cutoff(d3)", "only action"),
    ] {
        let err = text.parse::<Strategy>().unwrap_err();
        assert!(err.msg.contains(needle), "{text}: {err}");
    }
    let err = "split(1) cutoff(d1)".parse::<Strategy>().unwrap_err();
    assert_eq!(err.column, "split(1) cutoff(".len(), "points at the limit");
}

#[test]
fn cutoff_counts_like_zapret() {
    let at = |data_packet, rel_seq| FlowPosition { data_packet, rel_seq };
    // "less than N", counted from 1.
    assert!(Cutoff::Data(2).allows(at(1, 1)));
    assert!(!Cutoff::Data(2).allows(at(2, 1)));
    assert!(Cutoff::Seq(1000).allows(at(9, 999)));
    assert!(!Cutoff::Seq(1000).allows(at(1, 1000)));
}
