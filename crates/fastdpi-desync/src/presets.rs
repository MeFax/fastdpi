//! Curated strategy candidates for the auto-tuner, ordered from the least
//! invasive / most compatible to the most aggressive. Every entry must parse.

use crate::Strategy;

/// TLS (HTTPS over TCP) candidates. Should include, among others, plain
/// splits/disorders at 1, 2, sni+1, midsni; ttl-fooled fakes with fixed TTLs
/// 3..8 and auto; badsum / badseq / md5sig / datanoack fakes; faked splits;
/// and ipfrag variants. 25-40 entries.
pub fn tls_candidates() -> Vec<Strategy> {
    parse_all(TLS)
}

/// Plain HTTP candidates (host tampering + splits + fakes).
pub fn http_candidates() -> Vec<Strategy> {
    parse_all(HTTP)
}

/// QUIC candidates (fakes with repeats, ipfrag, drop as last resort).
pub fn quic_candidates() -> Vec<Strategy> {
    parse_all(QUIC)
}

fn parse_all(list: &[&str]) -> Vec<Strategy> {
    list.iter()
        .map(|text| {
            text.parse()
                .unwrap_or_else(|e| panic!("built-in strategy {text:?}: {e}"))
        })
        .collect()
}

const TLS: &[&str] = &[
    // Plain segmentation: cheapest and least likely to break anything.
    "split(1)",
    "split(2)",
    "split(sni+1)",
    "split(midsni)",
    "disorder(1)",
    "disorder(2)",
    "disorder(sni+1)",
    "disorder(midsni)",
    "split(1, midsni)",
    "disorder(1, midsni)",
    // TTL-fooled fakes, fixed and auto.
    "fake(ttl=auto) split(2)",
    "fake(ttl=3) split(2)",
    "fake(ttl=4) split(2)",
    "fake(ttl=5) split(2)",
    "fake(ttl=6) split(2)",
    "fake(ttl=7) split(2)",
    "fake(ttl=8) split(2)",
    // Alternative fooling methods.
    "fake(fooling=badsum) split(2)",
    "fake(fooling=badseq) split(2)",
    "fake(fooling=md5sig) split(2)",
    "fake(fooling=datanoack) split(2)",
    "fake(ttl=auto, fooling=ttl|badseq) disorder(2)",
    // Fakes interleaved with the real segments.
    "fakedsplit(midsni)",
    "fakedsplit(midsni, fooling=md5sig)",
    "fakedsplit(sni+1, fooling=badseq|badsum)",
    "fakeddisorder(1, midsni)",
    "fakeddisorder(1, midsni, fooling=md5sig)",
    // Combined and increasingly aggressive.
    "fake(fooling=badseq|badsum) disorder(2)",
    "fake(ttl=auto, repeat=2) fake(fooling=badseq|badsum) disorder(1, midsni)",
    "fake(fooling=md5sig, repeat=2) disorder(1, midsni)",
    "fake(ttl=auto, repeat=3) ipfrag(24)",
    "fake(fooling=badseq, repeat=3) ipfrag(24)",
    "ipfrag(24)",
    "fake(ttl=auto, repeat=4) fakedsplit(sni+1, fooling=md5sig)",
];

const HTTP: &[&str] = &[
    "split(host+1)",
    "split(method+2)",
    "disorder(host+1)",
    "hostcase split(host+1)",
    "hostmixcase split(host+1)",
    "hostspace split(host+1)",
    "hostcase hostspace split(host+1)",
    "hostmixcase hostspace split(method+2)",
    "hostcase disorder(host+1)",
    "hostmixcase disorder(host+1)",
    "fake(ttl=auto) split(host+1)",
    "fake(fooling=badsum) split(host+1)",
    "fake(fooling=badseq) disorder(host+1)",
    "hostcase fake(ttl=auto) disorder(host+1)",
    "hostmixcase hostspace fake(fooling=badsum) disorder(host+1)",
    "fakedsplit(host+1)",
    "fakeddisorder(host+1)",
    "fake(ttl=auto, repeat=2) disorder(1, host+1)",
];

const QUIC: &[&str] = &[
    "fake(ttl=auto, repeat=2)",
    "fake(ttl=3, repeat=2)",
    "fake(ttl=6, repeat=2)",
    "fake(ttl=auto, repeat=4)",
    "fake(ttl=auto, repeat=6)",
    "fake(fooling=badsum, repeat=2)",
    "fake(fooling=badsum, repeat=4)",
    "fake(ttl=auto, fooling=ttl|badsum, repeat=2)",
    "fake(fooling=badsum, repeat=2) ipfrag(24)",
    "ipfrag(24)",
    "fake(ttl=auto, repeat=2) ipfrag(24)",
    "fake(ttl=auto, repeat=4) ipfrag(24)",
    "drop",
];
