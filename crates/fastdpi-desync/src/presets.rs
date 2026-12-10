//! Curated strategy candidates for the auto-tuner, ordered from the least
//! invasive / most compatible to the most aggressive. Every entry must parse.
//!
//! The order matters: the tuner stops at the first candidate that works, so
//! cheap, side-effect-free tricks (plain segmentation) come before fakes,
//! fakes every server rejects come before ones that depend on the path
//! (TTL), fakes that only a TCP MD5 option protects come after both (Linux
//! and BSD drop them, but a Windows server takes them as data, see
//! [`crate::Strategy::md5_only_fakes`]), and IP fragmentation, which some
//! networks drop outright, is last.

use crate::Strategy;

/// TLS (HTTPS over TCP) candidates. Should include, among others, plain
/// splits/disorders at 1, 2, sni+1, midsni, midsld; ttl-fooled fakes with fixed TTLs
/// 3..8 and auto; badsum / badseq / md5sig / datanoack fakes; faked splits;
/// and ipfrag variants. 25-50 entries.
pub fn tls_candidates() -> Vec<Strategy> {
    parse_all(&[
        // Segmentation only: no fakes, works against stateless DPI.
        "split(1)",
        "split(2)",
        "split(sni+1)",
        "split(midsni)",
        "split(1, midsni)",
        "disorder(1)",
        "disorder(2)",
        "disorder(sni+1)",
        "disorder(midsni)",
        "disorder(1, midsni)",
        // Cut inside the second-level domain (zapret's `1,midsld`), so no
        // segment carries the registered name whole.
        "disorder(1, midsld)",
        // Sequence overlap: decoy bytes before the window, discarded by the
        // server (zapret's split-seqovl; 681 is a common choice there).
        "split(1) seqovl(1)",
        "split(1) seqovl(681)",
        // Fakes every server rejects, whatever the path.
        "fake(fooling=badseq) split(1)",
        "fake(fooling=badseq) disorder(1)",
        "fake(fooling=badsum) split(1)",
        "fake(fooling=datanoack) disorder(1)",
        "fake(fooling=badseq, repeat=3) disorder(1, midsni)",
        "fake(fooling=badseq|md5sig, payload=sni:www.google.com) disorder(sni+1)",
        "fake(fooling=badseq, tlsmod=rnd|dupsid) split(1)",
        "fake(fooling=badseq, tlsrec=sni) disorder(1)",
        "fake(fooling=badseq, tlsmod=rnd|dupsid|padencap) disorder(1)",
        "fake(fooling=badseq, tlsmod=rndsni) split(1) seqovl(681)",
        // Fakes that must expire between the DPI box and the server.
        // `universal`'s first level, the field tests' joint best (t6 in
        // docs/field-tests.md): an MD5 option as well, so a fake that
        // reaches a Linux or BSD server is dropped there.
        "fake(ttl=auto, fooling=md5sig) split(1)",
        // GoodbyeDPI -5 as it sends it, `universal`'s second level.
        "fake(ttl=auto) disorder(2)",
        "fake disorder(1)",
        "fake split(midsni)",
        "fake(ttl=3) disorder(1)",
        "fake(ttl=4) disorder(1)",
        "fake(ttl=5) disorder(1)",
        "fake(ttl=6) disorder(1)",
        "fake(ttl=7) disorder(1)",
        "fake(ttl=8) disorder(1)",
        "fake(fooling=ttl|badsum, repeat=2) disorder(midsni)",
        "fake(fooling=badsum, tlsmod=padencap, repeat=2) disorder(midsni)",
        // Fakes only a TCP MD5 option protects: Linux and BSD servers drop
        // them, Windows servers take them as data. Auto mode keeps them away
        // from servers that look like Windows; the tuner skips them for one.
        "fake(fooling=md5sig) split(1)",
        // Every real segment shadowed by a fake one.
        "fakedsplit(1, fooling=badseq)",
        "fakedsplit(midsni, fooling=md5sig)",
        "fakedsplit(midsld, fooling=badseq)",
        "fakeddisorder(1, fooling=badseq)",
        "fakeddisorder(midsni)",
        "fake(fooling=badseq, repeat=6) fakeddisorder(sni+1, fooling=badseq)",
        // IP fragmentation: very effective where it is not filtered.
        "ipfrag(8)",
        "ipfrag(sni)",
        "fake(fooling=badseq) ipfrag(24)",
        "fake(repeat=3) split(1) ipfrag(sni)",
    ])
}

/// Plain HTTP candidates (host tampering + splits + fakes).
pub fn http_candidates() -> Vec<Strategy> {
    parse_all(&[
        "hostcase",
        "hostspace",
        "hostmixcase",
        "split(host+1)",
        "split(method+2)",
        "split(host+1) seqovl(20)",
        "hostcase split(host+1)",
        "hostcase hostspace split(midhost)",
        "hostcase split(midsld)",
        "disorder(host+1)",
        "disorder(method+2, midhost)",
        "fake(fooling=badseq) split(host+1)",
        "fake split(host+1)",
        "fake(fooling=md5sig) disorder(midhost)",
        "fakedsplit(midhost, fooling=badseq)",
        "hostmixcase fake(fooling=badseq, repeat=3) fakeddisorder(host+1, fooling=badseq)",
        "ipfrag(host)",
    ])
}

/// QUIC candidates (fakes with repeats, ipfrag, drop as last resort).
pub fn quic_candidates() -> Vec<Strategy> {
    parse_all(&[
        "fake(fooling=badsum)",
        "fake(fooling=badsum, repeat=4)",
        "fake",
        "fake(repeat=3)",
        "fake(repeat=6)",
        "fake(ttl=4, repeat=6)",
        "fake(fooling=ttl|badsum, repeat=6)",
        "fake(payload=random, repeat=4)",
        "fake(payload=sni:www.microsoft.com, repeat=4)",
        "ipfrag(8)",
        "fake(repeat=4) ipfrag(8)",
        // Blocking QUIC makes browsers fall back to TLS over TCP, where the
        // TCP strategies take over.
        "drop",
    ])
}

fn parse_all(texts: &[&str]) -> Vec<Strategy> {
    texts.iter().map(|t| t.parse().unwrap_or_else(|e| panic!("built-in strategy '{t}' does not parse: {e}"))).collect()
}
