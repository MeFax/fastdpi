//! Strategy AST, parser and canonical printer.

use std::fmt;
use std::str::FromStr;

/// Base of a [`Pos`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Marker {
    /// Absolute offset from payload start (negative offset = from the end).
    Abs,
    Sni,
    MidSni,
    EndSni,
    SniExt,
    Host,
    MidHost,
    EndHost,
    Method,
    /// Start of the second-level domain in the TLS server name or the HTTP
    /// Host (`youtube` in `www.youtube.com`, `example` in `example.com.tr`);
    /// see [`second_level_domain`].
    Sld,
    /// Middle of the second-level domain.
    MidSld,
    /// End of the second-level domain: the byte after its last character.
    EndSld,
}

/// A position inside a payload: marker plus signed offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pos {
    pub marker: Marker,
    pub offset: i32,
}

impl Pos {
    pub const fn abs(n: i32) -> Self {
        Pos { marker: Marker::Abs, offset: n }
    }
    pub const fn marker(marker: Marker, offset: i32) -> Self {
        Pos { marker, offset }
    }
}

impl Marker {
    /// Every named marker with its text form (`Abs` has none).
    const NAMED: [(Marker, &'static str); 11] = [
        (Marker::Sni, "sni"),
        (Marker::MidSni, "midsni"),
        (Marker::EndSni, "endsni"),
        (Marker::SniExt, "sniext"),
        (Marker::Host, "host"),
        (Marker::MidHost, "midhost"),
        (Marker::EndHost, "endhost"),
        (Marker::Method, "method"),
        (Marker::Sld, "sld"),
        (Marker::MidSld, "midsld"),
        (Marker::EndSld, "endsld"),
    ];

    /// Text form; empty for [`Marker::Abs`].
    pub fn as_str(&self) -> &'static str {
        Self::NAMED.iter().find(|(m, _)| m == self).map_or("", |(_, name)| name)
    }

    fn from_name(name: &str) -> Option<Marker> {
        Self::NAMED.iter().find(|(_, n)| n.eq_ignore_ascii_case(name)).map(|(m, _)| *m)
    }
}

/// Two-label public suffixes under which names are registered, so that
/// the second-level domain of `example.com.tr` is `example`, not `com`.
/// Covers the common country code suffixes; anything else counts as a
/// one-label TLD.
#[rustfmt::skip]
const TWO_LABEL_SUFFIXES: &[&str] = &[
    // Turkey
    "av.tr", "bbs.tr", "bel.tr", "biz.tr", "com.tr", "dr.tr", "edu.tr", "gen.tr", "gov.tr", "info.tr", "k12.tr",
    "name.tr", "net.tr", "org.tr", "pol.tr", "tel.tr", "tsk.tr", "tv.tr", "web.tr",
    // United Kingdom
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "nhs.uk", "org.uk", "plc.uk", "police.uk", "sch.uk",
    // Elsewhere
    "com.ar", "com.au", "net.au", "org.au", "edu.au", "gov.au", "com.az", "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "com.co", "com.cy", "com.eg", "com.gr", "com.hk", "co.id", "co.il", "co.in",
    "net.in", "org.in", "ac.jp", "co.jp", "go.jp", "ne.jp", "or.jp", "co.ke", "co.kr", "or.kr", "com.mx",
    "com.my", "com.ng", "co.nz", "com.ph", "com.pk", "com.pl", "com.sa", "com.sg", "co.th", "com.tw", "com.ua",
    "com.vn", "co.za",
];

/// Byte range of the second-level domain in a host name: the label in
/// front of the public suffix. The suffix is the last label, or the last
/// two for the known two-label suffixes (`com.tr`, `co.uk`, `com.br`, ...).
/// A compact heuristic, not the Public Suffix List.
///
/// `www.youtube.com` → `youtube`; `api.example.com.tr` → `example`;
/// `com.tr` → `com`. None for a single label, an IP address, an empty
/// label in that position or a name that is not ASCII. A trailing dot is
/// ignored.
pub fn second_level_domain(host: &str) -> Option<std::ops::Range<usize>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if !host.is_ascii() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let label_start = |end: usize| host[..end].rfind('.').map_or(0, |dot| dot + 1);
    let mut end = host.rfind('.')?;
    let mut start = label_start(end);
    if start > 0 && TWO_LABEL_SUFFIXES.iter().any(|s| s.eq_ignore_ascii_case(&host[start..])) {
        end = start - 1;
        start = label_start(end);
    }
    (start < end).then_some(start..end)
}

/// Text forms: `2`, `-5`, `sni`, `sni+1`, `midsni-2`, `endhost`, `method+2`,
/// `midsld`.
impl FromStr for Pos {
    type Err = StrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_pos(s).map_err(|msg| StrategyError::new(0, msg))
    }
}

/// Canonical text (`sni+1`, `midsni`, `2`, `-5`).
impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.marker, self.offset) {
            (Marker::Abs, n) => write!(f, "{n}"),
            (m, 0) => f.write_str(m.as_str()),
            (m, n) if n > 0 => write!(f, "{}+{n}", m.as_str()),
            (m, n) => write!(f, "{}{n}", m.as_str()),
        }
    }
}

fn parse_pos(s: &str) -> Result<Pos, String> {
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let number = |t: &str| t.parse::<i32>().map_err(|_| format!("position offset '{t}' is out of range"));

    let unsigned = s.strip_prefix('-').unwrap_or(s);
    if digits(unsigned) {
        return Ok(Pos::abs(number(s)?));
    }
    let (name, offset) = match s.find(['+', '-']) {
        Some(i) => {
            let (name, rest) = s.split_at(i);
            if !digits(&rest[1..]) {
                return Err(format!("invalid position '{s}': expected a number after '{}'", &rest[..1]));
            }
            // `rest` keeps its sign; i32 parsing accepts the leading '+'.
            (name, number(rest)?)
        }
        None => (s, 0),
    };
    let marker = Marker::from_name(name).ok_or_else(|| {
        format!(
            "unknown position '{s}' (expected a number or sni, midsni, endsni, sniext, host, midhost, endhost, \
             method, sld, midsld, endsld)"
        )
    })?;
    Ok(Pos::marker(marker, offset))
}

/// How a fake packet is made unacceptable to the real server while still
/// being processed by the DPI box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fooling {
    /// Low TTL: expires after the DPI but before the server.
    Ttl,
    /// Broken TCP/UDP checksum.
    BadSum,
    /// Sequence number far behind the window (seq - 10000, ack - 66000).
    BadSeq,
    /// TCP MD5 signature option the server will reject.
    Md5Sig,
    /// Data segment without the ACK flag.
    DataNoAck,
    /// TCP timestamp moved into the past, so the server drops the segment
    /// under PAWS (RFC 7323 5.3). Applies only when the connection uses
    /// timestamps (off by default on Windows).
    Ts,
}

impl Fooling {
    pub const ALL: [Fooling; 6] =
        [Fooling::Ttl, Fooling::BadSum, Fooling::BadSeq, Fooling::Md5Sig, Fooling::DataNoAck, Fooling::Ts];

    /// True for methods that only exist in TCP (ignored for UDP fakes).
    pub fn tcp_only(&self) -> bool {
        matches!(self, Fooling::BadSeq | Fooling::Md5Sig | Fooling::DataNoAck | Fooling::Ts)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Fooling::Ttl => "ttl",
            Fooling::BadSum => "badsum",
            Fooling::BadSeq => "badseq",
            Fooling::Md5Sig => "md5sig",
            Fooling::DataNoAck => "datanoack",
            Fooling::Ts => "ts",
        }
    }
}

/// TTL selection for fakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TtlSpec {
    /// GoodbyeDPI's auto-TTL with its defaults (`--auto-ttl 1-4-10`, which
    /// implies `--min-ttl 3`): `hops` minus a margin that grows with the
    /// distance, from 1 hop for a server 3 hops away to 4 hops from 8 hops
    /// on, and never more than 10. Below 3 hops no TTL is trusted. `hops` is
    /// the measured distance to the server. Text: `auto`.
    ///
    /// The margin matters because the distance is measured on the way back
    /// (from the SYN-ACK TTL) and routes are often asymmetric: a fake one
    /// hop short of the return path can still reach the server.
    Auto,
    /// `hops + delta`, clamped to `min..=max`. Text:
    /// `auto:<delta>:<min>:<max>`.
    AutoDelta { delta: i8, min: u8, max: u8 },
    /// Fixed value 1..=255.
    Fixed(u8),
}

impl TtlSpec {
    pub const AUTO: TtlSpec = TtlSpec::Auto;

    fn validate(&self) -> Result<(), String> {
        match *self {
            TtlSpec::Fixed(0) => Err("ttl must be between 1 and 255".into()),
            TtlSpec::AutoDelta { min: 0, .. } => Err("auto ttl minimum must be at least 1".into()),
            TtlSpec::AutoDelta { min, max, .. } if min > max => {
                Err(format!("auto ttl minimum {min} is larger than the maximum {max}"))
            }
            _ => Ok(()),
        }
    }
}

impl fmt::Display for TtlSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            TtlSpec::Auto => f.write_str("auto"),
            TtlSpec::AutoDelta { delta, min, max } => write!(f, "auto:{delta}:{min}:{max}"),
            TtlSpec::Fixed(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for TtlSpec {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let spec = if s.eq_ignore_ascii_case("auto") {
            TtlSpec::AUTO
        } else if let Some(rest) = s.strip_prefix("auto:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let [delta, min, max] = parts.as_slice() else {
                return Err(format!("invalid ttl '{s}': expected auto:<delta>:<min>:<max>"));
            };
            TtlSpec::AutoDelta {
                delta: delta.parse().map_err(|_| format!("invalid auto ttl delta '{delta}' (-128..=127)"))?,
                min: min.parse().map_err(|_| format!("invalid auto ttl minimum '{min}' (1..=255)"))?,
                max: max.parse().map_err(|_| format!("invalid auto ttl maximum '{max}' (1..=255)"))?,
            }
        } else {
            TtlSpec::Fixed(s.parse().map_err(|_| format!("invalid ttl '{s}': expected auto or 1..=255"))?)
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Payload of a fake packet.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum FakePayload {
    /// TLS: realistic ClientHello for `www.google.com` (same length class as
    /// the real one); HTTP: GET for `www.google.com`; QUIC: random Initial of
    /// the same size; anything else: zeros of the same size.
    #[default]
    Auto,
    /// Like `Auto` but with this SNI / Host.
    Sni(String),
    /// Random bytes, same length as the real payload.
    Random,
    /// Zero bytes, same length as the real payload.
    Zero,
    /// Literal bytes (`hex:1603...`).
    Hex(Vec<u8>),
}

/// Upper bound for `payload=hex:` fakes: they must fit one packet on any
/// path (1500-byte MTU minus the largest IP + TCP headers fastdpi builds).
pub const MAX_HEX_PAYLOAD: usize = 1400;

impl fmt::Display for FakePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FakePayload::Auto => f.write_str("auto"),
            FakePayload::Sni(host) => write!(f, "sni:{host}"),
            FakePayload::Random => f.write_str("random"),
            FakePayload::Zero => f.write_str("zero"),
            FakePayload::Hex(bytes) => {
                f.write_str("hex:")?;
                bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
        }
    }
}

impl FromStr for FakePayload {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(host) = s.strip_prefix("sni:") {
            let valid = !host.is_empty()
                && host.len() <= 253
                && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if !valid {
                return Err(format!("invalid fake sni '{host}': expected a host name"));
            }
            return Ok(FakePayload::Sni(host.to_ascii_lowercase()));
        }
        if let Some(hex) = s.strip_prefix("hex:") {
            return decode_hex(hex).map(FakePayload::Hex);
        }
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(FakePayload::Auto),
            "random" => Ok(FakePayload::Random),
            "zero" => Ok(FakePayload::Zero),
            _ => Err(format!("invalid fake payload '{s}' (expected auto, random, zero, sni:<host> or hex:<bytes>)")),
        }
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err("hex payload needs an even, non-zero number of digits".into());
    }
    if hex.len() / 2 > MAX_HEX_PAYLOAD {
        return Err(format!("hex payload is longer than {MAX_HEX_PAYLOAD} bytes"));
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|&[a, b]| match (nibble(a), nibble(b)) {
            (Some(hi), Some(lo)) => Ok(hi << 4 | lo),
            _ => Err(format!("invalid hex digits '{}'", String::from_utf8_lossy(&[a, b]))),
        })
        .collect()
}

/// Changes applied to a fake TLS ClientHello (zapret's `--dpi-desync-fake-tls-mod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsMod {
    /// Fresh random and session id on every fake, so fakes are not identical
    /// across connections.
    Rnd,
    /// Random server name of the same length.
    RndSni,
    /// Session id copied from the real hello (DPIs that track the session id
    /// see the fake and the real hello as one). Without it every fake gets a
    /// fresh session id, which is how a fake that reached the server is
    /// recognised in the server's answer; with it that check is off.
    DupSid,
    /// The fake's padding extension is lengthened to cover the real hello
    /// that follows at the same sequence number, so a DPI reassembling the
    /// stream reads the real hello as padding.
    PadEncap,
}

impl TlsMod {
    pub const ALL: [TlsMod; 4] = [TlsMod::Rnd, TlsMod::RndSni, TlsMod::DupSid, TlsMod::PadEncap];

    pub fn as_str(&self) -> &'static str {
        match self {
            TlsMod::Rnd => "rnd",
            TlsMod::RndSni => "rndsni",
            TlsMod::DupSid => "dupsid",
            TlsMod::PadEncap => "padencap",
        }
    }
}

/// Options shared by `fake`, `fakedsplit` and `fakeddisorder`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FakeOpts {
    /// TTL for fakes. Some(..) whenever `fooling` contains `Ttl`.
    pub ttl: Option<TtlSpec>,
    pub fooling: Vec<Fooling>,
    /// How many copies of each fake to send (1..=20).
    pub repeat: u8,
    pub payload: FakePayload,
    /// Modifications of fake TLS hellos (`tlsmod=rnd|dupsid`), sorted.
    pub tls_mods: Vec<TlsMod>,
    /// Split the fake TLS hello into two records at this position
    /// (`tlsrec=sni`), resolved against the fake itself.
    pub tls_record: Option<Pos>,
}

impl Default for FakeOpts {
    /// `ttl=auto, fooling=ttl, repeat=1, payload=auto`
    fn default() -> Self {
        Self {
            ttl: Some(TtlSpec::AUTO),
            fooling: vec![Fooling::Ttl],
            repeat: 1,
            payload: FakePayload::Auto,
            tls_mods: Vec::new(),
            tls_record: None,
        }
    }
}

impl FakeOpts {
    /// Allowed `repeat` values.
    pub const REPEAT: std::ops::RangeInclusive<u8> = 1..=20;

    pub fn has(&self, fooling: Fooling) -> bool {
        self.fooling.contains(&fooling)
    }

    /// True when nothing but the TCP MD5 option keeps the fake from the
    /// server: `md5sig` without `ttl`, `badseq`, `badsum` or `datanoack`
    /// (`ts` does not count: Windows uses no timestamps by default). Linux
    /// and BSD drop such a fake; Windows, which does not implement RFC
    /// 2385, accepts it as stream data.
    pub fn md5_only(&self) -> bool {
        self.has(Fooling::Md5Sig)
            && ![Fooling::Ttl, Fooling::BadSeq, Fooling::BadSum, Fooling::DataNoAck].into_iter().any(|f| self.has(f))
    }

    fn validate(&self) -> Result<(), String> {
        if self.fooling.is_empty() {
            // An unfooled fake would be accepted by the server and corrupt
            // the stream.
            return Err("fake needs at least one fooling method".into());
        }
        if self.has(Fooling::Ttl) != self.ttl.is_some() {
            return Err("ttl must be set exactly when fooling contains ttl".into());
        }
        if let Some(ttl) = &self.ttl {
            ttl.validate()?;
        }
        if !Self::REPEAT.contains(&self.repeat) {
            return Err(format!("repeat must be between 1 and 20, got {}", self.repeat));
        }
        if let FakePayload::Hex(bytes) = &self.payload
            && (bytes.is_empty() || bytes.len() > MAX_HEX_PAYLOAD)
        {
            return Err(format!("hex payload must be 1..={MAX_HEX_PAYLOAD} bytes"));
        }
        Ok(())
    }

    /// Canonical `key=value` items: only what differs from the defaults,
    /// in a fixed order, so printing is stable and re-parses to `self`.
    fn items(&self) -> Vec<String> {
        let mut items = Vec::new();
        if let Some(ttl) = self.ttl
            && ttl != TtlSpec::AUTO
        {
            items.push(format!("ttl={ttl}"));
        }
        if self.fooling != [Fooling::Ttl] {
            let names: Vec<&str> = self.fooling.iter().map(Fooling::as_str).collect();
            items.push(format!("fooling={}", names.join("|")));
        }
        if self.repeat != 1 {
            items.push(format!("repeat={}", self.repeat));
        }
        if self.payload != FakePayload::Auto {
            items.push(format!("payload={}", self.payload));
        }
        if !self.tls_mods.is_empty() {
            let names: Vec<&str> = self.tls_mods.iter().map(TlsMod::as_str).collect();
            items.push(format!("tlsmod={}", names.join("|")));
        }
        if let Some(pos) = self.tls_record {
            items.push(format!("tlsrec={pos}"));
        }
        items
    }
}

/// Collects `ttl=`, `fooling=`, `repeat=` and `payload=` while parsing and
/// resolves how they interact.
#[derive(Default)]
struct FakeOptsBuilder {
    ttl: Option<TtlSpec>,
    fooling: Option<Vec<Fooling>>,
    repeat: Option<u8>,
    payload: Option<FakePayload>,
    tls_mods: Option<Vec<TlsMod>>,
    tls_record: Option<Pos>,
}

impl FakeOptsBuilder {
    /// Handles one `key=value`. Returns false for keys it does not know.
    fn set(&mut self, key: &str, value: &str) -> Result<bool, String> {
        match key {
            "ttl" => self.ttl = Some(value.parse()?),
            "fooling" => {
                let mut list = Vec::new();
                for name in value.split('|') {
                    let fooling = Fooling::ALL
                        .into_iter()
                        .find(|f| f.as_str().eq_ignore_ascii_case(name.trim()))
                        .ok_or_else(|| {
                            format!("unknown fooling '{name}' (expected ttl, badsum, badseq, md5sig, datanoack or ts)")
                        })?;
                    list.push(fooling);
                }
                self.fooling = Some(list);
            }
            "repeat" => {
                let n: u8 = value.parse().map_err(|_| format!("invalid repeat '{value}' (1..=20)"))?;
                self.repeat = Some(n);
            }
            "payload" => self.payload = Some(value.parse()?),
            "tlsmod" => {
                let mut list = Vec::new();
                for name in value.split('|') {
                    let m = TlsMod::ALL
                        .into_iter()
                        .find(|m| m.as_str().eq_ignore_ascii_case(name.trim()))
                        .ok_or_else(|| format!("unknown tlsmod '{name}' (expected rnd, rndsni, dupsid or padencap)"))?;
                    list.push(m);
                }
                list.sort_by_key(|m| TlsMod::ALL.iter().position(|a| a == m));
                list.dedup();
                self.tls_mods = Some(list);
            }
            "tlsrec" => self.tls_record = Some(parse_pos(value)?),
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// An explicit `ttl=` implies ttl fooling; ttl fooling without `ttl=`
    /// means `ttl=auto`. The fooling list is sorted and deduplicated so equal
    /// strategies compare equal.
    fn build(self) -> Result<FakeOpts, String> {
        let mut fooling = self.fooling.unwrap_or_else(|| vec![Fooling::Ttl]);
        if self.ttl.is_some() && !fooling.contains(&Fooling::Ttl) {
            fooling.push(Fooling::Ttl);
        }
        fooling.sort_by_key(|f| Fooling::ALL.iter().position(|a| a == f));
        fooling.dedup();
        let ttl = if fooling.contains(&Fooling::Ttl) { Some(self.ttl.unwrap_or(TtlSpec::AUTO)) } else { None };
        let opts = FakeOpts {
            ttl,
            fooling,
            repeat: self.repeat.unwrap_or(1),
            payload: self.payload.unwrap_or_default(),
            tls_mods: self.tls_mods.unwrap_or_default(),
            tls_record: self.tls_record,
        };
        opts.validate()?;
        Ok(opts)
    }
}

/// Most fake packets one plan may send: every `fake` action's `repeat`,
/// plus a faked split's `repeat` for each of its segments, counted as if
/// every position fell inside the payload.
pub const MAX_PLAN_FAKES: usize = 32;

/// Most packets one plan may send in all: the fakes, the real segments and
/// the extra fragment of an `ipfrag`.
pub const MAX_PLAN_PACKETS: usize = 64;

/// Allowed `seqovl(N)` values.
pub const SEQOVL_RANGE: std::ops::RangeInclusive<u16> = 1..=1000;

/// zapret's `--dpi-desync-cutoff`: the strategy applies only to the first
/// flights of a TCP connection. Counted as zapret counts, "less than N":
///
/// * `cutoff(d<N>)` (or `cutoff(<N>)`): flights that start with one of the
///   connection's first N-1 data packets the client sent;
/// * `cutoff(s<N>)`: flights that start before byte N of the client's
///   stream (relative sequence number, the first byte being 1).
///
/// The engine re-plans a connection's first flight when it is sent again,
/// and plans every new HTTP request on a kept-alive connection; past the
/// cutoff those go out unchanged. zapret's `n` (every packet) is not
/// offered: the engine does not see the client's bare ACKs. UDP datagrams
/// have no position and are not limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cutoff {
    /// Data packet number less than N.
    Data(u32),
    /// Relative sequence number less than N.
    Seq(u32),
}

/// Where a first flight starts in its TCP connection (see [`Cutoff`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowPosition {
    /// Number of its first packet among the data packets the client sent
    /// on the connection, from 1.
    pub data_packet: u32,
    /// Bytes the client sent before it, plus one.
    pub rel_seq: u32,
}

impl Cutoff {
    /// Whether a flight at `pos` is still within the cutoff.
    pub fn allows(&self, pos: FlowPosition) -> bool {
        match *self {
            Cutoff::Data(n) => pos.data_packet < n,
            Cutoff::Seq(n) => pos.rel_seq < n,
        }
    }
}

impl fmt::Display for Cutoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cutoff::Data(n) => write!(f, "d{n}"),
            Cutoff::Seq(n) => write!(f, "s{n}"),
        }
    }
}

impl FromStr for Cutoff {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_ascii_lowercase();
        let (unit, digits): (fn(u32) -> Cutoff, &str) = match lower.as_bytes().first() {
            Some(b'd') => (Cutoff::Data, &lower[1..]),
            Some(b's') => (Cutoff::Seq, &lower[1..]),
            Some(b'n') => {
                return Err("cutoff 'n' (every packet) is not supported: fastdpi sees only data packets; use d".into());
            }
            _ => (Cutoff::Data, lower.as_str()),
        };
        let n: u32 = digits.parse().map_err(|_| format!("invalid cutoff '{s}': expected d<N>, s<N> or <N>"))?;
        let cutoff = unit(n);
        cutoff.validate()?;
        Ok(cutoff)
    }
}

impl Cutoff {
    fn validate(&self) -> Result<(), String> {
        let (Cutoff::Data(n) | Cutoff::Seq(n)) = *self;
        if n < 2 {
            return Err(format!("cutoff {self} never applies: it counts packets (or bytes) less than {n}, from 1"));
        }
        Ok(())
    }
}

/// One step of a strategy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    Split(Vec<Pos>),
    Disorder(Vec<Pos>),
    FakedSplit {
        at: Vec<Pos>,
        fake: FakeOpts,
    },
    FakedDisorder {
        at: Vec<Pos>,
        fake: FakeOpts,
    },
    Fake(FakeOpts),
    IpFrag(Pos),
    /// zapret's split-seqovl: the first segment of a `split` starts N bytes
    /// before the real data, with N decoy bytes the server discards because
    /// they lie before its receive window.
    SeqOvl(u16),
    HostCase,
    HostMixCase,
    HostRemoveSpace,
    /// Applies the strategy only near the start of the connection.
    Cutoff(Cutoff),
    Drop,
    Pass,
}

/// An ordered list of actions. Parse with `str::parse`, print with Display
/// (canonical form; `s.parse::<Strategy>()?.to_string()` is idempotent).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Strategy {
    pub actions: Vec<Action>,
}

impl Strategy {
    /// No actions, or only `pass` (or a `cutoff` with nothing to limit).
    pub fn is_noop(&self) -> bool {
        self.actions.iter().all(|a| matches!(a, Action::Pass | Action::Cutoff(_)))
    }
    /// Exactly `drop`.
    pub fn is_drop(&self) -> bool {
        matches!(self.actions.as_slice(), [Action::Drop])
    }
    /// Structural rules (single segmentation action, drop/pass alone,
    /// repeat range, ttl range) and the packet caps ([`MAX_PLAN_FAKES`],
    /// [`MAX_PLAN_PACKETS`]). `from_str` already enforces these.
    ///
    /// The error column is the index of the offending action, since a
    /// strategy built in code has no source text.
    pub fn validate(&self) -> Result<(), StrategyError> {
        self.actions.iter().enumerate().try_for_each(|(i, action)| check_action(&self.actions, i, action))?;
        check_packet_caps(&self.actions)
    }

    /// The segmentation action, if any (`split`, `disorder`, `fakedsplit`,
    /// `fakeddisorder`).
    pub fn segmentation(&self) -> Option<&Action> {
        self.actions.iter().find(|a| a.is_segmentation())
    }

    /// The `cutoff`, if any.
    pub fn cutoff(&self) -> Option<Cutoff> {
        self.actions.iter().find_map(|a| match a {
            Action::Cutoff(c) => Some(*c),
            _ => None,
        })
    }

    /// True when the strategy sends any fake packet.
    pub fn uses_fakes(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, Action::Fake(_) | Action::FakedSplit { .. } | Action::FakedDisorder { .. }))
    }

    /// True when some fake of the strategy is [`FakeOpts::md5_only`]: a
    /// server on Windows would take it as stream data.
    pub fn md5_only_fakes(&self) -> bool {
        self.actions.iter().any(|a| match a {
            Action::Fake(fake) | Action::FakedSplit { fake, .. } | Action::FakedDisorder { fake, .. } => {
                fake.md5_only()
            }
            _ => false,
        })
    }
}

impl Action {
    /// Keyword of the action in the strategy language.
    pub fn name(&self) -> &'static str {
        match self {
            Action::Split(_) => "split",
            Action::Disorder(_) => "disorder",
            Action::FakedSplit { .. } => "fakedsplit",
            Action::FakedDisorder { .. } => "fakeddisorder",
            Action::Fake(_) => "fake",
            Action::IpFrag(_) => "ipfrag",
            Action::SeqOvl(_) => "seqovl",
            Action::HostCase => "hostcase",
            Action::HostMixCase => "hostmixcase",
            Action::HostRemoveSpace => "hostspace",
            Action::Cutoff(_) => "cutoff",
            Action::Drop => "drop",
            Action::Pass => "pass",
        }
    }

    pub fn is_segmentation(&self) -> bool {
        matches!(
            self,
            Action::Split(_) | Action::Disorder(_) | Action::FakedSplit { .. } | Action::FakedDisorder { .. }
        )
    }
}

/// Rules that involve one action and, for exclusivity, its neighbours.
fn check_action(all: &[Action], index: usize, action: &Action) -> Result<(), StrategyError> {
    let err = |msg: String| Err(StrategyError::new(index, msg));
    match action {
        Action::Drop | Action::Pass if all.len() > 1 => {
            return err(format!("'{}' must be the only action", action.name()));
        }
        Action::Split(at) | Action::Disorder(at) | Action::FakedSplit { at, .. } | Action::FakedDisorder { at, .. }
            if at.is_empty() =>
        {
            return err(format!("'{}' needs at least one position", action.name()));
        }
        _ => {}
    }
    if action.is_segmentation() && all[..index].iter().any(Action::is_segmentation) {
        return err("only one of split, disorder, fakedsplit and fakeddisorder is allowed".into());
    }
    if matches!(action, Action::IpFrag(_)) && all[..index].iter().any(|a| matches!(a, Action::IpFrag(_))) {
        return err("only one ipfrag is allowed".into());
    }
    if let Action::Cutoff(cutoff) = action {
        if all[..index].iter().any(|a| matches!(a, Action::Cutoff(_))) {
            return err("only one cutoff is allowed".into());
        }
        cutoff.validate().or_else(err)?;
    }
    if let Action::SeqOvl(n) = action {
        if all[..index].iter().any(|a| matches!(a, Action::SeqOvl(_))) {
            return err("only one seqovl is allowed".into());
        }
        if !SEQOVL_RANGE.contains(n) {
            return err(format!("seqovl must be between 1 and {}, got {n}", SEQOVL_RANGE.end()));
        }
        // Only an in-order first segment is guaranteed to have its overlap
        // discarded: with disorder, servers differ in which copy of
        // overlapping out-of-order data they keep.
        if !all.iter().any(|a| matches!(a, Action::Split(_))) {
            return err("seqovl needs a split action (disorder and faked splits are not supported)".into());
        }
    }
    match action {
        Action::Fake(opts) | Action::FakedSplit { fake: opts, .. } | Action::FakedDisorder { fake: opts, .. } => {
            opts.validate().or_else(err)
        }
        _ => Ok(()),
    }
}

/// Worst-case packet counts of a plan, so that no strategy (a profile, a
/// plugin's answer, `--strategy`) can turn one packet into a flood. Each
/// position is assumed to fall inside the payload. The error points at the
/// action that goes over.
fn check_packet_caps(all: &[Action]) -> Result<(), StrategyError> {
    let (mut fakes, mut packets) = (0usize, 1usize);
    for (index, action) in all.iter().enumerate() {
        match action {
            Action::Fake(opts) => fakes += usize::from(opts.repeat),
            Action::Split(at) | Action::Disorder(at) => packets += at.len(),
            Action::FakedSplit { at, fake } | Action::FakedDisorder { at, fake } => {
                packets += at.len();
                fakes = fakes.saturating_add((at.len() + 1).saturating_mul(usize::from(fake.repeat)));
            }
            Action::IpFrag(_) => packets += 1,
            _ => continue,
        }
        if fakes > MAX_PLAN_FAKES {
            return Err(StrategyError::new(
                index,
                format!(
                    "the strategy sends up to {fakes} fake packets per packet; at most {MAX_PLAN_FAKES} are allowed"
                ),
            ));
        }
        if fakes + packets > MAX_PLAN_PACKETS {
            return Err(StrategyError::new(
                index,
                format!(
                    "the strategy sends up to {} packets per packet; at most {MAX_PLAN_PACKETS} are allowed",
                    fakes + packets
                ),
            ));
        }
    }
    Ok(())
}

impl FromStr for Strategy {
    type Err = StrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut actions = Vec::new();
        let mut starts = Vec::new();
        let mut rest = s;
        loop {
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                break;
            }
            // `parse_action` guarantees whitespace (or the end) follows an
            // action, so actions are always separated.
            let start = s.len() - trimmed.len();
            let (action, consumed) = parse_action(trimmed, start)?;
            actions.push(action);
            starts.push(start);
            rest = &trimmed[consumed..];
        }
        let strategy = Strategy { actions };
        // Structural errors point at the action that broke the rule.
        strategy.validate().map_err(|e| StrategyError::new(starts.get(e.column).copied().unwrap_or(0), e.msg))?;
        Ok(strategy)
    }
}

impl fmt::Display for Strategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, action) in self.actions.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{action}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let positions = |at: &[Pos]| at.iter().map(Pos::to_string).collect::<Vec<_>>();
        let args: Vec<String> = match self {
            Action::Split(at) | Action::Disorder(at) => positions(at),
            Action::FakedSplit { at, fake } | Action::FakedDisorder { at, fake } => {
                let mut args = positions(at);
                args.extend(fake.items());
                args
            }
            Action::Fake(opts) => opts.items(),
            Action::IpFrag(pos) => vec![pos.to_string()],
            Action::SeqOvl(n) => vec![n.to_string()],
            Action::Cutoff(cutoff) => vec![cutoff.to_string()],
            _ => Vec::new(),
        };
        f.write_str(self.name())?;
        if !args.is_empty() {
            write!(f, "({})", args.join(", "))?;
        }
        Ok(())
    }
}

/// Parses one action at the start of `text` (which begins at byte `base` of
/// the whole source). Returns the action and the bytes consumed.
fn parse_action(text: &str, base: usize) -> Result<(Action, usize), StrategyError> {
    let name_len = text.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(text.len());
    let name = &text[..name_len];
    if name.is_empty() {
        return Err(StrategyError::new(base, format!("expected an action name, found '{}'", first_char(text))));
    }

    let mut args: Vec<(usize, &str)> = Vec::new();
    let mut consumed = name_len;
    if text[name_len..].starts_with('(') {
        let open = name_len;
        let close =
            text[open..].find(')').map(|i| open + i).ok_or_else(|| StrategyError::new(base + open, "missing ')'"))?;
        let inner = &text[open + 1..close];
        if !inner.trim().is_empty() {
            let mut offset = open + 1;
            for raw in inner.split(',') {
                let arg = raw.trim();
                let lead = raw.len() - raw.trim_start().len();
                if arg.is_empty() {
                    return Err(StrategyError::new(base + offset, "empty argument"));
                }
                args.push((base + offset + lead, arg));
                offset += raw.len() + 1;
            }
        }
        consumed = close + 1;
    }
    if let Some(c) = text[consumed..].chars().next()
        && !c.is_whitespace()
    {
        return Err(StrategyError::new(base + consumed, format!("unexpected '{c}' after '{name}'")));
    }

    let action = build_action(&name.to_ascii_lowercase(), base, &args)?;
    Ok((action, consumed))
}

fn first_char(text: &str) -> char {
    text.chars().next().unwrap_or(' ')
}

/// Turns a name and its raw arguments into an [`Action`].
fn build_action(name: &str, at: usize, args: &[(usize, &str)]) -> Result<Action, StrategyError> {
    // A count, not a position: handled before position parsing.
    if name == "cutoff" {
        return match args {
            [(column, value)] => {
                value.parse::<Cutoff>().map(Action::Cutoff).map_err(|msg| StrategyError::new(*column, msg))
            }
            _ => Err(StrategyError::new(at, "'cutoff' needs exactly one limit, such as d3 or s1000")),
        };
    }
    // A byte count, not a position: handled before position parsing.
    if name == "seqovl" {
        return match args {
            [(column, value)] => value
                .parse::<u16>()
                .map(Action::SeqOvl)
                .map_err(|_| StrategyError::new(*column, format!("invalid seqovl '{value}': expected a byte count"))),
            _ => Err(StrategyError::new(at, "'seqovl' needs exactly one byte count")),
        };
    }
    let mut positions = Vec::new();
    let mut fake = FakeOptsBuilder::default();
    for &(column, arg) in args {
        if let Some((key, value)) = arg.split_once('=') {
            let key = key.trim().to_ascii_lowercase();
            let known = fake.set(&key, value.trim()).map_err(|msg| StrategyError::new(column, msg))?;
            if !known {
                return Err(StrategyError::new(column, format!("unknown option '{key}'")));
            }
        } else {
            positions.push(parse_pos(arg).map_err(|msg| StrategyError::new(column, msg))?);
        }
    }

    let no_args = |action: Action| {
        if args.is_empty() {
            Ok(action)
        } else {
            Err(StrategyError::new(args[0].0, format!("'{name}' takes no arguments")))
        }
    };
    let positions_only = || match args.iter().find(|(_, a)| a.contains('=')) {
        Some(&(column, _)) => Err(StrategyError::new(column, format!("'{name}' takes only positions"))),
        None => Ok(positions.clone()),
    };
    let fake_opts = |fake: FakeOptsBuilder| fake.build().map_err(|msg| StrategyError::new(at, msg));

    match name {
        "split" => Ok(Action::Split(positions_only()?)),
        "disorder" => Ok(Action::Disorder(positions_only()?)),
        "fakedsplit" => Ok(Action::FakedSplit { at: positions, fake: fake_opts(fake)? }),
        "fakeddisorder" => Ok(Action::FakedDisorder { at: positions, fake: fake_opts(fake)? }),
        "fake" => {
            if let Some(&(column, _)) = args.iter().find(|(_, a)| !a.contains('=')) {
                return Err(StrategyError::new(column, "'fake' takes only key=value options"));
            }
            Ok(Action::Fake(fake_opts(fake)?))
        }
        "ipfrag" => match positions_only()?.as_slice() {
            [pos] => Ok(Action::IpFrag(*pos)),
            _ => Err(StrategyError::new(at, "'ipfrag' needs exactly one position")),
        },
        "hostcase" => no_args(Action::HostCase),
        "hostmixcase" => no_args(Action::HostMixCase),
        "hostspace" => no_args(Action::HostRemoveSpace),
        "drop" => no_args(Action::Drop),
        "pass" => no_args(Action::Pass),
        _ => Err(StrategyError::new(
            at,
            format!(
                "unknown action '{name}' (expected split, disorder, fake, fakedsplit, fakeddisorder, ipfrag, \
                 seqovl, hostcase, hostmixcase, hostspace, cutoff, drop or pass)"
            ),
        )),
    }
}

impl serde::Serialize for Strategy {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Strategy {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Parse error with a byte offset into the source text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid strategy at column {}: {msg}", .column + 1)]
pub struct StrategyError {
    /// 0-based byte offset where the problem was detected.
    pub column: usize,
    pub msg: String,
}

impl StrategyError {
    pub fn new(column: usize, msg: impl Into<String>) -> Self {
        Self { column, msg: msg.into() }
    }
}
