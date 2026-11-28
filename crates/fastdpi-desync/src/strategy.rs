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

/// Text forms: `2`, `-5`, `sni`, `sni+1`, `midsni-2`, `endhost`, `method+2`.
impl FromStr for Pos {
    type Err = StrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let _ = s;
        todo!("fastdpi-desync: Pos::from_str")
    }
}

/// Canonical text (`sni+1`, `midsni`, `2`, `-5`).
impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!("fastdpi-desync: Pos::fmt")
    }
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
}

impl Fooling {
    pub fn as_str(&self) -> &'static str {
        match self {
            Fooling::Ttl => "ttl",
            Fooling::BadSum => "badsum",
            Fooling::BadSeq => "badseq",
            Fooling::Md5Sig => "md5sig",
            Fooling::DataNoAck => "datanoack",
        }
    }
}

/// TTL selection for fakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TtlSpec {
    /// `hops + delta`, clamped to `min..=max`, where `hops` is the measured
    /// distance to the server. Text: `auto` (= `auto:-1:3:20`) or
    /// `auto:<delta>:<min>:<max>`.
    Auto { delta: i8, min: u8, max: u8 },
    /// Fixed value 1..=255.
    Fixed(u8),
}

impl TtlSpec {
    pub const AUTO: TtlSpec = TtlSpec::Auto { delta: -1, min: 3, max: 20 };
}

/// Payload of a fake packet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FakePayload {
    /// TLS: realistic ClientHello for `www.google.com` (same length class as
    /// the real one); HTTP: GET for `www.google.com`; QUIC: random Initial of
    /// the same size; anything else: zeros of the same size.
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

/// Options shared by `fake`, `fakedsplit` and `fakeddisorder`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FakeOpts {
    /// TTL for fakes. Some(..) whenever `fooling` contains `Ttl`.
    pub ttl: Option<TtlSpec>,
    pub fooling: Vec<Fooling>,
    /// How many copies of each fake to send (1..=20).
    pub repeat: u8,
    pub payload: FakePayload,
}

impl Default for FakeOpts {
    /// `ttl=auto, fooling=ttl, repeat=1, payload=auto`
    fn default() -> Self {
        Self { ttl: Some(TtlSpec::AUTO), fooling: vec![Fooling::Ttl], repeat: 1, payload: FakePayload::Auto }
    }
}

/// One step of a strategy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    Split(Vec<Pos>),
    Disorder(Vec<Pos>),
    FakedSplit { at: Vec<Pos>, fake: FakeOpts },
    FakedDisorder { at: Vec<Pos>, fake: FakeOpts },
    Fake(FakeOpts),
    IpFrag(Pos),
    HostCase,
    HostMixCase,
    HostRemoveSpace,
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
    /// No actions, or only `pass`.
    pub fn is_noop(&self) -> bool {
        self.actions.iter().all(|a| matches!(a, Action::Pass))
    }
    /// Exactly `drop`.
    pub fn is_drop(&self) -> bool {
        matches!(self.actions.as_slice(), [Action::Drop])
    }
    /// Structural rules (single segmentation action, drop/pass alone,
    /// repeat range, ttl range). `from_str` already enforces these.
    pub fn validate(&self) -> Result<(), StrategyError> {
        todo!("fastdpi-desync: Strategy::validate")
    }
}

impl FromStr for Strategy {
    type Err = StrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let _ = s;
        todo!("fastdpi-desync: Strategy::from_str")
    }
}

impl fmt::Display for Strategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!("fastdpi-desync: Strategy::fmt")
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
