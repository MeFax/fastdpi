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

impl Marker {
    fn as_str(self) -> &'static str {
        match self {
            Marker::Abs => "",
            Marker::Sni => "sni",
            Marker::MidSni => "midsni",
            Marker::EndSni => "endsni",
            Marker::SniExt => "sniext",
            Marker::Host => "host",
            Marker::MidHost => "midhost",
            Marker::EndHost => "endhost",
            Marker::Method => "method",
        }
    }

    fn from_prefix(s: &str) -> Option<(Self, &str)> {
        const MARKERS: [(Marker, &str); 8] = [
            (Marker::MidSni, "midsni"),
            (Marker::EndSni, "endsni"),
            (Marker::SniExt, "sniext"),
            (Marker::Sni, "sni"),
            (Marker::MidHost, "midhost"),
            (Marker::EndHost, "endhost"),
            (Marker::Host, "host"),
            (Marker::Method, "method"),
        ];
        MARKERS
            .iter()
            .find_map(|&(marker, name)| s.strip_prefix(name).map(|rest| (marker, rest)))
    }
}

/// A position inside a payload: marker plus signed offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pos {
    pub marker: Marker,
    pub offset: i32,
}

impl Pos {
    pub const fn abs(n: i32) -> Self {
        Pos {
            marker: Marker::Abs,
            offset: n,
        }
    }
    pub const fn marker(marker: Marker, offset: i32) -> Self {
        Pos { marker, offset }
    }
}

/// Text forms: `2`, `-5`, `sni`, `sni+1`, `midsni-2`, `endhost`, `method+2`.
impl FromStr for Pos {
    type Err = StrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(n) = s.parse::<i32>() {
            return Ok(Pos::abs(n));
        }
        let Some((marker, rest)) = Marker::from_prefix(s) else {
            return Err(StrategyError::new(0, format!("invalid position '{s}'")));
        };
        let offset = if rest.is_empty() {
            0
        } else {
            let sign = rest.as_bytes()[0];
            let digits = &rest[1..];
            if !matches!(sign, b'+' | b'-') || digits.is_empty() {
                return Err(StrategyError::new(0, format!("invalid position '{s}'")));
            }
            let value = digits
                .parse::<u32>()
                .ok()
                .filter(|&v| v <= i32::MAX as u32)
                .ok_or_else(|| StrategyError::new(0, format!("invalid position '{s}'")))?;
            if sign == b'-' {
                -(value as i32)
            } else {
                value as i32
            }
        };
        Ok(Pos::marker(marker, offset))
    }
}

/// Canonical text (`sni+1`, `midsni`, `2`, `-5`).
impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.marker == Marker::Abs {
            return write!(f, "{}", self.offset);
        }
        f.write_str(self.marker.as_str())?;
        match self.offset {
            0 => Ok(()),
            n if n > 0 => write!(f, "+{n}"),
            n => write!(f, "-{}", n.unsigned_abs()),
        }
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

    fn from_name(s: &str) -> Option<Self> {
        match s {
            "ttl" => Some(Fooling::Ttl),
            "badsum" => Some(Fooling::BadSum),
            "badseq" => Some(Fooling::BadSeq),
            "md5sig" => Some(Fooling::Md5Sig),
            "datanoack" => Some(Fooling::DataNoAck),
            _ => None,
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
    pub const AUTO: TtlSpec = TtlSpec::Auto {
        delta: -1,
        min: 3,
        max: 20,
    };
}

impl fmt::Display for TtlSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            TtlSpec::Auto { .. } if *self == TtlSpec::AUTO => f.write_str("auto"),
            TtlSpec::Auto { delta, min, max } => write!(f, "auto:{delta}:{min}:{max}"),
            TtlSpec::Fixed(n) => write!(f, "{n}"),
        }
    }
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
        Self {
            ttl: Some(TtlSpec::AUTO),
            fooling: vec![Fooling::Ttl],
            repeat: 1,
            payload: FakePayload::Auto,
        }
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

impl Action {
    fn name(&self) -> &'static str {
        match self {
            Action::Split(_) => "split",
            Action::Disorder(_) => "disorder",
            Action::FakedSplit { .. } => "fakedsplit",
            Action::FakedDisorder { .. } => "fakeddisorder",
            Action::Fake(_) => "fake",
            Action::IpFrag(_) => "ipfrag",
            Action::HostCase => "hostcase",
            Action::HostMixCase => "hostmixcase",
            Action::HostRemoveSpace => "hostspace",
            Action::Drop => "drop",
            Action::Pass => "pass",
        }
    }

    fn is_segmentation(&self) -> bool {
        matches!(
            self,
            Action::Split(_)
                | Action::Disorder(_)
                | Action::FakedSplit { .. }
                | Action::FakedDisorder { .. }
        )
    }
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
        let mut segmentations = 0;
        for action in &self.actions {
            if action.is_segmentation() {
                segmentations += 1;
            }
            match action {
                Action::Split(at) | Action::Disorder(at) => {
                    if at.is_empty() {
                        return Err(StrategyError::new(
                            0,
                            format!("{} needs at least one position", action.name()),
                        ));
                    }
                }
                Action::FakedSplit { at, fake } | Action::FakedDisorder { at, fake } => {
                    if at.is_empty() {
                        return Err(StrategyError::new(
                            0,
                            format!("{} needs at least one position", action.name()),
                        ));
                    }
                    validate_fake(fake)?;
                }
                Action::Fake(fake) => validate_fake(fake)?,
                Action::Drop | Action::Pass if self.actions.len() > 1 => {
                    return Err(StrategyError::new(
                        0,
                        format!("`{}` must be the only action", action.name()),
                    ));
                }
                _ => {}
            }
        }
        if segmentations > 1 {
            return Err(StrategyError::new(
                0,
                "at most one segmentation action (split/disorder/fakedsplit/fakeddisorder) is allowed",
            ));
        }
        Ok(())
    }
}

fn validate_fake(fake: &FakeOpts) -> Result<(), StrategyError> {
    if fake.fooling.is_empty() {
        return Err(StrategyError::new(
            0,
            "fake needs at least one fooling method",
        ));
    }
    if !(1..=20).contains(&fake.repeat) {
        return Err(StrategyError::new(
            0,
            format!("repeat must be 1..=20, got {}", fake.repeat),
        ));
    }
    match fake.ttl {
        Some(TtlSpec::Fixed(0)) => {
            return Err(StrategyError::new(0, "fixed ttl must be 1..=255"));
        }
        Some(TtlSpec::Auto { min, max, .. }) if min == 0 || min > max => {
            return Err(StrategyError::new(
                0,
                format!("ttl auto range must satisfy 1 <= min <= max, got {min}..={max}"),
            ));
        }
        _ => {}
    }
    if fake.fooling.contains(&Fooling::Ttl) && fake.ttl.is_none() {
        return Err(StrategyError::new(
            0,
            "fooling=ttl requires an explicit ttl",
        ));
    }
    Ok(())
}

impl FromStr for Strategy {
    type Err = StrategyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parser = Parser { text: s, pos: 0 };
        let mut actions = Vec::new();
        loop {
            parser.skip_ws();
            if parser.eof() {
                break;
            }
            actions.push(parser.action()?);
        }
        let strategy = Strategy { actions };
        strategy.validate()?;
        Ok(strategy)
    }
}

impl fmt::Display for Strategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, action) in self.actions.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write_action(f, action)?;
        }
        Ok(())
    }
}

fn write_action(f: &mut fmt::Formatter<'_>, action: &Action) -> fmt::Result {
    match action {
        Action::Split(at) => write_positions(f, "split", at, None),
        Action::Disorder(at) => write_positions(f, "disorder", at, None),
        Action::FakedSplit { at, fake } => write_positions(f, "fakedsplit", at, Some(fake)),
        Action::FakedDisorder { at, fake } => write_positions(f, "fakeddisorder", at, Some(fake)),
        Action::Fake(fake) => {
            let parts = fake_opts_parts(fake);
            write!(f, "fake({})", parts.join(", "))
        }
        Action::IpFrag(pos) => write!(f, "ipfrag({pos})"),
        Action::HostCase => f.write_str("hostcase"),
        Action::HostMixCase => f.write_str("hostmixcase"),
        Action::HostRemoveSpace => f.write_str("hostspace"),
        Action::Drop => f.write_str("drop"),
        Action::Pass => f.write_str("pass"),
    }
}

fn write_positions(
    f: &mut fmt::Formatter<'_>,
    name: &str,
    at: &[Pos],
    fake: Option<&FakeOpts>,
) -> fmt::Result {
    let mut parts: Vec<String> = at.iter().map(ToString::to_string).collect();
    if let Some(fake) = fake {
        parts.extend(fake_opts_parts(fake));
    }
    write!(f, "{name}({})", parts.join(", "))
}

fn fake_opts_parts(fake: &FakeOpts) -> Vec<String> {
    let mut parts = Vec::new();
    let default_ttl = fake.ttl == Some(TtlSpec::AUTO) && fake.fooling.as_slice() == [Fooling::Ttl];
    if !default_ttl {
        if let Some(ttl) = fake.ttl {
            parts.push(format!("ttl={ttl}"));
        }
        let fooling_is_implied = fake.ttl.is_some() && fake.fooling.as_slice() == [Fooling::Ttl];
        if !fooling_is_implied && !fake.fooling.is_empty() {
            let list: Vec<&str> = fake.fooling.iter().map(Fooling::as_str).collect();
            parts.push(format!("fooling={}", list.join("|")));
        }
    }
    if fake.repeat != 1 {
        parts.push(format!("repeat={}", fake.repeat));
    }
    match &fake.payload {
        FakePayload::Auto => {}
        FakePayload::Random => parts.push("payload=random".into()),
        FakePayload::Zero => parts.push("payload=zero".into()),
        FakePayload::Sni(host) => parts.push(format!("payload=sni:{host}")),
        FakePayload::Hex(bytes) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            parts.push(format!("payload=hex:{hex}"));
        }
    }
    parts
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
        Self {
            column,
            msg: msg.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn eof(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn bump(&mut self) {
        if let Some(c) = self.peek() {
            self.pos += c.len_utf8();
        }
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.bump();
        }
    }

    fn error(&self, column: usize, msg: impl Into<String>) -> StrategyError {
        StrategyError::new(column, msg)
    }

    fn action(&mut self) -> Result<Action, StrategyError> {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            self.bump();
        }
        if self.pos == start {
            return Err(self.error(start, "expected an action"));
        }
        let name = &self.text[start..self.pos];

        let mut args: Vec<(usize, &str)> = Vec::new();
        if self.peek() == Some('(') {
            self.bump();
            loop {
                self.skip_ws();
                match self.peek() {
                    Some(')') => {
                        self.bump();
                        break;
                    }
                    None => {
                        return Err(self.error(start, format!("missing ')' after {name}(")));
                    }
                    _ => {}
                }
                let arg_start = self.pos;
                while self.peek().is_some_and(|c| c != ',' && c != ')') {
                    self.bump();
                }
                if self.eof() {
                    return Err(self.error(start, format!("missing ')' after {name}(")));
                }
                let arg = self.text[arg_start..self.pos].trim();
                if arg.is_empty() {
                    return Err(self.error(arg_start, "empty argument"));
                }
                args.push((arg_start, arg));
                if self.peek() == Some(',') {
                    self.bump();
                }
            }
        }

        let action = self.build(name, start, &args)?;
        if self.peek().is_some_and(|c| !c.is_whitespace()) {
            return Err(self.error(
                self.pos,
                format!(
                    "expected whitespace between actions, found '{}'",
                    self.peek().unwrap_or(' ')
                ),
            ));
        }
        Ok(action)
    }

    fn build(
        &self,
        name: &str,
        start: usize,
        args: &[(usize, &'a str)],
    ) -> Result<Action, StrategyError> {
        match name {
            "split" | "disorder" => {
                let positions = parse_positions(args)?;
                if positions.is_empty() {
                    return Err(self.error(start, format!("{name} needs at least one position")));
                }
                Ok(if name == "split" {
                    Action::Split(positions)
                } else {
                    Action::Disorder(positions)
                })
            }
            "fakedsplit" | "fakeddisorder" => {
                let mut positions = Vec::new();
                let mut fake_args = Vec::new();
                for &(col, arg) in args {
                    if arg.contains('=') {
                        fake_args.push((col, arg));
                    } else {
                        positions.push(parse_pos(arg, col)?);
                    }
                }
                if positions.is_empty() {
                    return Err(self.error(start, format!("{name} needs at least one position")));
                }
                let fake = parse_fake_opts(&fake_args)?;
                Ok(if name == "fakedsplit" {
                    Action::FakedSplit {
                        at: positions,
                        fake,
                    }
                } else {
                    Action::FakedDisorder {
                        at: positions,
                        fake,
                    }
                })
            }
            "fake" => {
                for &(col, arg) in args {
                    if !arg.contains('=') {
                        return Err(
                            self.error(col, format!("fake takes key=value options, got '{arg}'"))
                        );
                    }
                }
                Ok(Action::Fake(parse_fake_opts(args)?))
            }
            "ipfrag" => {
                if args.len() != 1 {
                    return Err(self.error(start, "ipfrag takes exactly one position"));
                }
                Ok(Action::IpFrag(parse_pos(args[0].1, args[0].0)?))
            }
            "hostcase" | "hostmixcase" | "hostspace" | "drop" | "pass" => {
                if !args.is_empty() {
                    return Err(self.error(start, format!("{name} takes no arguments")));
                }
                Ok(match name {
                    "hostcase" => Action::HostCase,
                    "hostmixcase" => Action::HostMixCase,
                    "hostspace" => Action::HostRemoveSpace,
                    "drop" => Action::Drop,
                    _ => Action::Pass,
                })
            }
            other => Err(self.error(start, format!("unknown action '{other}'"))),
        }
    }
}

fn parse_positions(args: &[(usize, &str)]) -> Result<Vec<Pos>, StrategyError> {
    args.iter().map(|&(col, arg)| parse_pos(arg, col)).collect()
}

fn parse_pos(text: &str, column: usize) -> Result<Pos, StrategyError> {
    text.parse::<Pos>()
        .map_err(|e| StrategyError::new(column, e.msg))
}

fn parse_fake_opts(args: &[(usize, &str)]) -> Result<FakeOpts, StrategyError> {
    let mut ttl: Option<TtlSpec> = None;
    let mut fooling: Option<Vec<Fooling>> = None;
    let mut repeat: u8 = 1;
    let mut payload = FakePayload::Auto;
    let mut seen_ttl = false;
    let mut seen_fooling = false;
    let mut seen_repeat = false;
    let mut seen_payload = false;

    for &(col, arg) in args {
        let Some((key, value)) = arg.split_once('=') else {
            return Err(StrategyError::new(
                col,
                format!("expected key=value, got '{arg}'"),
            ));
        };
        let value_col = col + key.len() + 1;
        match key {
            "ttl" => {
                if seen_ttl {
                    return Err(StrategyError::new(col, "duplicate ttl option"));
                }
                seen_ttl = true;
                ttl = Some(parse_ttl(value, value_col)?);
            }
            "fooling" => {
                if seen_fooling {
                    return Err(StrategyError::new(col, "duplicate fooling option"));
                }
                seen_fooling = true;
                let mut list = Vec::new();
                for part in value.split('|') {
                    let Some(f) = Fooling::from_name(part) else {
                        return Err(StrategyError::new(
                            value_col,
                            format!("unknown fooling method '{part}'"),
                        ));
                    };
                    list.push(f);
                }
                if list.is_empty() {
                    return Err(StrategyError::new(value_col, "empty fooling list"));
                }
                fooling = Some(list);
            }
            "repeat" => {
                if seen_repeat {
                    return Err(StrategyError::new(col, "duplicate repeat option"));
                }
                seen_repeat = true;
                let n = value.parse::<u8>().map_err(|_| {
                    StrategyError::new(value_col, format!("invalid repeat '{value}'"))
                })?;
                if !(1..=20).contains(&n) {
                    return Err(StrategyError::new(
                        value_col,
                        format!("repeat must be 1..=20, got {n}"),
                    ));
                }
                repeat = n;
            }
            "payload" => {
                if seen_payload {
                    return Err(StrategyError::new(col, "duplicate payload option"));
                }
                seen_payload = true;
                payload = parse_payload(value, value_col)?;
            }
            other => {
                return Err(StrategyError::new(
                    col,
                    format!("unknown fake option '{other}'"),
                ));
            }
        }
    }

    let ttl_was_given = seen_ttl;
    let fooling_was_given = seen_fooling;
    let fooling = fooling.unwrap_or_else(|| vec![Fooling::Ttl]);
    if !ttl_was_given && !fooling_was_given {
        ttl = Some(TtlSpec::AUTO);
    }
    if fooling.contains(&Fooling::Ttl) && ttl.is_none() {
        ttl = Some(TtlSpec::AUTO);
    }

    Ok(FakeOpts {
        ttl,
        fooling,
        repeat,
        payload,
    })
}

fn parse_ttl(text: &str, column: usize) -> Result<TtlSpec, StrategyError> {
    if text == "auto" {
        return Ok(TtlSpec::AUTO);
    }
    if let Some(rest) = text.strip_prefix("auto:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 3 {
            return Err(StrategyError::new(
                column,
                format!("invalid ttl '{text}', expected auto:<delta>:<min>:<max>"),
            ));
        }
        let delta = parts[0]
            .parse::<i8>()
            .map_err(|_| StrategyError::new(column, format!("invalid ttl delta '{}'", parts[0])))?;
        let min = parts[1]
            .parse::<u8>()
            .map_err(|_| StrategyError::new(column, format!("invalid ttl min '{}'", parts[1])))?;
        let max = parts[2]
            .parse::<u8>()
            .map_err(|_| StrategyError::new(column, format!("invalid ttl max '{}'", parts[2])))?;
        if min == 0 || min > max {
            return Err(StrategyError::new(
                column,
                format!("ttl auto range must satisfy 1 <= min <= max, got {min}..={max}"),
            ));
        }
        return Ok(TtlSpec::Auto { delta, min, max });
    }
    match text.parse::<u8>() {
        Ok(0) | Err(_) => Err(StrategyError::new(
            column,
            format!("invalid ttl '{text}' (expected auto or 1..=255)"),
        )),
        Ok(n) => Ok(TtlSpec::Fixed(n)),
    }
}

fn parse_payload(text: &str, column: usize) -> Result<FakePayload, StrategyError> {
    match text {
        "auto" => Ok(FakePayload::Auto),
        "random" => Ok(FakePayload::Random),
        "zero" => Ok(FakePayload::Zero),
        _ => {
            if let Some(host) = text.strip_prefix("sni:") {
                if host.is_empty() {
                    return Err(StrategyError::new(column, "empty payload sni host"));
                }
                return Ok(FakePayload::Sni(host.to_owned()));
            }
            if let Some(hex) = text.strip_prefix("hex:") {
                return decode_hex(hex)
                    .map(FakePayload::Hex)
                    .map_err(|msg| StrategyError::new(column, msg));
            }
            Err(StrategyError::new(
                column,
                format!(
                    "invalid payload '{text}' (expected auto, random, zero, sni:<host> or hex:<bytes>)"
                ),
            ))
        }
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() & 1 != 0 {
        return Err(format!("hex payload has odd length {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = hex_digit(pair[0]).ok_or_else(|| format!("invalid hex payload '{s}'"))?;
        let lo = hex_digit(pair[1]).ok_or_else(|| format!("invalid hex payload '{s}'"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
