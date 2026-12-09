//! Lua 5.4 pattern matching (`string.find`, `match`, `gmatch` and `gsub`),
//! ported from `lstrlib.c` so that the work can be metered.
//!
//! The C matcher backtracks without ever returning to the VM, so the
//! instruction hook cannot stop it: `("a"):rep(1e5):find(".-.-.-b")` runs
//! for hours. This port follows `lstrlib.c` from Lua 5.4.8 function by
//! function, with the same semantics and error messages, and charges every
//! matching step to the call's budget. Plain `find` uses a linear-time
//! substring search instead of lstrlib's quadratic `lmemfind`.

use std::sync::Arc;

use mlua::{Function, Lua, MultiValue, Table, Value};

use crate::args::{bad_argument, bounded, located, runtime, type_name};
use crate::budget::{Budget, Meter};

/// `LUA_MAXCAPTURES`.
const MAX_CAPTURES: usize = 32;
/// `MAXCCALLS` in lstrlib.c: recursion limit of the matcher.
const MAX_MATCH_DEPTH: usize = 200;
const CAP_UNFINISHED: isize = -1;
const CAP_POSITION: isize = -2;
const SPECIALS: &[u8] = b"^$*+?.([%-";
const ESC: u8 = b'%';

/// Replaces the pattern functions of the shared `string` table.
pub(crate) fn install(lua: &Lua, string: &Table, budget: &Arc<Budget>, max_output: usize) -> mlua::Result<()> {
    let b = Arc::clone(budget);
    string.raw_set(
        "find",
        lua.create_function(move |lua, args: MultiValue| find_aux(lua, &b, &args, true).map_err(|e| located(lua, e)))?,
    )?;
    let b = Arc::clone(budget);
    string.raw_set(
        "match",
        lua.create_function(move |lua, args: MultiValue| find_aux(lua, &b, &args, false).map_err(|e| located(lua, e)))?,
    )?;
    let b = Arc::clone(budget);
    string.raw_set(
        "gmatch",
        lua.create_function(move |lua, args: MultiValue| gmatch(lua, &b, &args).map_err(|e| located(lua, e)))?,
    )?;
    let b = Arc::clone(budget);
    string.raw_set(
        "gsub",
        lua.create_function(move |lua, args: MultiValue| {
            gsub(lua, &b, &args, max_output).map_err(|e| located(lua, e))
        })?,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The matcher

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capture {
    /// Byte range of the subject.
    Text(usize, usize),
    /// A `()` capture: 1-based position.
    Position(usize),
}

struct MatchState<'a> {
    src: &'a [u8],
    pat: &'a [u8],
    /// Recursion levels left before "pattern too complex".
    depth: usize,
    level: usize,
    capture: [(usize, isize); MAX_CAPTURES],
    meter: Meter<'a>,
}

impl<'a> MatchState<'a> {
    fn new(src: &'a [u8], pat: &'a [u8], budget: &'a Budget) -> Self {
        MatchState {
            src,
            pat,
            depth: MAX_MATCH_DEPTH,
            level: 0,
            capture: [(0, 0); MAX_CAPTURES],
            meter: Meter::new(budget),
        }
    }

    /// `reprepstate`
    fn reset(&mut self) {
        self.level = 0;
    }

    /// Subject byte, or the NUL that terminates every Lua string.
    fn s_at(&self, i: usize) -> u8 {
        self.src.get(i).copied().unwrap_or(0)
    }

    /// Pattern byte, or NUL past the end.
    fn p_at(&self, i: usize) -> u8 {
        self.pat.get(i).copied().unwrap_or(0)
    }

    fn check_capture(&self, l: u8) -> mlua::Result<usize> {
        let index = isize::from(l) - isize::from(b'1');
        match usize::try_from(index) {
            Ok(i) if i < self.level && self.capture[i].1 != CAP_UNFINISHED => Ok(i),
            _ => Err(runtime(format!("invalid capture index %{}", index + 1))),
        }
    }

    fn capture_to_close(&self) -> mlua::Result<usize> {
        (0..self.level)
            .rev()
            .find(|&i| self.capture[i].1 == CAP_UNFINISHED)
            .ok_or_else(|| runtime("invalid pattern capture"))
    }

    /// Index just past the single-character class starting at `p`.
    fn class_end(&self, mut p: usize) -> mlua::Result<usize> {
        let c = self.p_at(p);
        p += 1;
        match c {
            ESC => {
                if p >= self.pat.len() {
                    return Err(runtime("malformed pattern (ends with '%')"));
                }
                Ok(p + 1)
            }
            b'[' => {
                if self.p_at(p) == b'^' {
                    p += 1;
                }
                // The first character is part of the set even if it is ']'.
                loop {
                    if p >= self.pat.len() {
                        return Err(runtime("malformed pattern (missing ']')"));
                    }
                    let c = self.pat[p];
                    p += 1;
                    if c == ESC && p < self.pat.len() {
                        p += 1;
                    }
                    if self.p_at(p) == b']' {
                        break;
                    }
                }
                Ok(p + 1)
            }
            _ => Ok(p),
        }
    }

    /// `matchbracketclass`: `p` is the '[', `end` the closing ']'.
    fn match_bracket_class(&self, c: u8, mut p: usize, end: usize) -> bool {
        let mut found = true;
        if self.p_at(p + 1) == b'^' {
            found = false;
            p += 1;
        }
        loop {
            p += 1;
            if p >= end {
                return !found;
            }
            if self.pat[p] == ESC {
                p += 1;
                if match_class(c, self.p_at(p)) {
                    return found;
                }
            } else if self.p_at(p + 1) == b'-' && p + 2 < end {
                p += 2;
                if self.pat[p - 2] <= c && c <= self.pat[p] {
                    return found;
                }
            } else if self.pat[p] == c {
                return found;
            }
        }
    }

    fn single_match(&self, s: usize, p: usize, ep: usize) -> bool {
        let Some(&c) = self.src.get(s) else { return false };
        match self.p_at(p) {
            b'.' => true,
            ESC => match_class(c, self.p_at(p + 1)),
            b'[' => self.match_bracket_class(c, p, ep - 1),
            pc => pc == c,
        }
    }

    fn match_balance(&mut self, s: usize, p: usize) -> mlua::Result<Option<usize>> {
        if p + 1 >= self.pat.len() {
            return Err(runtime("malformed pattern (missing arguments to '%b')"));
        }
        let (open, close) = (self.pat[p], self.pat[p + 1]);
        if self.s_at(s) != open {
            return Ok(None);
        }
        let mut depth = 1usize;
        for i in s + 1..self.src.len() {
            self.meter.tick()?;
            let c = self.src[i];
            if c == close {
                depth -= 1;
                if depth == 0 {
                    return Ok(Some(i + 1));
                }
            } else if c == open {
                depth += 1;
            }
        }
        Ok(None)
    }

    fn max_expand(&mut self, s: usize, p: usize, ep: usize) -> mlua::Result<Option<usize>> {
        let mut i = 0;
        while self.single_match(s + i, p, ep) {
            self.meter.tick()?;
            i += 1;
        }
        loop {
            if let Some(end) = self.do_match(s + i, ep + 1)? {
                return Ok(Some(end));
            }
            if i == 0 {
                return Ok(None);
            }
            i -= 1;
        }
    }

    fn min_expand(&mut self, mut s: usize, p: usize, ep: usize) -> mlua::Result<Option<usize>> {
        loop {
            if let Some(end) = self.do_match(s, ep + 1)? {
                return Ok(Some(end));
            }
            if !self.single_match(s, p, ep) {
                return Ok(None);
            }
            s += 1;
        }
    }

    fn start_capture(&mut self, s: usize, p: usize, what: isize) -> mlua::Result<Option<usize>> {
        if self.level >= MAX_CAPTURES {
            return Err(runtime("too many captures"));
        }
        self.capture[self.level] = (s, what);
        self.level += 1;
        let res = self.do_match(s, p)?;
        if res.is_none() {
            self.level -= 1;
        }
        Ok(res)
    }

    fn end_capture(&mut self, s: usize, p: usize) -> mlua::Result<Option<usize>> {
        let l = self.capture_to_close()?;
        // Matching only moves forward, so the capture never ends before it starts.
        self.capture[l].1 = isize::try_from(s - self.capture[l].0).unwrap_or(isize::MAX);
        let res = self.do_match(s, p)?;
        if res.is_none() {
            self.capture[l].1 = CAP_UNFINISHED;
        }
        Ok(res)
    }

    fn match_capture(&mut self, s: usize, l: u8) -> mlua::Result<Option<usize>> {
        let l = self.check_capture(l)?;
        let (init, len) = self.capture[l];
        // A position capture has a negative length and never matches text.
        let Ok(len) = usize::try_from(len) else { return Ok(None) };
        self.meter.bytes(len)?;
        let matches = self.src.len() - s >= len && self.src[init..init + len] == self.src[s..s + len];
        Ok(matches.then_some(s + len))
    }

    /// `match`: the end of the match of `pat[p..]` at `s`, if any.
    fn do_match(&mut self, s: usize, p: usize) -> mlua::Result<Option<usize>> {
        if self.depth == 0 {
            return Err(runtime("pattern too complex"));
        }
        self.depth -= 1;
        let res = self.match_here(s, p);
        self.depth += 1;
        res
    }

    fn match_here(&mut self, mut s: usize, mut p: usize) -> mlua::Result<Option<usize>> {
        // The loop stands in for lstrlib's `goto init` tail calls.
        loop {
            self.meter.tick()?;
            if p == self.pat.len() {
                return Ok(Some(s));
            }
            match self.pat[p] {
                b'(' => {
                    return if self.p_at(p + 1) == b')' {
                        self.start_capture(s, p + 2, CAP_POSITION)
                    } else {
                        self.start_capture(s, p + 1, CAP_UNFINISHED)
                    };
                }
                b')' => return self.end_capture(s, p + 1),
                b'$' if p + 1 == self.pat.len() => {
                    return Ok((s == self.src.len()).then_some(s));
                }
                ESC if self.p_at(p + 1) == b'b' => match self.match_balance(s, p + 2)? {
                    Some(end) => {
                        s = end;
                        p += 4;
                    }
                    None => return Ok(None),
                },
                ESC if self.p_at(p + 1) == b'f' => {
                    p += 2;
                    if self.p_at(p) != b'[' {
                        return Err(runtime("missing '[' after '%f' in pattern"));
                    }
                    let ep = self.class_end(p)?;
                    let previous = if s == 0 { 0 } else { self.s_at(s - 1) };
                    if !self.match_bracket_class(previous, p, ep - 1)
                        && self.match_bracket_class(self.s_at(s), p, ep - 1)
                    {
                        p = ep;
                    } else {
                        return Ok(None);
                    }
                }
                ESC if self.p_at(p + 1).is_ascii_digit() => match self.match_capture(s, self.p_at(p + 1))? {
                    Some(end) => {
                        s = end;
                        p += 2;
                    }
                    None => return Ok(None),
                },
                _ => {
                    let ep = self.class_end(p)?;
                    let suffix = self.p_at(ep);
                    if !self.single_match(s, p, ep) {
                        if matches!(suffix, b'*' | b'?' | b'-') {
                            p = ep + 1;
                            continue;
                        }
                        return Ok(None);
                    }
                    match suffix {
                        b'?' => {
                            if let Some(end) = self.do_match(s + 1, ep + 1)? {
                                return Ok(Some(end));
                            }
                            p = ep + 1;
                        }
                        b'+' => return self.max_expand(s + 1, p, ep),
                        b'*' => return self.max_expand(s, p, ep),
                        b'-' => return self.min_expand(s, p, ep),
                        _ => {
                            s += 1;
                            p = ep;
                        }
                    }
                }
            }
        }
    }

    /// `get_onecapture`: capture `i`, or the whole match `s..e` when the
    /// pattern has no captures and `i == 0`.
    fn get_capture(&self, i: usize, s: usize, e: usize) -> mlua::Result<Capture> {
        if i >= self.level {
            if i != 0 {
                return Err(runtime(format!("invalid capture index %{}", i + 1)));
            }
            return Ok(Capture::Text(s, e));
        }
        let (init, len) = self.capture[i];
        match len {
            CAP_UNFINISHED => Err(runtime("unfinished capture")),
            CAP_POSITION => Ok(Capture::Position(init + 1)),
            len => Ok(Capture::Text(init, init + len.unsigned_abs())),
        }
    }

    fn capture_value(&mut self, lua: &Lua, capture: Capture) -> mlua::Result<Value> {
        Ok(match capture {
            Capture::Text(from, to) => {
                self.meter.bytes(to - from)?;
                Value::String(lua.create_string(&self.src[from..to])?)
            }
            Capture::Position(pos) => Value::Integer(to_integer(pos)),
        })
    }

    /// `push_captures`: every capture, or the whole match when there are
    /// none and `whole` is given.
    fn captures(&mut self, lua: &Lua, whole: Option<(usize, usize)>, out: &mut Vec<Value>) -> mlua::Result<()> {
        let count = if self.level == 0 && whole.is_some() { 1 } else { self.level };
        let (s, e) = whole.unwrap_or((0, 0));
        for i in 0..count {
            let capture = self.get_capture(i, s, e)?;
            out.push(self.capture_value(lua, capture)?);
        }
        Ok(())
    }
}

fn match_class(c: u8, class: u8) -> bool {
    let res = match class.to_ascii_lowercase() {
        b'a' => c.is_ascii_alphabetic(),
        b'c' => c.is_ascii_control(),
        b'd' => c.is_ascii_digit(),
        b'g' => c.is_ascii_graphic(),
        b'l' => c.is_ascii_lowercase(),
        b'p' => c.is_ascii_punctuation(),
        // C isspace, which unlike u8::is_ascii_whitespace includes '\v'.
        b's' => matches!(c, b' ' | b'\t'..=b'\r'),
        b'u' => c.is_ascii_uppercase(),
        b'w' => c.is_ascii_alphanumeric(),
        b'x' => c.is_ascii_hexdigit(),
        b'z' => c == 0,
        _ => return class == c,
    };
    if class.is_ascii_lowercase() { res } else { !res }
}

fn to_integer(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

// ---------------------------------------------------------------------------
// Argument handling with lauxlib's messages

fn check_string(lua: &Lua, args: &MultiValue, n: usize, function: &str) -> mlua::Result<mlua::String> {
    match args.get(n - 1) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v @ (Value::Integer(_) | Value::Number(_))) => {
            lua.coerce_string(v.clone())?.ok_or_else(|| bad_argument(n, function, "string expected, got number"))
        }
        Some(other) => Err(bad_argument(n, function, &format!("string expected, got {}", type_name(other)))),
        None => Err(bad_argument(n, function, "string expected, got no value")),
    }
}

fn opt_integer(lua: &Lua, args: &MultiValue, n: usize, function: &str) -> mlua::Result<Option<i64>> {
    let no_integer = || bad_argument(n, function, "number has no integer representation");
    match args.get(n - 1) {
        None | Some(Value::Nil) => Ok(None),
        Some(Value::Integer(i)) => Ok(Some(*i)),
        Some(Value::Number(f)) => float_to_integer(*f).map(Some).ok_or_else(no_integer),
        Some(v @ Value::String(_)) => match lua.coerce_integer(v.clone())? {
            Some(i) => Ok(Some(i)),
            None if lua.coerce_number(v.clone())?.is_some() => Err(no_integer()),
            None => Err(bad_argument(n, function, "number expected, got string")),
        },
        Some(other) => Err(bad_argument(n, function, &format!("number expected, got {}", type_name(other)))),
    }
}

fn float_to_integer(f: f64) -> Option<i64> {
    // 2^63 is exactly representable; every float below it in magnitude
    // with no fractional part converts without loss.
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    (f.fract() == 0.0 && (-LIMIT..LIMIT).contains(&f)).then_some(f as i64)
}

fn truthy(value: Option<&Value>) -> bool {
    !matches!(value, None | Some(Value::Nil) | Some(Value::Boolean(false)))
}

/// `posrelatI`: a 1-based start position clipped to `[1, inf)`.
fn start_position(pos: i64, len: usize) -> usize {
    if pos > 0 {
        usize::try_from(pos).unwrap_or(usize::MAX)
    } else if pos == 0 || pos.unsigned_abs() > len as u64 {
        1
    } else {
        len - pos.unsigned_abs() as usize + 1
    }
}

fn no_specials(pattern: &[u8]) -> bool {
    !pattern.iter().any(|c| SPECIALS.contains(c))
}

fn fail() -> MultiValue {
    MultiValue::from_vec(vec![Value::Nil])
}

// ---------------------------------------------------------------------------
// string.find / string.match

fn find_aux(lua: &Lua, budget: &Budget, args: &MultiValue, find: bool) -> mlua::Result<MultiValue> {
    let name = if find { "find" } else { "match" };
    let subject = check_string(lua, args, 1, name)?;
    let pattern = check_string(lua, args, 2, name)?;
    let init = opt_integer(lua, args, 3, name)?.unwrap_or(1);
    let src = subject.as_bytes();
    let pat = pattern.as_bytes();
    let init = start_position(init, src.len()) - 1;
    if init > src.len() {
        return Ok(fail());
    }

    if find && (truthy(args.get(3)) || no_specials(&pat)) {
        let mut meter = Meter::new(budget);
        meter.bytes(src.len() - init)?;
        meter.flush()?;
        return Ok(match memchr::memmem::find(&src[init..], &pat) {
            Some(at) => MultiValue::from_vec(vec![
                Value::Integer(to_integer(init + at + 1)),
                Value::Integer(to_integer(init + at + pat.len())),
            ]),
            None => fail(),
        });
    }

    let (anchor, pat) = match pat.strip_prefix(b"^") {
        Some(rest) => (true, rest),
        None => (false, &pat[..]),
    };
    let mut ms = MatchState::new(&src, pat, budget);
    let mut start = init;
    loop {
        ms.reset();
        if let Some(end) = ms.do_match(start, 0)? {
            let mut out = Vec::new();
            if find {
                out.push(Value::Integer(to_integer(start + 1)));
                out.push(Value::Integer(to_integer(end)));
                ms.captures(lua, None, &mut out)?;
            } else {
                ms.captures(lua, Some((start, end)), &mut out)?;
            }
            ms.meter.flush()?;
            return Ok(MultiValue::from_vec(out));
        }
        if anchor || start >= src.len() {
            break;
        }
        start += 1;
    }
    ms.meter.flush()?;
    Ok(fail())
}

// ---------------------------------------------------------------------------
// string.gmatch

struct GMatch {
    subject: mlua::String,
    pattern: mlua::String,
    /// Where the next search starts.
    position: usize,
    /// End of the previous match, so an empty match is not repeated there.
    last_match: Option<usize>,
}

fn gmatch(lua: &Lua, budget: &Arc<Budget>, args: &MultiValue) -> mlua::Result<Function> {
    let subject = check_string(lua, args, 1, "gmatch")?;
    let pattern = check_string(lua, args, 2, "gmatch")?;
    let init = opt_integer(lua, args, 3, "gmatch")?.unwrap_or(1);
    let len = subject.as_bytes().len();
    // Past the end: an iterator that finds nothing.
    let position = (start_position(init, len) - 1).min(len + 1);
    let mut state = GMatch { subject, pattern, position, last_match: None };
    let budget = Arc::clone(budget);
    lua.create_function_mut(move |lua, ()| state.next(lua, &budget).map_err(|e| located(lua, e)))
}

impl GMatch {
    fn next(&mut self, lua: &Lua, budget: &Budget) -> mlua::Result<MultiValue> {
        let src = self.subject.as_bytes();
        let pat = self.pattern.as_bytes();
        let mut ms = MatchState::new(&src, &pat, budget);
        for start in self.position..=src.len() {
            ms.reset();
            if let Some(end) = ms.do_match(start, 0)?
                && Some(end) != self.last_match
            {
                self.position = end;
                self.last_match = Some(end);
                let mut out = Vec::new();
                ms.captures(lua, Some((start, end)), &mut out)?;
                ms.meter.flush()?;
                return Ok(MultiValue::from_vec(out));
            }
        }
        ms.meter.flush()?;
        Ok(MultiValue::new())
    }
}

// ---------------------------------------------------------------------------
// string.gsub

enum Replacement {
    Text(mlua::String),
    Call(Function),
    Index(Table),
}

/// The result being built. It lives on the Rust heap, outside Lua's memory
/// accounting, so it is capped at the state's memory limit: all the results
/// being built at once together, as a callback can start another `gsub`
/// while this one is half done.
struct Output<'a> {
    bytes: Vec<u8>,
    limit: usize,
    budget: &'a Budget,
}

impl Output<'_> {
    fn push(&mut self, bytes: &[u8], meter: &mut Meter<'_>) -> mlua::Result<()> {
        meter.bytes(bytes.len())?;
        self.budget.reserve(bytes.len(), self.limit)?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

impl Drop for Output<'_> {
    fn drop(&mut self) {
        self.budget.release(self.bytes.len());
    }
}

fn gsub(lua: &Lua, budget: &Budget, args: &MultiValue, max_output: usize) -> mlua::Result<(Value, i64)> {
    let subject = check_string(lua, args, 1, "gsub")?;
    let pattern = check_string(lua, args, 2, "gsub")?;
    let src = subject.as_bytes();
    let max_replacements =
        opt_integer(lua, args, 4, "gsub")?.unwrap_or_else(|| to_integer(src.len()).saturating_add(1));
    let replacement = match args.get(2) {
        Some(v @ (Value::String(_) | Value::Integer(_) | Value::Number(_))) => Replacement::Text(
            lua.coerce_string(v.clone())?.ok_or_else(|| bad_argument(3, "gsub", "string/function/table expected"))?,
        ),
        Some(Value::Function(f)) => Replacement::Call(f.clone()),
        Some(Value::Table(t)) => Replacement::Index(t.clone()),
        other => {
            let got = other.map_or("no value", type_name);
            return Err(bad_argument(3, "gsub", &format!("string/function/table expected, got {got}")));
        }
    };

    let pat = pattern.as_bytes();
    let (anchor, pat) = match pat.strip_prefix(b"^") {
        Some(rest) => (true, rest),
        None => (false, &pat[..]),
    };
    let mut ms = MatchState::new(&src, pat, budget);
    let mut out = Output { bytes: Vec::new(), limit: max_output, budget };
    let mut position = 0;
    let mut last_match = None;
    let mut count: i64 = 0;
    let mut changed = false;
    while count < max_replacements {
        ms.reset();
        match ms.do_match(position, 0)? {
            Some(end) if Some(end) != last_match => {
                count += 1;
                changed |= add_value(lua, budget, &mut ms, &mut out, position, end, &replacement)?;
                position = end;
                last_match = Some(end);
            }
            _ if position < src.len() => {
                out.push(&src[position..=position], &mut ms.meter)?;
                position += 1;
            }
            _ => break,
        }
        if anchor {
            break;
        }
    }
    let result = if changed {
        out.push(&src[position..], &mut ms.meter)?;
        Value::String(lua.create_string(&out.bytes)?)
    } else {
        Value::String(subject.clone())
    };
    ms.meter.flush()?;
    Ok((result, count))
}

/// `add_value`: appends the replacement for the match `s..e`; returns
/// whether anything changed.
fn add_value(
    lua: &Lua,
    budget: &Budget,
    ms: &mut MatchState<'_>,
    out: &mut Output<'_>,
    s: usize,
    e: usize,
    replacement: &Replacement,
) -> mlua::Result<bool> {
    let value = match replacement {
        Replacement::Text(text) => {
            add_text(ms, out, s, e, &text.as_bytes())?;
            return Ok(true);
        }
        Replacement::Call(function) => {
            let mut args = Vec::new();
            ms.captures(lua, Some((s, e)), &mut args)?;
            let _nested = budget.enter()?;
            function.call::<Value>(MultiValue::from_vec(args)).map_err(bounded)?
        }
        Replacement::Index(table) => {
            let capture = ms.get_capture(0, s, e)?;
            let key = ms.capture_value(lua, capture)?;
            let _nested = budget.enter()?;
            table.get::<Value>(key).map_err(bounded)?
        }
    };
    match value {
        Value::Nil | Value::Boolean(false) => {
            out.push(&ms.src[s..e], &mut ms.meter)?;
            Ok(false)
        }
        Value::String(text) => {
            out.push(&text.as_bytes(), &mut ms.meter)?;
            Ok(true)
        }
        v @ (Value::Integer(_) | Value::Number(_)) => {
            let text = lua.coerce_string(v)?.ok_or_else(|| runtime("invalid replacement value (a number)"))?;
            out.push(&text.as_bytes(), &mut ms.meter)?;
            Ok(true)
        }
        other => Err(runtime(format!("invalid replacement value (a {})", type_name(&other)))),
    }
}

/// `add_s`: a replacement string with `%0`-`%9` and `%%` escapes.
fn add_text(ms: &mut MatchState<'_>, out: &mut Output<'_>, s: usize, e: usize, text: &[u8]) -> mlua::Result<()> {
    let mut rest = text;
    while let Some(at) = memchr::memchr(ESC, rest) {
        out.push(&rest[..at], &mut ms.meter)?;
        let escaped = rest.get(at + 1).copied().unwrap_or(0);
        match escaped {
            ESC => out.push(b"%", &mut ms.meter)?,
            b'0' => out.push(&ms.src[s..e], &mut ms.meter)?,
            b'1'..=b'9' => match ms.get_capture(usize::from(escaped - b'1'), s, e)? {
                Capture::Text(from, to) => out.push(&ms.src[from..to], &mut ms.meter)?,
                Capture::Position(pos) => out.push(pos.to_string().as_bytes(), &mut ms.meter)?,
            },
            _ => return Err(runtime("invalid use of '%' in replacement string")),
        }
        rest = &rest[at + 2..];
    }
    out.push(rest, &mut ms.meter)
}

#[cfg(test)]
mod tests;
