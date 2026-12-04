//! Conversions between Rust data and Lua values: plugin settings (JSON),
//! hook events and hook return values.

use std::fmt::{self, Write as _};

use mlua::{Lua, Table, Value};

use crate::{ConnectionEvent, Decision, ResultEvent};

/// Maximum nesting depth of settings converted to Lua.
const MAX_SETTINGS_DEPTH: usize = 64;

/// Longest strategy text a plugin may return.
pub(crate) const MAX_STRATEGY_LEN: usize = 4096;

/// Converts plugin settings to the value passed to `on_load`.
///
/// `None` and JSON `null` become an empty table so plugins can always index
/// their settings. Object members that are `null` are omitted (read back as
/// `nil`); `null` array elements become `fastdpi.null` so positions are kept.
pub(crate) fn settings_to_lua(
    lua: &Lua,
    settings: Option<&serde_json::Value>,
) -> mlua::Result<Value> {
    match settings {
        None | Some(serde_json::Value::Null) => Ok(Value::Table(lua.create_table()?)),
        Some(value) => json_to_lua(lua, value, 0),
    }
}

fn json_to_lua(lua: &Lua, value: &serde_json::Value, depth: usize) -> mlua::Result<Value> {
    use serde_json::Value as J;
    if depth > MAX_SETTINGS_DEPTH {
        return Err(mlua::Error::runtime(format!(
            "settings are nested deeper than {MAX_SETTINGS_DEPTH} levels"
        )));
    }
    Ok(match value {
        J::Null => Value::NULL,
        J::Bool(b) => Value::Boolean(*b),
        J::Number(n) => match n.as_i64() {
            Some(i) => Value::Integer(i),
            None => n.as_f64().map_or(Value::NULL, Value::Number),
        },
        J::String(s) => Value::String(lua.create_string(s)?),
        J::Array(items) => {
            let table = lua.create_table_with_capacity(items.len(), 0)?;
            for (index, item) in items.iter().enumerate() {
                table.raw_set(index + 1, json_to_lua(lua, item, depth + 1)?)?;
            }
            Value::Table(table)
        }
        J::Object(members) => {
            let table = lua.create_table_with_capacity(0, members.len())?;
            for (key, item) in members {
                if !item.is_null() {
                    table.raw_set(key.as_str(), json_to_lua(lua, item, depth + 1)?)?;
                }
            }
            Value::Table(table)
        }
    })
}

/// Field names of the `on_connection` event, in [`connection_values`] order.
pub(crate) const CONNECTION_KEYS: [&str; 10] = [
    "protocol",
    "host",
    "app",
    "pid",
    "remote_ip",
    "remote_port",
    "local_port",
    "strategy",
    "level",
    "payload_len",
];

/// Field names of the `on_result` event, in [`result_values`] order.
pub(crate) const RESULT_KEYS: [&str; 5] = ["host", "app", "strategy", "success", "reason"];

/// Pre-created Lua strings for event field names (kept alive so building an
/// event table never has to intern them again).
pub(crate) struct EventKeys {
    pub(crate) connection: Vec<mlua::String>,
    pub(crate) result: Vec<mlua::String>,
}

impl EventKeys {
    pub(crate) fn new(lua: &Lua) -> mlua::Result<Self> {
        let make = |keys: &[&str]| {
            keys.iter()
                .map(|k| lua.create_string(k))
                .collect::<mlua::Result<Vec<_>>>()
        };
        Ok(Self {
            connection: make(&CONNECTION_KEYS)?,
            result: make(&RESULT_KEYS)?,
        })
    }
}

fn opt_str(lua: &Lua, s: Option<&str>) -> mlua::Result<Value> {
    s.map_or(Ok(Value::Nil), |s| lua.create_string(s).map(Value::String))
}

fn int(n: usize) -> Value {
    Value::Integer(i64::try_from(n).unwrap_or(i64::MAX))
}

/// Field values of a connection event (one Lua value per [`CONNECTION_KEYS`]).
pub(crate) fn connection_values(lua: &Lua, ev: &ConnectionEvent<'_>) -> mlua::Result<[Value; 10]> {
    let mut ip = StackStr::new();
    // An `IpAddr` is at most 45 characters, so this cannot overflow.
    write!(ip, "{}", ev.remote_ip).map_err(|_| mlua::Error::runtime("remote address too long"))?;
    Ok([
        Value::String(lua.create_string(ev.protocol)?),
        opt_str(lua, ev.host)?,
        opt_str(lua, ev.app)?,
        ev.pid
            .map_or(Value::Nil, |pid| Value::Integer(i64::from(pid))),
        Value::String(lua.create_string(ip.as_bytes())?),
        Value::Integer(i64::from(ev.remote_port)),
        Value::Integer(i64::from(ev.local_port)),
        opt_str(lua, ev.strategy)?,
        int(ev.level),
        int(ev.payload_len),
    ])
}

/// Field values of a result event (one Lua value per [`RESULT_KEYS`]).
pub(crate) fn result_values(lua: &Lua, ev: &ResultEvent<'_>) -> mlua::Result<[Value; 5]> {
    Ok([
        Value::String(lua.create_string(ev.host)?),
        opt_str(lua, ev.app)?,
        opt_str(lua, ev.strategy)?,
        Value::Boolean(ev.success),
        Value::String(lua.create_string(ev.reason)?),
    ])
}

/// Builds a fresh event table from parallel key/value slices (`nil` values
/// are simply absent).
pub(crate) fn event_table(
    lua: &Lua,
    keys: &[mlua::String],
    values: &[Value],
) -> mlua::Result<Table> {
    let table = lua.create_table_with_capacity(0, keys.len())?;
    for (key, value) in keys.iter().zip(values) {
        if !value.is_nil() {
            table.raw_set(key, value)?;
        }
    }
    Ok(table)
}

/// Interprets the value returned by `on_connection`.
///
/// * `nil` → [`Decision::Default`]
/// * `"pass"` / `"drop"` (ASCII case-insensitive, surrounding whitespace
///   ignored) → [`Decision::Pass`] / [`Decision::Drop`]
/// * `{ strategy = "..." }` with a non-empty string → [`Decision::Strategy`]
///   (trimmed)
///
/// Anything else is an error describing what was wrong.
pub(crate) fn parse_decision(value: &Value) -> Result<Decision, String> {
    match value {
        Value::Nil => Ok(Decision::Default),
        Value::String(s) => {
            let bytes = s.as_bytes();
            let word: &[u8] = &bytes;
            let word = word.trim_ascii();
            if word.eq_ignore_ascii_case(b"pass") {
                Ok(Decision::Pass)
            } else if word.eq_ignore_ascii_case(b"drop") {
                Ok(Decision::Drop)
            } else {
                Err(format!(
                    "unknown decision {} (expected nil, \"pass\", \"drop\" or {{ strategy = \"...\" }})",
                    preview(&s.to_string_lossy())
                ))
            }
        }
        Value::Table(table) => match table.raw_get::<Value>("strategy") {
            Ok(Value::String(s)) => {
                let Ok(text) = s.to_str() else {
                    return Err("decision strategy is not valid UTF-8".to_owned());
                };
                let text = text.trim();
                if text.is_empty() {
                    Err("decision strategy is empty".to_owned())
                } else if text.len() > MAX_STRATEGY_LEN {
                    Err(format!(
                        "decision strategy is longer than {MAX_STRATEGY_LEN} bytes"
                    ))
                } else {
                    Ok(Decision::Strategy(text.to_owned()))
                }
            }
            Ok(other) => Err(format!(
                "decision table needs a string `strategy` field, got {}",
                other.type_name()
            )),
            Err(err) => Err(crate::sandbox::summarize_error(&err)),
        },
        other => Err(format!(
            "unexpected decision of type {} (expected nil, \"pass\", \"drop\" or {{ strategy = \"...\" }})",
            other.type_name()
        )),
    }
}

/// Quoted, length-limited rendering of user text for error messages.
fn preview(text: &str) -> String {
    const MAX: usize = 40;
    let mut out = String::with_capacity(MAX + 8);
    out.push('"');
    for (count, c) in text.chars().enumerate() {
        if count == MAX {
            out.push('…');
            break;
        }
        out.extend(c.escape_debug());
    }
    out.push('"');
    out
}

/// Fixed-capacity, stack-allocated UTF-8 buffer used to format IP addresses
/// without touching the heap.
struct StackStr {
    buf: [u8; 64],
    len: usize,
}

impl StackStr {
    const fn new() -> Self {
        Self {
            buf: [0; 64],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Write for StackStr {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Formats an address the same way [`connection_values`] does (test helper).
#[cfg(test)]
fn format_ip(ip: std::net::IpAddr) -> String {
    let mut buf = StackStr::new();
    write!(buf, "{ip}").expect("fits");
    String::from_utf8(buf.as_bytes().to_vec()).expect("utf8")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn decisions() {
        let lua = Lua::new();
        let s = |text: &str| Value::String(lua.create_string(text).expect("string"));
        assert_eq!(parse_decision(&Value::Nil), Ok(Decision::Default));
        assert_eq!(parse_decision(&s("pass")), Ok(Decision::Pass));
        assert_eq!(parse_decision(&s(" DROP ")), Ok(Decision::Drop));
        assert!(parse_decision(&s("bogus")).is_err());
        assert!(parse_decision(&Value::Integer(4)).is_err());
        assert!(parse_decision(&Value::Boolean(false)).is_err());

        let t = lua.create_table().expect("table");
        assert!(parse_decision(&Value::Table(t.clone())).is_err());
        t.raw_set("strategy", "  split(1)  ").expect("set");
        assert_eq!(
            parse_decision(&Value::Table(t.clone())),
            Ok(Decision::Strategy("split(1)".to_owned()))
        );
        t.raw_set("strategy", "   ").expect("set");
        assert!(parse_decision(&Value::Table(t.clone())).is_err());
        t.raw_set("strategy", 5).expect("set");
        assert!(parse_decision(&Value::Table(t.clone())).is_err());
        t.raw_set("strategy", "x".repeat(MAX_STRATEGY_LEN + 1))
            .expect("set");
        assert!(parse_decision(&Value::Table(t)).is_err());
    }

    #[test]
    fn preview_is_bounded() {
        let long = "y".repeat(500);
        assert!(preview(&long).len() < 60);
        assert_eq!(preview("a\"b"), "\"a\\\"b\"");
    }

    #[test]
    fn ip_formatting_fits_on_stack() {
        assert_eq!(
            format_ip(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))),
            "255.255.255.255"
        );
        let worst = IpAddr::V6(Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        assert_eq!(format_ip(worst), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
        let mapped = IpAddr::V6(Ipv4Addr::new(255, 255, 255, 255).to_ipv6_mapped());
        assert_eq!(format_ip(mapped), "::ffff:255.255.255.255");
    }

    #[test]
    fn settings_conversion() {
        let lua = Lua::new();
        let json = serde_json::json!({
            "s": "text", "i": -3, "big": u64::MAX, "f": 1.5, "b": true, "n": null,
            "arr": [1, null, "x"], "obj": { "deep": { "deeper": [true] } }
        });
        let v = settings_to_lua(&lua, Some(&json)).expect("convert");
        lua.globals().set("s", v).expect("set");
        lua.globals().set("null", Value::NULL).expect("set");
        let ok: bool = lua
            .load(
                r#"
                return s.s == "text" and s.i == -3 and math.type(s.i) == "integer"
                   and s.big == 18446744073709551615.0 and s.f == 1.5 and s.b == true
                   and s.n == nil and #s.arr == 3 and s.arr[1] == 1 and s.arr[2] == null
                   and s.arr[3] == "x" and s.obj.deep.deeper[1] == true
                "#,
            )
            .eval()
            .expect("eval");
        assert!(ok);

        let empty = settings_to_lua(&lua, None).expect("convert");
        assert!(matches!(empty, Value::Table(ref t) if t.is_empty()));
        let null = settings_to_lua(&lua, Some(&serde_json::Value::Null)).expect("convert");
        assert!(matches!(null, Value::Table(_)));
    }

    #[test]
    fn settings_depth_is_limited() {
        let lua = Lua::new();
        let mut value = serde_json::json!(1);
        for _ in 0..(MAX_SETTINGS_DEPTH + 5) {
            value = serde_json::Value::Array(vec![value]);
        }
        assert!(settings_to_lua(&lua, Some(&value)).is_err());
    }
}
