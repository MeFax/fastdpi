//! Errors in the style of Lua's auxiliary library, so host functions read
//! like the standard ones they sit next to.

use std::borrow::Cow;
use std::fmt;

use mlua::{Lua, Value};

/// An error raised by a host function itself, as opposed to one passing
/// through it from Lua code. [`located`] gives it the caller's position.
#[derive(Debug)]
struct HostError(String);

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostError {}

/// `luaL_error` for host functions; see [`located`].
pub(crate) fn runtime(message: impl Into<String>) -> mlua::Error {
    mlua::Error::external(HostError(message.into()))
}

/// Prefixes an error raised by a host function with the position of the Lua
/// code that called it (`plugin.lua:12: malformed pattern ...`), as
/// `luaL_error` does. Errors coming up from Lua code already carry their
/// own position and are returned unchanged. Call it where a host function
/// returns to Lua.
pub(crate) fn located(lua: &Lua, err: mlua::Error) -> mlua::Error {
    let mlua::Error::ExternalError(inner) = &err else { return err };
    let Some(HostError(message)) = inner.downcast_ref::<HostError>() else { return err };
    let place = lua
        .inspect_stack(1, |caller| {
            let line = caller.current_line()?;
            let source = caller.source().short_src?.into_owned();
            Some(format!("{source}:{line}: "))
        })
        .flatten()
        .unwrap_or_default();
    mlua::Error::RuntimeError(format!("{place}{message}"))
}

/// The type name Lua's `type()` would report.
pub(crate) fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Integer(_) | Value::Number(_) => "number",
        Value::LightUserData(_) | Value::UserData(_) | Value::Error(_) => "userdata",
        other => other.type_name(),
    }
}

/// `luaL_argerror`: `bad argument #2 to 'find' (string expected, got nil)`.
pub(crate) fn bad_argument(n: usize, function: &str, message: &str) -> mlua::Error {
    runtime(format!("bad argument #{n} to '{function}' ({message})"))
}

/// Longest error message [`describe`] returns, in bytes.
const MAX_MESSAGE_LEN: usize = 512;

/// Longest message [`bounded`] keeps: room for everything [`describe`] can
/// show, and for the traceback marker after it.
const MAX_PASSED_ERROR_LEN: usize = 4096;

/// The message of an error as a plugin author wants to read it: the root
/// cause, without mlua's "runtime error:" prefix or the stack traceback.
pub(crate) fn describe(err: &mlua::Error) -> String {
    // Borrowed: a message raised by plugin code can be as long as the memory
    // limit allows, and only its start is kept.
    let text: Cow<'_, str> = match root_cause(err) {
        mlua::Error::RuntimeError(message) => Cow::Borrowed(message),
        mlua::Error::SyntaxError { message, .. } => Cow::Borrowed(message),
        mlua::Error::MemoryError(_) => Cow::Borrowed("out of memory"),
        other => Cow::Owned(other.to_string()),
    };
    let text = text.split("\nstack traceback:").next().unwrap_or_default().trim_end();
    truncate(text, MAX_MESSAGE_LEN)
}

/// An error coming up from plugin code, cut down before a host function
/// passes it on. mlua copies a Lua error value into the Rust heap whole, and
/// a host function that returns the error leaves that copy in the Lua state,
/// where the memory limit does not see it, until the garbage collector
/// frees it. What remains is everything [`describe`] can show.
pub(crate) fn bounded(err: mlua::Error) -> mlua::Error {
    match err {
        mlua::Error::RuntimeError(message) if message.len() > MAX_PASSED_ERROR_LEN => {
            mlua::Error::RuntimeError(truncate(&message, MAX_PASSED_ERROR_LEN))
        }
        other => other,
    }
}

pub(crate) fn root_cause(mut err: &mlua::Error) -> &mlua::Error {
    while let mlua::Error::CallbackError { cause, .. } | mlua::Error::WithContext { cause, .. } = err {
        err = cause;
    }
    err
}

/// The first `max` bytes of a Lua string as text, invalid UTF-8 replaced.
/// Only that much is copied: a plugin's string can be as large as the
/// memory limit, and the copy would be outside it.
pub(crate) fn lossy_head(s: &mlua::String, max: usize) -> String {
    let bytes = s.as_bytes();
    String::from_utf8_lossy(&bytes[..bytes.len().min(max)]).into_owned()
}

/// [`truncate`] for a Lua string, copying no more of it than is kept.
pub(crate) fn truncate_lua(s: &mlua::String, max: usize) -> String {
    // A few bytes past the cut, so a longer string still reads as longer
    // than `max` (replacing invalid UTF-8 never shortens text).
    truncate(&lossy_head(s, max.saturating_add(4)), max)
}

/// At most `max` bytes, cut at a character boundary.
pub(crate) fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_unwraps_callbacks_and_drops_tracebacks() {
        let inner = mlua::Error::runtime("boom\nstack traceback:\n\t[C]: in ?");
        let err = mlua::Error::CallbackError { traceback: "stack traceback: ...".into(), cause: inner.into() };
        assert_eq!(describe(&err), "boom");
        assert_eq!(describe(&mlua::Error::MemoryError("not enough memory".into())), "out of memory");
    }

    #[test]
    fn passed_on_errors_are_bounded_but_read_the_same() {
        let long = format!("plugin.lua:1: {}\nstack traceback:\n\t[C]: in ?", "x".repeat(1 << 20));
        let short = mlua::Error::runtime("plugin.lua:2: boom\nstack traceback:\n\t[C]: in ?");
        for err in [mlua::Error::runtime(long), short] {
            let message = describe(&err);
            let cut = bounded(err);
            let mlua::Error::RuntimeError(text) = &cut else { panic!("not a runtime error: {cut:?}") };
            assert!(text.len() <= MAX_PASSED_ERROR_LEN + 3, "{} bytes kept", text.len());
            assert_eq!(describe(&cut), message);
        }
        let memory = bounded(mlua::Error::MemoryError("not enough memory".into()));
        assert!(matches!(memory, mlua::Error::MemoryError(_)));
    }

    #[test]
    fn lua_strings_are_cut_before_they_are_copied() {
        let lua = Lua::new();
        let big = lua.create_string("é".repeat(1 << 19)).expect("string");
        assert_eq!(lossy_head(&big, 4), "éé");
        assert_eq!(truncate_lua(&big, 5), "éé...");
        let short = lua.create_string(b"ab\xffc").expect("string");
        assert_eq!(truncate_lua(&short, 64), "ab\u{fffd}c");
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("héllo", 2), "h...");
        assert_eq!(truncate("hello", 10), "hello");
    }
}
