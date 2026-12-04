//! Errors in the style of Lua's auxiliary library, so host functions read
//! like the standard ones they sit next to.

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

/// The message of an error as a plugin author wants to read it: the root
/// cause, without mlua's "runtime error:" prefix or the stack traceback.
pub(crate) fn describe(err: &mlua::Error) -> String {
    const MAX_LEN: usize = 512;
    let text = match root_cause(err) {
        mlua::Error::RuntimeError(message) => message.clone(),
        mlua::Error::SyntaxError { message, .. } => message.clone(),
        mlua::Error::MemoryError(_) => "out of memory".to_owned(),
        other => other.to_string(),
    };
    let text = text.split("\nstack traceback:").next().unwrap_or_default().trim_end();
    truncate(text, MAX_LEN)
}

pub(crate) fn root_cause(mut err: &mlua::Error) -> &mlua::Error {
    while let mlua::Error::CallbackError { cause, .. } | mlua::Error::WithContext { cause, .. } = err {
        err = cause;
    }
    err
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
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("héllo", 2), "h...");
        assert_eq!(truncate("hello", 10), "hello");
    }
}
