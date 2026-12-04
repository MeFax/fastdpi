//! Starter plugin produced by `fastdpi plugin new <name>`.

use std::fmt::Write as _;

/// Placeholder replaced by the quoted plugin name.
const NAME_LITERAL: &str = "{{NAME_LITERAL}}";
/// Placeholder replaced by the plugin name for use inside comments.
const NAME_COMMENT: &str = "{{NAME_COMMENT}}";
/// Placeholder replaced by the fastdpi version.
const VERSION: &str = "{{FASTDPI_VERSION}}";

const TEMPLATE: &str = r#"-- {{NAME_COMMENT}}.lua - a fastdpi plugin
--
-- Created for fastdpi {{FASTDPI_VERSION}}. Enable it in a profile with
--
--     fastdpi plugin enable {{NAME_COMMENT}}
--
-- and give it settings in the profile under [plugins.settings.{{NAME_COMMENT}}].
--
-- SANDBOX
--   Plugins run in a sandboxed Lua 5.4 state. Available: string, table, math,
--   utf8 and the safe base functions (pairs, ipairs, next, select, type,
--   tostring, tonumber, pcall, xpcall, error, assert, setmetatable, ...).
--   There is no io, os, require, load, dofile or debug. Every hook call has
--   an instruction budget and the state has a memory limit. A hook that
--   errors, runs too long or returns a malformed value is ignored (fastdpi
--   keeps its own decision); a plugin that fails 5 times in a row is
--   disabled until the next reload.
--
-- API (the global `fastdpi` table)
--   fastdpi.log(level, msg)            level: "trace" | "debug" | "info" | "warn" | "error"
--   fastdpi.version                    fastdpi version string
--   fastdpi.match_host(host, pattern)  hostlist semantics, pattern may be a list:
--                                        "example.com"    the domain and every subdomain
--                                        "*.example.com"  subdomains only
--                                        "=example.com"   exactly this host
--   fastdpi.now_ms()                   milliseconds since the Unix epoch
--   fastdpi.null                       stands for JSON null inside settings arrays

-- Plugin-local state lives in upvalues like this one. Keep it bounded: the
-- memory limit is shared by every plugin of the engine worker.
local settings = {}

return {
  -- Required. ASCII letters, digits, '-' and '_'; should match the file name.
  name = {{NAME_LITERAL}},
  version = "0.1.0",
  description = "Describe what this plugin does",
  author = "you",

  -- Optional. Called once after loading with this plugin's settings (always
  -- a table; empty when the profile has no settings for this plugin).
  on_load = function(s)
    settings = s
    fastdpi.log("debug", next(s) ~= nil and "loaded with settings" or "loaded without settings")
  end,

  -- Optional. Called for every first-flight packet fastdpi intercepted.
  --
  -- ev.protocol     "tls" | "http" | "quic" | "dns" | "discord" | "stun"
  -- ev.host         server name (SNI / Host header) or nil
  -- ev.app          executable name of the sending process or nil
  -- ev.pid          process id or nil
  -- ev.remote_ip    remote address as a string
  -- ev.remote_port  remote port
  -- ev.local_port   local port
  -- ev.strategy     strategy fastdpi is about to apply, nil if it would pass
  -- ev.level        auto-mode escalation level
  -- ev.payload_len  payload size in bytes
  --
  -- Return nil to keep fastdpi's decision, "pass" to leave the packet alone,
  -- "drop" to drop it, or { strategy = "split(1) fake(ttl=auto)" } to apply a
  -- strategy of your own. The first plugin returning something other than
  -- nil wins.
  on_connection = function(ev)
    if fastdpi.match_host(ev.host, "example.com") then
      return { strategy = settings.strategy or "fake(fooling=badseq) split(1, midsni)" }
    end
    return nil
  end,

  -- Optional. Called when fastdpi detects whether a strategy worked.
  --
  -- ev.host, ev.app, ev.strategy, ev.success (boolean), ev.reason (string)
  on_result = function(ev)
    if not ev.success then
      fastdpi.log("info", ev.host .. " failed with " .. tostring(ev.strategy) .. ": " .. ev.reason)
    end
  end,
}
"#;

/// Renders the template for `name`.
pub(crate) fn render(name: &str) -> String {
    let comment: String = name.chars().filter(|c| !c.is_control()).collect();
    TEMPLATE
        .replace(NAME_LITERAL, &lua_quote(name))
        .replace(NAME_COMMENT, &comment)
        .replace(VERSION, env!("CARGO_PKG_VERSION"))
}

/// Quotes `s` as a Lua string literal.
fn lua_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                // `\u{XXX}` is valid in Lua 5.4 string literals.
                let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(lua_quote("abc"), "\"abc\"");
        assert_eq!(lua_quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(lua_quote("\u{1}"), "\"\\u{1}\"");
    }

    #[test]
    fn placeholders_are_replaced() {
        let text = render("my-plugin");
        assert!(!text.contains("{{"), "{text}");
        assert!(text.contains("name = \"my-plugin\""));
        assert!(text.contains("-- my-plugin.lua"));
    }
}
