# fastdpi plugins

fastdpi can be extended with small Lua 5.4 scripts. A plugin can watch every
connection fastdpi intercepts, override the decision for it (leave it alone,
drop it, or apply a strategy of its own) and react to the outcome fastdpi
detects (the strategy worked or failed).

Plugins live in `<fastdpi root>/plugins/<name>.lua` and are enabled per
profile, in order:

```toml
[plugins]
enabled = ["game-guard", "youtube-boost", "sni-logger"]

[plugins.settings.youtube-boost]
quic = "drop"
hosts = ["ytimg.com"]
```

Useful commands:

```text
fastdpi plugin list             # installed plugins and their metadata
fastdpi plugin new my-plugin    # create plugins/my-plugin.lua from the template
fastdpi plugin test my-plugin   # load it in a sandbox and report problems
fastdpi plugin enable my-plugin [--profile NAME]
fastdpi plugin disable my-plugin [--profile NAME]
```

## Example plugins

| plugin | what it does |
|---|---|
| [`game-guard`](game-guard.lua) | forces `pass` for known game and anti-cheat executables, so their traffic is never modified. Enable it first. |
| [`youtube-boost`](youtube-boost.lua) | applies a stronger TLS strategy to `googlevideo.com` and drops its QUIC traffic so browsers fall back to TLS. |
| [`sni-logger`](sni-logger.lua) | logs which application connects to which host, plus the outcomes fastdpi detects. Never changes a decision. |

## Anatomy of a plugin

A plugin is a Lua file that returns a table:

```lua
return {
  name = "youtube-boost",          -- required, identifier
  version = "1.0.0",
  description = "Stronger strategy for googlevideo.com",
  author = "someone",

  -- optional: called once after loading, with this plugin's settings
  on_load = function(settings) end,

  -- optional: called for every intercepted first-flight packet that the
  -- policy matched (or would pass). Return nil to keep fastdpi's decision,
  -- "pass", "drop", or { strategy = "split(1) fake(ttl=4)" }.
  on_connection = function(ev)
    if ev.host and ev.host:find("googlevideo%.com$") then
      return { strategy = "fake(fooling=badseq, repeat=3) disorder(1, midsni)" }
    end
  end,

  -- optional: outcome notification (success / failure detected).
  on_result = function(ev) fastdpi.log("info", ev.host .. " " .. tostring(ev.success)) end,
}
```

* `name` is required: 1-64 ASCII letters, digits, `-` or `_`, starting with a
  letter or digit. It must be unique (case-insensitively) and should match the
  file name. `version` defaults to `"0.0.0"`; `description` and `author` are
  optional strings.
* Code at the top level of the file runs once, when the plugin is loaded. Keep
  plugin state in `local` variables (upvalues); it persists between calls.

## Hooks

### `on_load(settings)`

Called once after loading. `settings` is always a table: the plugin's
`[plugins.settings.<name>]` section converted from JSON (empty when the
profile has none):

| JSON | Lua |
|---|---|
| object | table with string keys |
| array | sequence (1-based) |
| integer | integer |
| other number | float |
| string / boolean | string / boolean |
| `null` object member | absent (`nil`) |
| `null` array element | `fastdpi.null` (keeps positions; note it is truthy) |

An error raised by `on_load` makes loading fail.

### `on_connection(ev)`

Called for every intercepted first-flight packet. Fields of `ev`:

| field | type | meaning |
|---|---|---|
| `protocol` | string | `"tls"`, `"http"`, `"quic"`, `"dns"`, `"discord"` or `"stun"` |
| `host` | string or nil | server name (TLS/QUIC SNI, HTTP Host) |
| `app` | string or nil | executable name of the sending process |
| `pid` | integer or nil | process id |
| `remote_ip` | string | remote address (`"1.2.3.4"`, `"2001:db8::1"`) |
| `remote_port` | integer | remote port |
| `local_port` | integer | local port |
| `strategy` | string or nil | strategy fastdpi is about to apply; nil when it would pass |
| `level` | integer | auto-mode escalation level |
| `payload_len` | integer | payload size in bytes |

Return value:

| return | effect |
|---|---|
| `nil` | keep fastdpi's own decision |
| `"pass"` | do not touch this packet |
| `"drop"` | drop this packet |
| `{ strategy = "..." }` | apply this strategy (fastdpi validates the text) |

`"pass"`/`"drop"` are case-insensitive and the strategy text is trimmed.
Plugins are asked in load order and **the first one returning something other
than `nil` wins**; later plugins are not called for that packet. Each plugin
gets its own copy of `ev`.

### `on_result(ev)`

Called for every active plugin when fastdpi detects the outcome of a strategy.
Fields: `host` (string), `app` (string or nil), `strategy` (string or nil),
`success` (boolean), `reason` (string). The return value is ignored.

## The `fastdpi` API table

| function | description |
|---|---|
| `fastdpi.log(level, msg)` | logs `msg` at `"trace"`, `"debug"`, `"info"`, `"warn"` (or `"warning"`) or `"error"`, tagged with the plugin name. With a single argument the message is logged at `info`. Non-string values are rendered without calling `__tostring`; use `tostring` yourself if you need it. |
| `fastdpi.version` | the fastdpi version string |
| `fastdpi.match_host(host, pattern)` | `true` when `host` matches `pattern` (hostlist semantics, see below). `pattern` may also be a list of patterns. A `nil` host never matches, so `fastdpi.match_host(ev.host, ...)` is always safe. |
| `fastdpi.now_ms()` | milliseconds since the Unix epoch (integer) |
| `fastdpi.null` | placeholder for JSON `null` inside settings arrays |

`print(...)` also works: it logs its arguments, tab-separated, at `info`.

### Host patterns

| pattern | matches |
|---|---|
| `example.com` | `example.com` and every subdomain |
| `.example.com` | same as above |
| `*.example.com` | subdomains only (not `example.com` itself) |
| `=example.com` | exactly `example.com` |

Matching is case-insensitive and a trailing dot is ignored. Invalid patterns
(spaces, stray `*`, empty labels, more than 253 characters) never match.

## Sandbox and limits

Plugins run in a sandboxed Lua 5.4 state:

* Only `string`, `table`, `math`, `utf8` and the safe base functions
  (`assert`, `error`, `getmetatable`, `ipairs`, `next`, `pairs`, `pcall`,
  `print`, `rawequal`, `rawget`, `rawlen`, `rawset`, `select`,
  `setmetatable`, `tonumber`, `tostring`, `type`, `xpcall`, `_VERSION`) are
  available. There is no `io`, `os`, `package`, `require`, `load`,
  `loadfile`, `dofile`, `debug`, `coroutine`, `collectgarbage` or
  `string.dump`.
* Every plugin has its own globals and its own copies of the library tables:
  plugins cannot see or break each other. The string metatable is locked
  (`getmetatable("")` returns `false`), `__gc` metamethods are refused and
  precompiled bytecode cannot be loaded.
* Every call (top-level code, `on_load`, each hook call) has an instruction
  budget (200 000 VM instructions by default). Running out of it, raising an
  error or returning a malformed value makes fastdpi ignore the plugin for
  that call (its own decision is kept) and logs the problem.
* A plugin that fails 5 times in a row is disabled until plugins are reloaded;
  any successful call resets the count. The memory a disabled plugin held is
  released.
* The Lua state of each engine worker has a memory limit (32 MiB by default)
  shared by all its plugins, so keep caches bounded (see `sni-logger`).
* Each engine worker runs its own copy of every plugin: plugin state is per
  worker, not global.
* The budget counts Lua instructions; a single expensive library call (such
  as a pathological pattern match on a huge string) is bounded only by the
  memory limit, so avoid matching patterns against unbounded input.

## Writing a plugin

1. `fastdpi plugin new my-plugin` creates a commented starter file.
2. Edit it; `fastdpi plugin test my-plugin` loads it in a sandbox and reports
   syntax errors, invalid metadata and errors raised at load time.
3. `fastdpi plugin enable my-plugin` adds it to the active profile.

Tips:

* Return `nil` unless you really want to override fastdpi: the policy, the
  auto mode and the anti-cheat guard usually know best.
* Check `ev.strategy == nil` to respect app scoping: it means fastdpi decided
  not to touch the connection.
* Keep hooks cheap: they run on the packet path for the first packet of every
  intercepted connection.
