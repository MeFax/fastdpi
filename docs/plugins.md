# Plugins

Plugins are small Lua 5.4 scripts that the fastdpi engine runs for the connections
it looks at. A plugin can replace the engine's decision for a connection (leave it
alone, drop it, or apply a different [strategy](strategies.md)), and it can be told
whether a connection worked. Plugins run inside the elevated engine. They run in a
sandbox with no access to files, processes or the network, and each call has a
budget. This guide covers where plugins live, how profiles enable them, the API,
the sandbox limits, and the three example plugins in the repository's `plugins/`
folder.

## When to use a plugin

Use [profile keys](profiles.md) when they can express what you want:

| Need | Profile key |
|---|---|
| Leave some programs alone | `scope.exclude-apps` |
| Only touch some programs | `scope.mode = "apps"` with `scope.apps` |
| Target or skip host names and addresses | `targets.lists`, `targets.domains`, `targets.exclude`, `targets.ips` |
| Another strategy or chain for a group of hosts | `[[rules]]` |
| Stronger strategies when one stops working | `tls.fallback`, `http.fallback` and auto mode |

Profile keys are compiled into fast lookups, `fastdpi profile validate` checks them,
and auto mode learns from them. Use a plugin when a decision needs something they
cannot express:

- conditions that combine fields, such as one host only when one program sends it,
  a port, or a payload size;
- state, such as counting connections or remembering what `on_result` reported;
- the clock (`fastdpi.now_ms()`);
- your own logging of decisions and outcomes.

There are limits to what a plugin sees:

- **Only traffic the profile diverts.** The kernel filter is built from the profile
  alone. With `quic.enabled = false`, or `quic.action = "pass"` and no rule with
  another QUIC action, no QUIC packet reaches the engine. With
  `voice.enabled = false` no voice packet reaches it. TLS and HTTP are diverted
  only on the profile's `tls.ports` and `http.ports`, and only while those sections
  are enabled.
- **Only programs in scope.** Connections from programs outside `scope` are passed
  before plugins are asked.
- **No DNS.** Outbound UDP to port 53 goes to the DNS redirector, never to plugins.

Plugins are asked about hosts the profile does not target, or excludes with
`targets.exclude`. They can apply a strategy to such hosts.

## Quick start

```text
fastdpi plugin new my-plugin              create <data dir>\plugins\my-plugin.lua from the template
fastdpi plugin test my-plugin             load it and call on_connection with a sample connection
fastdpi plugin enable my-plugin -p mine   add it to [plugins] enabled in profile "mine"
fastdpi reload                            make the running engine load it
```

`new`, `enable` and `disable` write to the data directory, which only administrators
can change (see [Security](#security)), so run them and your editor elevated. `list`
and `test` only read the directory.

## Files and profiles

A plugin is the file `<data dir>\plugins\<name>.lua`. The data directory is
`%ProgramData%\fastdpi`, or the directory given with `--home DIR` (or, for
commands without administrator rights, `FASTDPI_HOME`).

- `<name>` is 1 to 64 ASCII letters, digits, `-` and `_`. It is both the file stem
  and the name that profiles use. Names Windows reserves for devices (`CON`,
  `PRN`, `AUX`, `NUL`, `COM0` to `COM9`, `LPT0` to `LPT9`, in any case) are
  refused, as they are for profiles: such a file name opens the device.
- The file must be UTF-8 text of at most 1 MiB. A UTF-8 byte order mark and a `#!`
  first line are ignored. Precompiled Lua bytecode is refused.
- The `name` the file declares should match its file name. If they differ, a
  warning is logged and logs use the declared name. Two loaded plugins cannot
  declare the same name.

The repository's `plugins/` folder holds the examples, and release zips include
them in a `plugins` folder next to `fastdpi.exe`. To use one, copy it into the data
directory's `plugins` folder.

A profile enables plugins and passes them settings:

```toml
[plugins]
enabled = ["app-bypass", "youtube-boost"]    # loaded, and asked, in this order

[plugins.settings.youtube-boost]
hosts = ["googlevideo.com", "*.ytimg.com"]
```

- The `enabled` order is both the load order and the order in which
  `on_connection` is asked.
- `[plugins.settings.<name>]` is passed to that plugin's `on_load`. If a profile has
  settings for a plugin that `enabled` does not list, validation warns about it.
- With `extends`, tables merge and arrays replace. A child profile that sets
  `enabled` replaces the base list, while `settings` tables merge key by key.
- Validation checks names in `enabled` against the name rule. A missing file is
  only found when the engine loads the plugins.

### How the engine loads plugins

- The engine loads plugins when it starts (`fastdpi on`, the service, `fastdpi run`).
  It loads them again from disk on `fastdpi reload` and `fastdpi use NAME`. Every
  load starts a fresh Lua state: globals start over, `on_load` runs again, and
  plugins that were disabled after errors come back. Edits to a plugin file take
  effect at the next reload.
- Loading is all or nothing. If any listed plugin fails to load, none of the list
  is loaded, and the start or reload fails with a `plugin error: ...` that names
  the plugin, such as `plugin error: plugin '<name>' failed to load: ...`,
  `... is invalid: ...` or `... not found`. A failed reload leaves the
  running profile and its plugins in place.
- `fastdpi run --no-plugins` loads no plugins, on reloads too. `fastdpi auto` never
  loads plugins.
- `fastdpi status` and the `fastdpi run` header list the loaded plugins. A plugin
  disabled after errors stays in that list.

## Commands

| Command | What it does |
|---|---|
| `fastdpi plugin list` | Every `*.lua` file in the plugins folder, with its name, version, hooks, the profiles that enable it, and its description or load error |
| `fastdpi plugin new NAME` | Writes the template to `<data dir>\plugins\NAME.lua`, creating the folder if needed; never overwrites a file |
| `fastdpi plugin enable NAME [-p PROFILE]` | Appends `NAME` to `[plugins] enabled` of a user profile (default: the profile `fastdpi on` starts, see [`config.toml`](profiles.md#global-settings-configtoml)); the plugin file must exist |
| `fastdpi plugin disable NAME [-p PROFILE]` | Removes `NAME` from that list |
| `fastdpi plugin test NAME` | Loads the plugin and calls `on_connection` once (see [Testing](#testing-a-plugin)) |

`fastdpi reload`, `fastdpi use NAME` and `fastdpi run --no-plugins` are described
in [How the engine loads plugins](#how-the-engine-loads-plugins).

`plugin list` runs the top-level code of each file in the sandbox to read its
metadata, but calls no hooks. With `--json` it prints rows with `file`, `name`,
`version`, `description`, `author`, `hooks`, `enabled_in` and `error`.

`plugin enable` and `disable` refuse built-in profiles; copy one first with
`fastdpi profile new my-default --from default`. Both start from the resolved
list, so a list inherited through `extends` gets written into the profile file.
The file keeps its comments when the single-line `enabled = [...]` entry can be
replaced in place; otherwise it is serialized again. If the profile would no
longer load, the change is undone. Neither command touches a running engine: run
`fastdpi reload` afterwards.

## Writing a plugin

### The plugin table

A plugin file must return a table:

| Field | Type | Meaning |
|---|---|---|
| `name` | string, required | 1 to 64 letters, digits, `-`, `_`; should match the file name |
| `version` | string | Shown by `plugin list`, `plugin test` and the "plugin loaded" log line |
| `description` | string | Shown by `plugin list` and `plugin test` |
| `author` | string | Shown by `plugin test` |
| `on_load` | function | `on_load(settings)`, called once after loading |
| `on_connection` | function | `on_connection(ev)`, asked about each first flight |
| `on_result` | function | `on_result(ev)`, told whether a connection worked |

`version`, `description` and `author` can be left out (they become empty) or given
as numbers (they are converted to strings). Any other type is a load error. Each is
cut at 1024 bytes (the cut is marked with `...`). Hook
fields must be functions or absent. Other fields are ignored. The fields are read
with raw access, so a metatable on the returned table has no effect.

### Skeleton

`fastdpi plugin new my-plugin` writes this file:

```lua
-- my-plugin: a fastdpi plugin.
--
-- Plugins run in a sandbox: the string, table, math and utf8 libraries, the
-- basic functions and the `fastdpi` table (log, version, match_host, now_ms)
-- are available; files, processes and the network are not. Each call has an
-- instruction budget, and a plugin that fails five times in a row is
-- disabled until plugins are reloaded.

local settings = {}

return {
  name = "my-plugin",
  version = "0.1.0",
  description = "",
  author = "",

  -- Called once after loading, with [plugins.settings.my-plugin] from the
  -- profile (an empty table when there is none).
  on_load = function(s)
    settings = s
  end,

  -- Called for each new connection the policy looked at. ev has protocol,
  -- host, app, pid, remote_ip, remote_port, local_port, strategy, level and
  -- payload_len. Return nil to keep fastdpi's decision, "pass", "drop" or
  -- { strategy = "split(1) fake(ttl=4)" }.
  on_connection = function(ev)
    -- if fastdpi.match_host(ev.host, "example.com") then
    --   return { strategy = "split(1)" }
    -- end
    return nil
  end,

  -- Called when fastdpi learns whether a connection worked: ev has host,
  -- app, strategy, success and reason. Uncomment to use.
  -- on_result = function(ev)
  --   fastdpi.log("info", ev.host .. ": " .. tostring(ev.success))
  -- end,
}
```

The top level of the file runs once per load, and also when `plugin list` reads the
file. Locals there, such as `settings` above, keep their values between hook calls
until the next reload. Each plugin has its own globals, its own `fastdpi` table
and its own copies of the library tables. Plugins cannot see or change each other.
Every call gets a fresh `ev` table.

### on_load(settings)

`on_load` runs once, right after the file is loaded and before any traffic reaches
the plugin. It receives `[plugins.settings.<name>]` from the profile, or an empty
table when the profile has none. Its return value is ignored. An error in
`on_load` fails the load, for example `error("settings.apps must be a list")` to
reject bad settings. Because loading is all or nothing, that error stops the
engine's start or reload.

The settings are converted from TOML like this:

| TOML | Lua |
|---|---|
| string, boolean | string, boolean |
| integer | integer |
| float | float |
| array | sequence (indices from 1) |
| table, inline table | table with string keys |
| date or time | not a plain value; write it as a quoted string instead |

Nesting deeper than 64 levels is a load error.

### on_connection(ev)

The engine calls `on_connection` for each first flight it judges, after its own
policy has decided. A first flight is one of these:

- a TLS ClientHello or an HTTP request head, reassembled when it spans several
  segments;
- a QUIC Initial, or a group of Initials;
- a Discord voice IP discovery packet or a STUN packet.

A retransmitted first flight is judged again, so the hook can run more than once
for a connection. The call happens on the packet path while the packet waits, so
keep it short. If the plugins are still busy with another call after 2 ms (a long
`on_connection` for another packet, or an `on_result`), the engine does not wait
longer: the packet gets the policy's decision without the plugins, and the
`plugin_busy` counter of `fastdpi status` goes up.

| Field | Type | Value |
|---|---|---|
| `protocol` | string | `"tls"`, `"http"`, `"quic"`, `"discord"` (voice IP discovery) or `"stun"`; `"unknown"` if the packet could not be classified |
| `host` | string or nil | Server name from the TLS or QUIC SNI or the HTTP `Host` header, lowercased (HTTP: without the port); nil when there is none or it is not printable ASCII, and always for `discord` and `stun` |
| `app` | string or nil | Executable file name of the sender, such as `chrome.exe`; nil when unknown |
| `pid` | integer or nil | Process ID of the sender; nil when unknown |
| `remote_ip` | string | Destination address, such as `203.0.113.7` or `2001:db8::1` |
| `remote_port` | integer | Destination port |
| `local_port` | integer | Source port |
| `strategy` | string or nil | Strategy fastdpi is about to apply, in its canonical text form; nil when fastdpi would pass or drop the packet |
| `level` | integer | Index of that strategy in the chain (0 = `strategy`, 1 = first `fallback`, ...); 0 when `strategy` is nil |
| `payload_len` | integer | Payload bytes of the judged packet (all of a reassembled TLS or HTTP flight) |

The plugin answers with its return value. Only the first return value counts:

| Return | Effect |
|---|---|
| `nil` or `false` | Keep fastdpi's decision; the next plugin is asked |
| `"pass"` | Send the packet unchanged, even if fastdpi would desync or drop it |
| `"drop"` | Drop the packet |
| `{ strategy = "..." }` | Apply this strategy instead; other keys in the table are ignored |
| anything else | Error: counts as a failed call and is treated as `nil` |

`"pass"` and `"drop"` are case-sensitive. The host checks only the shape of a
returned strategy: it must be a string, non-empty after leading and trailing
whitespace is trimmed, and at most 4096 bytes. The engine then parses it like a
profile strategy, with the same rules, including the cap of 32 fake packets and
64 packets in all per planned packet (see [strategies](strategies.md)). If
parsing fails, the engine emits a `plugin-error` event
(`plugin returned an invalid strategy '<text>': <error>`) and keeps its own
decision. That does not count as a failed call. A valid strategy is applied to the
packet the call was about, with the level of the policy's decision. Check
`ev.protocol` before you return a strategy written for one protocol.

A returned strategy goes through the same server check as the profile's levels
(see [profiles](profiles.md), *Windows servers*): when it has a fake that only
an MD5 option protects (`fake(fooling=md5sig)` without `ttl`, `badseq`, `badsum`
or `datanoack`) and the server's SYN-ACK does not say Linux or BSD, the engine
keeps its own decision for that connection, which already skips such levels.
The first time, it logs a warning and emits a `plugin-error` event; this does not
count as a failed call either.

When several plugins are enabled, they are asked in `enabled` order. The first
answer that is not `nil` wins, and later plugins are not called for that packet. A
failed call counts as `nil`, so the next plugin is still asked.

Plugin answers have side effects worth knowing:

- **Auto mode learns nothing from an override.** A connection a plugin dropped,
  passed or desynced with its own strategy tested none of the policy's levels,
  so the policy stops tracking it: its timeouts, resets and retransmissions
  neither count as failures nor escalate or auto-list the host, its successes
  do not count either, and `on_result` is not called for it. A plugin that
  returns `"pass"` for a connection fastdpi would pass anyway (a host it only
  observes) changes nothing, and that connection is still tracked. When the
  plugin's answer is ignored (an invalid strategy, or one refused for the
  server, see above), the policy's decision and its tracking stand.
- **Process lookups.** While a plugin with `on_connection` is loaded, the engine
  looks up the sending process for every judged packet, even when the profile
  does not need it.
- **One call at a time.** All plugins share one Lua state behind a lock, so calls
  from the engine's worker threads and its plugin thread run one after another.
  A packet waits for the lock at most 2 ms (see above). Packets that no plugin
  hook applies to, for example every packet when no plugin has `on_connection`,
  never wait for it.

### on_result(ev)

`on_result` reports whether a TLS or HTTP connection worked, as decided by
fastdpi's outcome tracking:

- **Success:** an HTTP response that is not a block page, or a ServerHello. For a
  desynced TLS connection, `auto.success-bytes` must also come back from the
  server (a connection the server closes before that is not reported).
- **Failure:** a reset (with `auto.reset-is-failure`), a first flight retransmitted
  twice (with `auto.retransmit-is-failure`), no answer within 10 seconds, an HTTP block
  page, a ServerHello that answers a fake, a plaintext TLS alert from the
  server after a desync, or a desynced TLS connection that
  is stuck below `auto.success-bytes` (its server stopped in the middle of a
  write, or never answered the client's first data after the handshake).

See [profiles.md](profiles.md#auto) for the details. A connection that ends without
either, such as one the client closes first, is not reported.

Only connections the policy tracks are reported, so none that a plugin's
`on_connection` answer decided (see above). For hosts it targets, both
successes and failures arrive. For hosts it only observes for
`targets.auto-hostlist`, only failures arrive, with `strategy` nil. QUIC and voice
connections never produce results. Every plugin with `on_result` is called, in
`enabled` order. Return values are ignored.

`on_result` never delays traffic: outcomes wait in a queue for a plugin thread
of their own, which calls the hook in the same Lua state as `on_connection`, so
plugins can remember what it reports. A call therefore comes a little after the
outcome, and the `success`/`failure` event may be logged first. When 256
outcomes are already waiting, further ones are not reported to plugins (they
are still logged as events) and the `plugin_results_dropped` counter of
`fastdpi status` goes up.

| Field | Type | Value |
|---|---|---|
| `host` | string | Host name of the connection |
| `app` | string or nil | Executable file name of the sender, when known |
| `strategy` | string or nil | Strategy the policy chose for the connection; nil for observed hosts |
| `success` | boolean | Whether the connection worked |
| `reason` | string | `"handshake completed"` for a success; for a failure, a reason such as `"connection reset by peer"`, `"no answer (timeout)"`, `"retransmission"`, `"fake reached the server (ttl 9)"`, `"handshake alert from the server"`, `"stalled after 16384 bytes"` or a block page description |

### Helper functions

| Name | Description |
|---|---|
| `fastdpi.log(level, message)` | Logs `message` at `level`: `"error"` or `"err"`, `"warn"` or `"warning"`, `"info"`, `"debug"`, `"trace"` (case-insensitive; any other value logs at info). `fastdpi.log(message)` logs at info. The message is converted like `tostring`. |
| `print(...)` | Logs the arguments, separated by tabs, at info level |
| `fastdpi.match_host(host, pattern)` | `true` when `host` matches `pattern` with host-list rules (below). A nil or malformed host returns `false`; a host that is not a string, or an invalid pattern, raises an error |
| `fastdpi.now_ms()` | Integer milliseconds since the Unix epoch |
| `fastdpi.version` | The fastdpi version string |

A log line is cut at 1024 bytes, and control characters other than tab are
escaped (a newline becomes `\n`), so a plugin cannot forge log lines. A plugin can
log 64 lines per call. The 64th line is followed by `further log lines from this
call are suppressed`, and the rest are dropped.

`match_host` patterns work like a one-pattern host list:

| Pattern | Matches |
|---|---|
| `example.com` or `.example.com` | `example.com` and every subdomain |
| `*.example.com` | Subdomains only |
| `=example.com` | `example.com` only |

Matching is case-insensitive and ignores one trailing dot. International names are
compared in punycode (`bücher.de` matches `xn--bcher-kva.de`). Spaces around the
pattern are trimmed. The pattern is checked before the host, so
`pcall(fastdpi.match_host, nil, pattern)` validates a pattern without matching
anything.

## Sandbox and limits

### Available and removed

| | |
|---|---|
| Libraries | `string`, `table`, `math`, `utf8` |
| Base functions | `assert`, `error`, `ipairs`, `next`, `pairs`, `pcall`, `xpcall`, `rawequal`, `rawget`, `rawlen`, `rawset`, `select`, `setmetatable`, `getmetatable`, `tonumber`, `tostring`, `type`, `_VERSION`, `print`, `_G` (the plugin's own environment) |
| Host API | `fastdpi.log`, `fastdpi.match_host`, `fastdpi.now_ms`, `fastdpi.version` |
| Removed | `io`, `os`, `package`, `require`, `load`, `loadfile`, `dofile`, `debug`, `collectgarbage`, `coroutine`, `warn`, `string.dump` |

Some functions behave differently from standard Lua:

- `getmetatable` returns nil for anything but tables. `setmetatable` refuses a
  metatable with `__gc`.
- `pcall` and `xpcall` cannot catch a call running out of budget. An `xpcall`
  handler runs after the failed call has unwound. Errors raised by host functions
  arrive as strings. `__close` handlers that run while a call unwinds, including
  one that ran out of budget, are held to the same budget.
- `string.find`, `match`, `gmatch` and `gsub` use a port of the Lua 5.4 matcher
  with the same semantics and error messages. It charges every matching step to
  the call's budget, so a pathological pattern fails instead of hanging.
- Library functions written in C run without executing VM instructions, so the
  ones whose work an argument decides pay for it from the instruction budget
  before they start, and check the time limit: about one instruction per
  element for `table.insert` and `remove` (the elements they shift), `move`,
  `concat` and `unpack` (the range), `string.byte` and `utf8.codepoint` (the
  values returned), `string.pack` and `string.unpack` (per format character);
  one per 16 bytes for `string.upper`, `lower`, `reverse`, `utf8.len` and
  `utf8.offset`; one per 64 bytes for `string.rep` (of its result) and
  `string.sub`. Small amounts are free. Building an 8 MB string with
  `string.rep` costs 125,000 of the 200,000 instructions, for example.
- `table.sort` compares in Lua code, through the comparator you pass or `<`,
  so each comparison costs a few instructions: sorting 1,000 elements costs
  about 50,000. A comparison error carries the position `fastdpi-sandbox:<line>`.
- `table.insert`, `remove`, `move`, `concat`, `unpack` and `sort` refuse tables
  or ranges of more than 2,097,152 elements (the memory limit divided by 16).
  They read a table's length (`__len`) once and work over exactly that range.
  `string.rep` of an empty string returns at once.
- `print` and `fastdpi.log` read at most the first 1,028 bytes of a string, or of
  what `tostring` (and so `__tostring` or `__name`) makes of a value, and nothing
  of a line that is suppressed. `print` stops converting its arguments once the
  line has passed 1024 bytes, so the `__tostring` of later arguments does not run.

### Limits

The limits are built in. Profiles cannot change them.

| Limit | Value | When exceeded |
|---|---|---|
| Instructions | 200,000 Lua VM instructions per call. Loading the file, `on_load` and every hook call each get a fresh budget | `exceeded its budget of 200000 instructions` |
| Time | 1 µs per budgeted instruction, at least 50 ms: 200 ms per call, checked every 64 instructions and before every library call that pays for its work | `ran past its time limit` |
| Memory | 32 MiB for the one Lua state that all plugins of the engine share | `ran out of memory (plugins share 33554432 bytes)` |
| Consecutive failed calls | 5 | The plugin is disabled until plugins are reloaded |
| Log output | 64 lines per call, 1024 bytes per line | Extra lines dropped, long lines cut |
| Returned strategy | 4096 bytes | Failed call |
| `gsub` result | 32 MiB, for all results being built at once (a `gsub` callback that calls `gsub` shares it) | Error |
| Plugin metadata | 1024 bytes each for `version`, `description` and `author` | Cut |
| Plugin file | 1 MiB, UTF-8 | Load error |
| Settings | 64 levels of nesting | Load error |

### Errors

- **At load time,** the load fails if the file is too large, not UTF-8, or has a
  syntax error. It also fails if the top level raises an error or runs out of
  budget, returns something other than a valid plugin table, declares a duplicate
  name, or if `on_load` fails. The whole plugin list then fails to load (see
  [How the engine loads plugins](#how-the-engine-loads-plugins)).
- **At call time,** a call fails if the hook raises an error, runs out of
  instructions, time or memory, or returns a value of the wrong shape. A failed
  call is logged as a warning with the plugin and hook names, and treated as
  `nil`. A successful call of either hook resets the count. After 5 failures in a
  row, counted across `on_connection` and `on_result`, the plugin is disabled with
  the error `disabled after 5 consecutive failures; it stays off until plugins are
  reloaded`. Its memory is then freed for the other plugins.
- **A crash of the Lua runtime** (mlua can panic, for instance when memory is at
  the limit and it needs room for the arguments of `print`) is caught. At load
  time the load fails (`panicked inside the Lua runtime: ...`). At call time the
  plugin is disabled at once (`disabled because it crashed the Lua runtime it
  shares with the other plugins`), whatever its count. Either way the Lua state
  all plugins share is replaced by a new one and the other active plugins are
  loaded into it again: their `on_load` runs again and what they kept in Lua
  variables is lost. A plugin that then fails to load is disabled too.

Error messages are cut at 512 bytes and carry no stack traceback. Errors raised in
plugin code include the file and line (`my-plugin.lua:12: ...`).

## Logs and events

**Log lines.** What plugins log with `fastdpi.log` and `print`, and the host's own
messages ("plugin loaded", name mismatches, failed calls, disabling), are tracing
records with the target `fastdpi::plugin` and a `plugin` field. They appear in:

- The engine's log file, `<data dir>\logs\fastdpi.log`. The background engine,
  the service and an elevated `fastdpi run` write it when `log-to-file = true`
  (the default) in `config.toml`, at that file's `log-level` (default `info`). To
  keep plugin debug lines too, set something like
  `log-level = "info,fastdpi::plugin=debug"`.
- The `fastdpi run` console, which shows warnings and errors. Add `-v` to also see
  a plugin's info and debug lines.
- The `fastdpi plugin test` console, which shows plugin lines at info and above.

`fastdpi logs` streams engine events only. It does not show log lines.

**Events.** In `fastdpi logs` and `fastdpi run`, plugin decisions appear the same
way as the policy's own:

| Plugin answer | Event |
|---|---|
| A strategy | `desync`, with the strategy and level |
| `"drop"` | `drop`, detail `dropped` |
| `"pass"` | None; counted as passed in `fastdpi status` |
| A strategy that does not parse | `plugin-error` |
| A strategy with MD5-only fakes for a server not known to be Unix | `desync` with fastdpi's own strategy; the first time also `plugin-error` |

Events do not name the plugin that decided. If you need that, log it from the
plugin. `fastdpi logs --kind plugin-error` shows only rejected strategies.

## Testing a plugin

`fastdpi plugin test NAME` works without administrator rights, a running engine or
the driver. It does the following:

1. Loads `<data dir>\plugins\NAME.lua` alone, in a fresh sandbox with the engine's
   limits, and runs `on_load`. The settings come from `[plugins.settings.NAME]` of
   the profile `fastdpi on` would start (the last used one, else `default-profile`
   in `config.toml`), if that profile loads.
   There is no `-p` option.
2. Prints the name, version, description, author and hooks. It warns if the
   declared name differs from `NAME`.
3. If the plugin has `on_connection`, calls it once with this sample:

   | Field | Value |
   |---|---|
   | `protocol`, `host`, `app`, `pid` | `"tls"`, `"discord.com"`, `"Discord.exe"`, `4242` |
   | `remote_ip`, `remote_port`, `local_port` | `"162.159.135.232"`, `443`, `50123` |
   | `strategy`, `level`, `payload_len` | that profile's `tls.strategy` (nil if it does not load), `0`, `517` |

4. Prints the decision. A returned strategy is parsed the way the engine parses
   it. An error inside `on_connection` (a Lua error, a return value of the wrong
   shape, the instruction or memory limit) is printed as
   `on_connection failed: ...`; the engine would keep its own decision for such a
   connection.

`on_result` is not called. The exit code is 0 on success, and 1 when the plugin
fails to load, its `on_connection` fails, it returns a strategy that does not
parse, or it ends up disabled. With `--json`, the command prints `name`,
`version`, `description`, `author`, `hooks`, `sample`, `decision`, `error` (the
`on_connection` error, or null), `strategy_error` and `active`.

## Example plugins

### app-bypass

This plugin leaves traffic from the listed programs alone. It is useful for
programs that break when their traffic is modified, or that do not need help.

```toml
[plugins.settings.app-bypass]
apps = ["steam.exe", "Teams.exe"]    # executable names, case-insensitive
```

`on_load` lowercases every name into a lookup table. If `apps` is not a list of
strings, it raises an error, so the profile fails to load the plugin instead of
silently doing nothing. `on_connection` returns `"pass"` when `ev.app` is in the
table, and `nil` otherwise, including when the sender is unknown. The plugin
mainly demonstrates the `"pass"` answer. `scope.exclude-apps` does the same job
without a plugin, and connections from programs it excludes never reach plugins.

### youtube-boost

This plugin gives the TLS connections of YouTube's video servers a stronger
strategy than the profile's.

```toml
[plugins.settings.youtube-boost]
strategy = "fake(fooling=badseq, repeat=3) disorder(1, midsni)"   # the default
hosts = ["googlevideo.com"]                                       # the default
```

Both settings are optional. `on_load` checks that `strategy` is a non-empty string.
It also checks that `hosts` is a non-empty list of valid patterns, which it tests
with `pcall(fastdpi.match_host, nil, pattern)`, so a bad pattern fails at load time
rather than on every connection. The strategy text itself is only parsed when the
plugin returns it: a typo shows up as `plugin-error` events, and the profile's
strategy is used instead. `plugin test` does not catch the typo, because its
sample host, `discord.com`, does not match the default `hosts`. `on_connection`
ignores everything but `"tls"`. It returns `{ strategy = strategy }` for the first
pattern that matches `ev.host`, and `nil` otherwise.

### result-log

This plugin logs connection outcomes with the strategy that was used, which helps
when you tune a fallback chain.

```toml
[plugins.settings.result-log]
successes = true    # also log successes (default: failures only)
```

It has only `on_result`. Failures are logged at warn level, and so are visible in
`fastdpi run` without `-v`. Successes are logged at info level when
`successes = true`. A line looks like this:

```text
discord.com failed with fake(ttl=auto) disorder(2) (connection reset by peer) from Discord.exe
```

## Security

- **Plugins run with the engine's rights.** The engine runs with administrator
  rights (`fastdpi on`, `fastdpi run`), or as SYSTEM when it is a service, and
  plugins run inside it. The sandbox is what separates plugin code from those
  rights: plugins load from source text only, get no `io`, `os`, `package`,
  `debug` or `load`, and every call is metered.
- **Plugins decide about traffic.** A plugin can pass, drop or desync any
  connection it is shown. It can also log what it sees: host names, programs,
  process IDs and addresses. Only enable plugins you have read.
- **The data directory is admin-only.** Elevated commands (`on`, `run`,
  `auto`, the `profile` and `plugin` commands that change something, `driver
  install`, `driver remove`, `service install`) lock `%ProgramData%\fastdpi`, or
  the directory `--home` names, down before they use it: everything gets Administrators
  as its owner, SYSTEM and Administrators have full control, and Users can read and
  execute, except in `state` and `logs`, which only SYSTEM and Administrators can
  read. Links planted in the directory are removed. Standard users can read
  plugins, so `plugin list` and `plugin test` work without elevation, but they
  cannot add or change plugins.
- **Each plugin is checked before it loads.** Before the engine loads a profile,
  it checks every plugin the profile enables: no junction, symbolic link or other
  reparse point on the way, and no account other than administrators able to
  change it. A plugin that fails the
  check keeps the profile from loading (see
  [troubleshooting](troubleshooting.md#links-in-the-data-directory)).
- **`--home` and `FASTDPI_HOME`.** A data directory chosen with `--home` is
  locked down like the default one before an elevated command loads its
  plugins. Elevated commands refuse it instead when other accounts could put
  another folder in its place (a folder above it lets them delete or rename
  what is in it, as every folder in a user profile does), or when it holds
  anything besides fastdpi's own files. `FASTDPI_HOME` only counts without
  administrator rights: elevated commands, the daemon and the service ignore
  it, since any program of yours can set it. A quarantine folder is never a
  data directory, so plugins quarantined by a rebuild never load from it.
- **Logs name hosts.** Plugin log lines go to the engine log file under
  `<data dir>\logs`, which only administrators can read. Log no more than you
  need. For problems with the engine itself, see
  [troubleshooting](troubleshooting.md).
