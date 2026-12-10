# fastdpi

Fast, profile-driven, pluggable DPI circumvention engine for Windows, written in Rust.

fastdpi works around deep packet inspection (DPI) that blocks sites by their
name, in the same family as [zapret](https://github.com/bol-van/zapret) and
[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI). It runs locally and
needs no server or VPN.

Its kernel filter diverts outbound TCP segments that carry data to the
profile's TLS and HTTP ports (443 and 80 by default), the SYN-ACKs that
answer them and outbound QUIC Initials (blocked by default), plus DNS
queries, voice-chat probes or forged resets when the profile turns those
features on. fastdpi parses only the first flight of each connection (its
ClientHello or HTTP request head) and desyncs it for the hosts the profile
targets; every other diverted segment goes back unchanged after one
flow-table lookup. Inbound data, other ports, other UDP traffic and
loopback stay in the kernel fast path. Auto mode reads copies of some
packets without holding them, for every connection on the machine to the
TLS and HTTP ports: the server's resets, ServerHellos, TLS alerts and HTTP
response heads; on the TLS ports also every segment that ends a server
write (PSH), about 1 in 16 of the others, and the client's write ends and
closes. That is how it tells a connection a DPI froze after the handshake
from one that works. The cost is small: about one copy per server write,
plus one per 16 packets of a download.

- **Diagnose first:** `fastdpi check` tells DNS poisoning, TLS resets,
  silent drops, IP blocks and (with `--http`) HTTP block pages apart,
  without admin rights.
- **Tune automatically:** `fastdpi auto` tries curated strategies against
  your own network and saves the first one that works (the least
  invasive; with `--full`, the fastest) as a profile.
- **Adapts while running:** when a strategy stops working for a site, auto
  mode climbs the profile's fallback chain and remembers the result.
- **Game safe:** interception pauses (and the driver can unload) while a
  kernel anti-cheat protected game runs; scopes limit fastdpi to chosen apps.
- **Per-service strategies:** `[[rules]]` give groups of hosts their own
  strategy chains, learned separately, like zapret's `--new` profiles.
- **Scriptable:** sandboxed Lua plugins can override decisions per
  connection.

## Documentation

| Guide | Contents |
|---|---|
| [Strategies](docs/strategies.md) | the strategy language: every action and option, positions and markers (`sni`, `midsld`, ...), fooling methods and when a fake is safe to send, examples |
| [Profiles](docs/profiles.md) | every profile key with its default, inheritance, `[[rules]]`, IP sets, DNS redirect, auto mode and decay |
| [Plugins](docs/plugins.md) | the Lua plugin API, the sandbox and its limits, the example plugins |
| [Troubleshooting](docs/troubleshooting.md) | `check`, `doctor`, `auto`, logs, Windows Defender, anti-cheat, common errors |
| [Turkey](docs/turkey.md) | how blocking works there, the `turkey` profile, what to try |
| [Field tests](docs/field-tests.md) | the measurements behind the `turkey` and `universal` profiles |

## Quick start

```text
fastdpi on                     start the background engine: every site (profile universal)
fastdpi off                    turn bypass off instantly (fastdpi on turns it back on)
fastdpi check discord.com      diagnose how a site is blocked (no admin needed)
fastdpi auto discord.com       find a strategy that works on your network and save it as profile "auto"
fastdpi on -p auto             switch to (or start with) that profile; later plain `fastdpi on` keeps it
fastdpi run -p turkey          run in the foreground with a live event log
```

`fastdpi on` resumes the profile the engine ran last (`on -p NAME`,
`use NAME`), after a restart too; the first time, and after `fastdpi
profile default NAME`, it starts the default profile: `universal` unless
you choose another. `fastdpi profile list` marks both.

Commands that need administrator rights (`on`, `run`, `auto`) ask for them
through UAC; `run` and `auto` continue in a new elevated window. The first
start downloads the WinDivert 2.2.2 driver from its official release and
verifies it against pinned SHA-256 hashes (`fastdpi driver install`).

### Every site: `universal`

`universal` is the default profile: plain `fastdpi on` starts it (or
`fastdpi on -p universal`, to come back to it from another profile). It
works the way GoodbyeDPI is usually run: every site, no lists to keep up to
date. Its chain includes modes known to work against DPIs elsewhere
(GoodbyeDPI `-5` and `-9`, `fakeddisorder`, sequence overlap), but it has
only been measured on one Turkish line (see
[docs/field-tests.md](docs/field-tests.md)). Its `known` rule starts the
sites of two built-in lists, `tr-blocked` (Turkey) and `common`, on the
MD5-only fake. Every other new connection gets a fake hello with a low
TTL and a TCP MD5 signature option, which expires before the server or is
dropped by it, so sites that are not blocked are left working. When a
site keeps failing, auto mode moves it up a chain of other kinds of fakes
and cuts and remembers what worked. DNS goes to OpenDNS on port 5353,
around ISPs that hijack DNS. A blocked site may need a reload or two the
first time.

Every DNS query goes to that one resolver, so a network that lets UDP out
only to its own resolver (a hotel or captive-portal Wi-Fi, a company
firewall, an ISP that filters port 5353) would lose every lookup. The
engine sends the resolver a test query when it starts and pauses the
redirect when it gets no answer, or when three queries in a row go
unanswered: queries then go to the system's resolver, and the redirect
resumes once a test query (one a minute) is answered. `fastdpi on` and
`fastdpi doctor` warn when the resolver does not answer, and `fastdpi
status` shows a paused redirect. See [`[dns]`](docs/profiles.md#dns).

### Turkey

The built-in `turkey` profile was tuned on a Türk Telekom line, where DNS
hijacking and SNI-based DPI work together, and is expected to suit other
Turkish ISPs that use the same kind of DPI (only that line was measured,
see [docs/field-tests.md](docs/field-tests.md)). It sends plain DNS to a
resolver on a non-standard port (`77.88.8.8:1253`) and starts with
MD5-signed and low-TTL fakes, the two kinds that got through in the field
tests. GoodbyeDPI's modes are its fallbacks, and its listed sites have
chains of their own. Sites auto mode finds on its own start with a fake
whose low TTL keeps it from Windows servers, which an MD5-signed fake alone
breaks. `fastdpi on -p turkey` is a good first try; see
[docs/turkey.md](docs/turkey.md).

### Windows Defender

Defender and some antivirus products flag `WinDivert.dll` / `WinDivert64.sys`
as "potentially unwanted" because any program can use the driver to modify
network traffic. This happens to every WinDivert-based tool. fastdpi only
installs the official, signed release and checks its hashes; if the files
are quarantined, restore them and allow them in Defender, or install from a
zip you downloaded yourself with `fastdpi driver install --from-zip FILE`.
More in [docs/troubleshooting.md](docs/troubleshooting.md).

## Installing

`on`, `run`, `auto` and the service run `fastdpi.exe` with administrator
rights, so keep it where only administrators can change it:

- Put `fastdpi.exe` in `C:\Program Files\fastdpi\` (from an elevated
  terminal) and add that folder to `PATH`. In `Downloads` or any other
  folder your account can write, any program running as you could replace
  it or drop a DLL next to it, and so take over those rights. `fastdpi
  doctor` and the elevated commands warn about this.
- `fastdpi service install` copies the running binary into
  `%ProgramFiles%\fastdpi`, holding the file so it cannot be swapped
  meanwhile (this needs an NTFS drive). It restricts that folder to
  administrators, checks the permissions of the copy and of every folder
  above it, and only then registers the service to run as SYSTEM.
  `fastdpi service uninstall` removes the service and the copy.
- Profiles, plugins and the WinDivert files live in `%ProgramData%\fastdpi`,
  which elevated commands restrict to administrators. It is the
  `ProgramData` folder Windows defines: a `ProgramData` or `SystemDrive`
  variable in your environment does not move it. Other users can read it,
  except `state` (learned hosts) and `logs`, which name the sites people
  visit and are readable by administrators only. Junctions and symbolic
  links in it are removed or refused, never followed (see
  [troubleshooting](docs/troubleshooting.md#links-in-the-data-directory)).
- Any user can create that folder before fastdpi first runs elevated, and
  a program that opened it then keeps its access after the permissions
  change. So the elevated start rebuilds the folder when another account
  owns something in it or could change one of its folders or files: new
  folders and files take its place and the old ones are deleted, so a
  handle opened earlier only reaches the deleted copy. Only files that
  SYSTEM, Administrators or TrustedInstaller own, and that no other account
  could have written, keep their place. Files your own account made without
  elevation count as another account's too: your unelevated programs must
  not decide what the elevated engine loads. If a program has something in
  the folder open, Windows does not let it be replaced, and the start fails
  until that program closes or Windows restarts.
- Any other file there may have been planted (say, a
  `profiles\default.toml` that sends your DNS elsewhere). It goes to a
  `quarantine-<date>-<time>` folder in the data directory that only
  administrators can open and fastdpi never loads. The start goes on
  without it and says so on the console and, at error level, in the log;
  `fastdpi status` and `fastdpi doctor` point at the folder until you
  delete it. Review what is in it and copy back (from an elevated
  terminal) only what you recognize.
- The engine loads `WinDivert.dll` and `WinDivert64.sys` only if they match
  the pinned SHA-256 hashes and sit in a folder non-administrators cannot
  change; copies next to the executable in a user folder are ignored.
  WinDivert starts a driver service that is already registered, whatever
  file it names, so the engine opens it only when that service names such a
  file. A service another program registered is refused (`fastdpi driver
  remove` clears it).
- `--home DIR` and `FASTDPI_HOME` replace the data directory with a folder
  you choose. Elevated commands treat it like the default one: they lock it
  down (or rebuild it) before they use it, so afterwards even your own
  account needs an elevated terminal to change it. They refuse it, without
  changing anything, when it holds anything besides fastdpi's own files, or
  when a folder above it lets other accounts delete or rename what is in it
  (any folder in your user profile does), since they could then put
  another folder in its place. `FASTDPI_HOME` in your user environment
  also reaches the programs you elevate.
- Every write to the data directory, including the learned state the
  engine saves every 30 seconds, goes to a new file with a random name,
  which then replaces the old one through checked handles. Deletes go
  through checked handles too: a link that appears in the meantime is
  refused, never followed.
- Every user signed in to the PC can see `status`. Seeing which hosts the
  engine handles (`logs`, and `learned` while it runs) and changing it
  (`on`, `off` with or without `--unload`, `toggle`, `use`, `reload`,
  `stop`, `learned --forget`) takes an elevated terminal or the account
  that started it; `driver unload` always takes an elevated terminal.
- Only SYSTEM and elevated administrators can create the control pipe,
  `\\.\pipe\ProtectedPrefix\Administrators\fastdpi`, and every command
  checks who serves it before it believes an answer. Authorized clients
  use a second pipe, `...\fastdpi-authorized`, which Windows opens for
  nobody else, so other users cannot lock them out by opening many
  connections; on the main pipe each account may hold 4 at once.

## Commands

| Command | What it does |
|---|---|
| `on [-p NAME]`, `off [--unload]`, `toggle` | start / enable, disable, toggle the background engine (without `-p`: the profile it ran last, else the default profile) |
| `status`, `logs [--kind K,...]` | engine state and counters; live event stream (elevated, or the account that started the engine) |
| `use NAME`, `reload`, `stop` | switch profile, re-read profile and plugins, stop the engine |
| `run` | foreground engine with live events (`--strategy`, `--profile-file`, `--compact`, `--no-plugins`) |
| `check DOMAINS [--list L]` | DNS / TLS diagnosis per domain (`--http` adds plain HTTP) |
| `auto [DOMAINS]` | strategy tuner; saves the winner into the chain (rule or profile level) the domains use (`--full`, `--protocol http`, `--save-as`, `--base`, `--dry-run`, `--apply`) |
| `profile list\|show\|new\|edit\|delete\|validate\|default` | profiles (built-in ones are read-only; `profile new X --from NAME` makes one that extends NAME) |
| `plugin list\|new\|enable\|disable\|test` | Lua plugins in the data directory |
| `list show\|cat\|match` | host lists; `match HOST\|IP [--ip IP]` explains why a host is (not) targeted, by which list or rule, and with which chain |
| `learned [--forget HOST [--rule RULE] \| --all]` | what auto mode learned per host and rule |
| `driver status\|install\|unload\|remove` | the WinDivert driver (`install --from-zip` for offline installs) |
| `service install\|uninstall\|start\|stop\|status` | run fastdpi as a Windows service at boot |
| `doctor` | checks elevation, driver, data directory, config, default and last used profile, DNS resolvers the redirect leaves alone, engine and conflicting tools |
| `completions SHELL` | shell completion script |

Global flags: `--home DIR` (or `FASTDPI_HOME`) for the data directory
(default `%ProgramData%\fastdpi`), `-v`/`-vv`, `-q`, `--no-color` (or
`NO_COLOR`) and `--json` for machine-readable output.

Exit codes: `0` success, `1` error, `2` usage error, `3` the engine is not
running (control commands), `130` interrupted with Ctrl+C (`auto`).

## Profiles and strategies

Built-in profiles: `universal` (the default profile), `default` (balanced,
list-based), `turkey`, `discord`, `browsers`, `minimal`, `aggressive`,
`game-safe`. User profiles live in `%ProgramData%\fastdpi\profiles`
and only need the keys they change:

```toml
extends = "default"

[targets]
lists = ["discord", "youtube"]

[tls]
strategy = "fake(fooling=badseq) disorder(1, midsld)"

[[rules]]                          # other strategies for some hosts
name = "telegram"
lists = ["telegram"]
tls.strategy = "split(1) seqovl(681)"
```

A strategy is a small language, for example:

```text
fake(ttl=auto) disorder(2)                       low-TTL fake hello, then the real one split at byte 2, out of order
fake(fooling=badseq) disorder(1, midsld)         fakes the server rejects, real hello cut inside the site name
fakeddisorder(sni+1, fooling=badseq)             every real segment shadowed by a fake one
split(1) seqovl(681)                             first segment starts 681 bytes early with decoy bytes the server discards
hostcase split(host+1)                           plain HTTP: "host:" header and a split inside the host name
```

A TCP fake is only sent when the server is expected to reject it (with
`md5sig`, servers on Windows are the exception, see the strategy reference).
The real data reaches the server byte for byte, with one exception: for
plain HTTP, `hostcase`, `hostmixcase` and `hostspace` edit the Host header
of the real request (its length stays the same). Every built-in profile
but `minimal` uses them in its HTTP chain (`aggressive` from its first
strategy on, the others in fallbacks). The
[strategy reference](docs/strategies.md) and the
[profile reference](docs/profiles.md) cover everything else.

## Building

```text
cargo build --release -p fastdpi     # target\release\fastdpi.exe
cargo test --workspace
```

Rust 1.88 or newer. The engine runs on Windows; the protocol, strategy,
profile and policy crates are portable and tested on Linux as well.
[CONTRIBUTING.md](CONTRIBUTING.md) covers the checks, fuzzing and the live
WinDivert test.

## Responsibility

fastdpi changes how your own computer sends its own traffic; it does not
hide who you are or what you visit. Laws on circumventing blocks differ
between countries and change over time. You are responsible for how you use
it and for the content you access.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
