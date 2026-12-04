# fastdpi

Fast, profile-driven, pluggable DPI circumvention engine for Windows, written in Rust.

fastdpi works around deep packet inspection (DPI) that blocks sites by their
name, in the same family as [zapret](https://github.com/bol-van/zapret) and
[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI). It runs locally,
needs no server or VPN, and only touches the first packets of the
connections it targets: everything else stays in the kernel fast path.

- **Diagnose first:** `fastdpi check` tells DNS poisoning, TLS resets,
  silent drops, IP blocks and HTTP block pages apart, without admin rights.
- **Tune automatically:** `fastdpi auto` tries curated strategies against
  your own network and saves the fastest one that works as a profile.
- **Adapts while running:** when a strategy stops working for a site, auto
  mode climbs the profile's fallback chain and remembers the result.
- **Game safe:** interception pauses (and the driver can unload) while a
  kernel anti-cheat protected game runs; scopes limit fastdpi to chosen apps.
- **Scriptable:** sandboxed Lua plugins can override decisions per
  connection.

## Quick start

```text
fastdpi check discord.com      diagnose how a site is blocked (no admin needed)
fastdpi auto discord.com       find the best strategy for your network and save it as profile "auto"
fastdpi on -p auto             start the background engine
fastdpi off                    turn bypass off instantly (fastdpi on turns it back on)
fastdpi run -p turkey          run in the foreground with a live event log
```

Commands that need administrator rights (`on`, `run`, `auto`) ask for them
through UAC; `run` and `auto` continue in a new elevated window. The first
start downloads the WinDivert 2.2.2 driver from its official release and
verifies it against pinned SHA-256 hashes (`fastdpi driver install`).

### Turkey

The built-in `turkey` profile is tuned for Turkish ISPs, which combine DNS
hijacking with SNI-based DPI: it sends plain DNS to a resolver on a
non-standard port (`77.88.8.8:1253`) and starts with the TLS strategies of
GoodbyeDPI's `-5` and `-9` modes. `fastdpi on -p turkey` is a good first try;
`fastdpi auto` finds what works best on your connection.

### Windows Defender

Defender and some antivirus products flag `WinDivert.dll` / `WinDivert64.sys`
as "potentially unwanted" because any program can use the driver to modify
network traffic. This happens to every WinDivert-based tool. fastdpi only
installs the official, signed release and checks its hashes; if the files
are quarantined, restore them and allow them in Defender, or install from a
zip you downloaded yourself with `fastdpi driver install --from-zip FILE`.

## Installing

`on`, `run`, `auto` and the service run `fastdpi.exe` with administrator
rights, so keep it where only administrators can change it:

- Put `fastdpi.exe` in `C:\Program Files\fastdpi\` (from an elevated
  terminal) and add that folder to `PATH`. Run as administrator from
  `Downloads` or another folder your account can write, any program running
  as you could replace it, or drop a DLL next to it, and take over those
  rights. `fastdpi doctor` and the elevated commands warn about this.
- `fastdpi service install` copies the running binary into
  `%ProgramFiles%\fastdpi`, restricts that folder to administrators, checks
  the permissions of the copy and every folder above it, and only then
  registers it to run as SYSTEM. `fastdpi service uninstall` removes the
  service and the copy.
- Profiles, plugins and the WinDivert files live in `%ProgramData%\fastdpi`,
  which the first elevated start restricts to administrators (other users
  can read it). The engine loads `WinDivert.dll` and `WinDivert64.sys` only
  if they match the pinned SHA-256 hashes and sit in a folder non-administrators
  cannot change; copies next to the executable in a user folder are ignored.
- Every user signed in to the PC can see `status` and `logs`. Changing the
  running engine (`on`, `off`, `toggle`, `use`, `reload`, `stop`,
  `learned --forget`, `driver unload`) takes an elevated terminal or the
  account that started it.

## Commands

| Command | What it does |
|---|---|
| `on [-p NAME]`, `off [--unload]`, `toggle` | start / enable, disable, toggle the background engine |
| `status`, `logs [--kind K,...]` | engine state and counters; live event stream |
| `use NAME`, `reload`, `stop` | switch profile, re-read profile and plugins, stop the engine |
| `run` | foreground engine with live events (`--strategy`, `--profile-file`, `--compact`, `--no-plugins`) |
| `check DOMAINS [--list L]` | DNS / TLS / HTTP diagnosis per domain |
| `auto [DOMAINS]` | strategy tuner (`--full`, `--protocol http`, `--save-as`, `--base`, `--dry-run`, `--apply`) |
| `profile list\|show\|new\|edit\|delete\|validate\|default` | profiles (built-in ones are read-only; copy them with `profile new X --from NAME`) |
| `plugin list\|new\|enable\|disable\|test` | Lua plugins in the data directory |
| `list show\|cat\|match` | host lists; `match HOST` explains why a host is (not) targeted |
| `learned [--forget HOST \| --all]` | what auto mode learned per host |
| `driver status\|install\|unload\|remove` | the WinDivert driver (`install --from-zip` for offline installs) |
| `service install\|uninstall\|start\|stop\|status` | run fastdpi as a Windows service at boot |
| `doctor` | checks elevation, driver, data directory, config, default profile, engine and conflicting tools |
| `completions SHELL` | shell completion script |

Global flags: `--home DIR` (or `FASTDPI_HOME`) for the data directory
(default `%ProgramData%\fastdpi`), `-v`/`-vv`, `-q`, `--no-color` (or
`NO_COLOR`) and `--json` for machine-readable output.

Exit codes: `0` success, `1` error, `2` usage error, `3` the engine is not
running (control commands).

## Profiles and strategies

Built-in profiles: `default`, `turkey`, `discord`, `browsers`, `minimal`,
`aggressive`, `game-safe`. User profiles live in `%ProgramData%\fastdpi\profiles`
and only need the keys they change (`extends = "default"`).

A strategy is a small language, for example:

```text
fake(ttl=auto) disorder(2)                       low-TTL fake hello, then the real one split at byte 2, out of order
fake(fooling=badseq|badsum) disorder(2)          fakes the server rejects (bad sequence number / checksum)
fakeddisorder(sni+1, fooling=badseq)             every real segment shadowed by a fake one
split(1) seqovl(681)                             first segment starts 681 bytes early with decoy bytes the server discards
fake(fooling=badseq, tlsmod=rnd|dupsid) split(1) fake hello with a fresh random and the real session id
hostcase split(host+1)                           plain HTTP: "host:" header and a split inside the host name
```

Positions can be absolute (`2`, `-5`) or markers (`sni`, `midsni`,
`endsni`, `host`, `method`, with `+N`/`-N`). Fooling methods: `ttl`,
`badsum`, `badseq`, `md5sig`, `datanoack`, `ts`. Fake TLS hellos accept
`tlsmod=rnd|rndsni|dupsid|padencap` and `tlsrec=<pos>` (split into two
records); QUIC fakes are decryptable Initials with a decoy server name.

A TCP fake is only sent when the server is certain to reject it: a
`ttl` fake must provably expire before the server (based on the hop count
of the server's SYN-ACK), otherwise it gets `badseq` as a backup or is
not sent at all. The real byte stream is never changed.

Browsers' post-quantum ClientHellos (about 2 KB) and QUIC Initials span
several packets; fastdpi holds the first packet for a moment, reads the
server name from the whole hello, and only then decides.

Useful profile keys beyond the strategies:

| Key | Meaning |
|---|---|
| `targets.ips`, `targets.ip-lists` | target by destination address (CIDR, ranges, list files), for connections without a usable name |
| `auto.decay-after`, `auto.decay-successes` | lower a host's level again after a quiet period with successes |
| `auto.hostlist-expire`, `auto.forget-after` | expire automatically listed hosts and stale learned entries |
| `advanced.drop-passive-dpi` | drop resets and redirects forged by passive DPI (GoodbyeDPI `-p`); off by default |

## Building

```text
cargo build --release -p fastdpi     # target\release\fastdpi.exe
cargo test --workspace
```

Rust 1.88 or newer. The engine runs on Windows; the protocol, strategy,
profile and policy crates are portable and tested on Linux as well.

## Responsibility

fastdpi changes how your own computer sends its own traffic; it does not
hide who you are or what you visit. Laws on circumventing blocks differ
between countries and change over time. You are responsible for how you use
it and for the content you access.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
