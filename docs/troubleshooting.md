# Troubleshooting

Symptom, cause, fix. Commands that change the running engine, and `logs`
and `learned`, which name the hosts it handles, need an elevated terminal
or the account that started it (see [Elevation and UAC](#elevation-and-uac)).

## First steps

1. `fastdpi doctor`: elevation, driver, data directory, config, default
   profile, DNS resolvers, engine and other DPI tools. Fix every failure
   first.
2. `fastdpi check SITE`: how the site is blocked. No admin rights needed.
3. `fastdpi status`: is the engine on, and are the counters moving?
4. `fastdpi logs`: live events while you open the site in a browser.
5. `fastdpi list match HOST`: is the host targeted by the profile, and
   with which chain?
6. `fastdpi learned`: which strategy level auto mode uses for the host.

## Diagnosing a site: `fastdpi check`

`check` runs as a normal user and never starts the engine. Per domain it:

1. **Resolves three ways in parallel**: the system resolver; DNS-over-HTTPS
   addressed by IP (`https://1.1.1.1/dns-query`, then `https://8.8.8.8/resolve`);
   and plain DNS to `--alt-dns` (default `77.88.8.8:1253`). Probes go to a
   trusted address (DoH first, then the alternative resolver, the system
   resolver last), IPv4 first; private and bogon addresses (`0.0.0.0`,
   `127.x`, `10.x`, `100.64/10`, ...) are never probed.
2. **Decides whether DNS is poisoned**: the system resolver answers NXDOMAIN,
   nothing, or only bogons while a trusted resolver has a real IPv4 address.
   A system answer that merely differs (common with CDNs) counts only when
   TLS to the system address fails and TLS to the trusted address works.
3. **Probes TLS** on port 443: a full handshake with SNI = the domain, real
   certificate checks and ALPN `h2`/`http/1.1`.
4. **Probes HTTP** on port 80 with `--http`: HTTP 451, a 3xx redirect
   that looks like a block page, or known block-page text (Turkish BTK,
   Roskomnadzor, Iran, generic "has been blocked" wording) is a block page.
   Redirects are judged by the same rules as auto mode's (see
   [profiles.md](profiles.md#auto)): one that leaves the site for an IP
   address, a known block-page host, or a host or path that names the
   block. Ordinary redirects to another site, such as `youtube.com` to
   `youtu.be` or a site moving to `www`, are not.

| Label | JSON `blocking` | What the probes saw | What to do |
|---|---|---|---|
| `reachable` | `none` | Handshake worked, DNS is clean | Nothing blocked from here; see [below](#when-check-and-the-browser-disagree) |
| `DNS poisoning` | `dns` | System DNS is tampered with; the real address works | A profile with `[dns] mode = "redirect"` (for example `turkey`) |
| `DPI: TLS reset` | `sni-reset` | Reset or closed (RST or FIN) after the ClientHello | `fastdpi auto DOMAIN` |
| `DPI: TLS blackhole` | `sni-blackhole` | TCP connected, no TLS answer before the timeout | `fastdpi auto DOMAIN`; strategies with fakes usually help |
| `IP block` | `ip` | TCP connect refused, failed or timed out | fastdpi cannot help: a VPN or proxy is needed (or the site is down) |
| `HTTP block page` | `http-block-page` | TLS worked, plain HTTP got a block page | Enable the `http` rule (`hostcase`, `hostspace`, `split(host+1)`); `fastdpi auto --protocol http` |
| `DPI: HTTP reset` | `http-reset` | TLS worked (or was not probed), the plain-HTTP request was reset or closed | Enable the `http` rule; `fastdpi auto --protocol http` |
| `DPI: HTTP blackhole` | `http-blackhole` | TLS worked (or was not probed), TCP to port 80 connected but the request got no answer | Enable the `http` rule; `fastdpi auto --protocol http` |
| `HTTPS only` | `https-only` | TLS worked, but TCP to port 80 was refused or failed | Nothing to bypass: the address is reachable, the site just does not serve plain HTTP from here; use `https://` |
| `unknown` | `unknown` | No usable address, a TLS alert, a certificate error, another error | Check the connection; retry with a longer `--timeout` |

A TLS failure wins over the HTTP result. A completed TLS handshake proves
the address reachable, so an HTTP failure after it is never an `IP block`:
it is `HTTPS only` when port 80 does not connect, or an HTTP verdict
(`DPI: HTTP reset`, `DPI: HTTP blackhole`, `HTTP block page`) when it does.
`HTTPS only` does not count towards `N of M domains look blocked`. When DNS
is poisoned as well, a second advice line says to enable DNS redirect too;
when DoH says the name does not exist, `check` asks you to check the
spelling. A certificate error means something answered in the server's place
(a possible man-in-the-middle or block page). `IP block` also covers a plain outage.

```text
✗ discord.com  DPI: TLS reset
    DNS   system 162.159.137.232 · DoH 162.159.137.232, 162.159.135.232 +4 · alt ...
    TLS   connection reset (162.159.137.232:443, 31 ms)
    → DPI resets TLS connections that name discord.com. fastdpi can bypass this: ...
```

The DNS line shows up to two addresses per resolver (`+N` more),
`NXDOMAIN`, `failed (...)` or `skipped`, and `poisoned` per step 2.
`TLS not probed (no usable address)` means no resolver produced a public
address. Several domains end with `N of M domains look blocked` (`unknown`
counts). `check` exits 0 whatever the verdicts; use `--json` in scripts.

| Flag | Meaning |
|---|---|
| `DOMAINS...` | Domains or URLs (`https://discord.com/app` becomes `discord.com`) |
| `-l, --list NAME` | Also every host of a built-in list, a list in `<data dir>\lists`, or a file (`*.x` and `=x` become `x`) |
| `--timeout SECS` | Per-step timeout, default 5 |
| `--http` | Also probe plain HTTP on port 80 |
| `--alt-dns IP:PORT` | Alternative resolver, default `77.88.8.8:1253`; a bare IP means port 53; `off` disables it |

### When check and the browser disagree

- **The engine is on.** `check` does not turn it off, so with a global scope
  its connections to targeted hosts are desynced like any program's, and its
  system DNS lookup may be redirected: that verifies a bypass. Run
  `fastdpi off` first to see the raw blocking.
- **Hello size.** `check` sends rustls's small ClientHello; browsers send
  post-quantum hellos of about 2 KB over two TCP segments, which some DPI
  boxes treat differently. `fastdpi auto` probes with a browser-sized hello
  (2015 bytes), so trust its baseline for browsers.
- **Redirects with `--http`.** A redirect counts as a block page only when
  it leaves the site (compared by registrable domain, with the Public Suffix
  List) for an IP address, a known block-page host, or a host name or path
  that names the block; an ordinary redirect elsewhere, such as a short
  link's, does not. The reason names which, as in
  `redirected to a block page (an IP address): 198.51.100.7`.

## Checking the setup: `fastdpi doctor`

One line per check, a hint below problems. `doctor` exits 1 when any check
fails, prints the engine log path if the file exists, and supports `--json`.

| Check | Warning or failure | Fix |
|---|---|---|
| `elevation` | Warning: not elevated | Fine for `check` and `status`; `on`, `run` and `auto` ask for rights |
| `install location` | Warning: other accounts can change the running `fastdpi.exe` | Move it to `%ProgramFiles%\fastdpi`, or `fastdpi service install` |
| `windivert` | Warning: the engine will not load the files in a folder (reason given) | `fastdpi driver install` from an elevated terminal |
| `windivert` | Failure: driver files not found | `fastdpi driver install`, or just `fastdpi on` |
| `driver service` | Warning: state unknown (Windows error shown) | `not installed yet` is normal before the first start |
| `fastdpi service` | Failure: the service runs a binary other accounts can change | `fastdpi service uninstall`, then `service install` (elevated) |
| `data directory` | Warning: missing, or read-only for this user | Normal: `on`, `run` and `driver install` create it; only administrators change it |
| `data directory` | Failure: not writable while elevated | Check the folder's permissions |
| `data directory` | Failure (elevated): it is a junction, symbolic link or other reparse point, or is reached through one; fastdpi does not follow it | `fastdpi on`, `run` or `service install` moves a link another account made aside, or refuses to start (see [Links in the data directory](#links-in-the-data-directory)) |
| `data security` | Warning (elevated, default data directory only): a link, a reparse point, or permissions the next elevated start would have to repair; the first problem is named | `fastdpi on`, `run` or `service install` repairs it, or refuses to start (see [Links in the data directory](#links-in-the-data-directory)) |
| `quarantine` | Warning: a `quarantine-<date>-<time>` folder holds files a rebuild of the data directory left out, because another account could have planted them | Review them from an elevated terminal, copy back only what you recognize, then delete the folder (see [Links in the data directory](#links-in-the-data-directory)) |
| `config` | Failure: `config.toml` does not parse | Fix it, or delete it to go back to the defaults |
| `default profile` | Warning: loads with warnings; failure: does not load | `fastdpi profile validate NAME`, or `fastdpi profile default OTHER` |
| `last profile` | Shown only when `fastdpi on` would resume a profile other than the default one (`last-profile` in `config.toml`). Warning: it no longer loads, so `on` starts the default profile | Fix it (`fastdpi profile validate NAME`), or forget it with `fastdpi profile default NAME` |
| `dns resolvers` | Shown only when the profile `fastdpi on` starts redirects DNS with `private-resolvers = "gateway"`. Warning: a DNS server Windows uses is at a private address and is not the gateway of its network (the next hop of one of its default routes, or a link-local IPv6 router on an adapter with a default route), so its queries are not redirected (adapter named) | Nothing, for a company DNS server or a Pi-hole; if it only passes queries on to the ISP (a second router, a mesh node) and answers are hijacked, set `[dns] private-resolvers = "all"` in your own profile |
| `dns ipv6` | Shown only when the profile `fastdpi on` starts redirects DNS without `upstream-v6`, this machine reaches the IPv6 Internet, and an adapter with an IPv6 default route has an IPv6 DNS server. Warning: queries Windows sends to that server over IPv6 are not redirected (servers and adapters named) | Set `[dns] upstream-v6` in your own profile, e.g. `"[2a02:6b8::feed:ff]:1253"` as in `turkey` (see [profiles.md](profiles.md#dns)) |
| `engine` | Failure: the engine failed (its error follows); warning: stopped, not answering, or cannot reach it | `fastdpi stop`, then `fastdpi on`; the engine log says why it failed |
| `conflicts` | Warning: `also running: goodbyedpi.exe (pid N)` | Stop the other tool: two tools rewriting the same packets break each other |

`conflicts` matches `goodbyedpi.exe`, `winws.exe` (zapret) and any process
whose name starts with `zapret` or `spoofdpi`. A different WinDivert version
loaded by another tool also shows up as WinDivert code 654 (see below). An
engine that answers but has failed makes the `engine` line a failure,
`failed: <error> (pid N, profile P)`, and `doctor` exits with 1.

## Finding a strategy: `fastdpi auto`

`auto` validates its arguments, then (from a terminal that is not elevated)
continues in a new elevated window. It installs the driver if needed, pauses
a running background engine for the duration, and starts a private engine
that touches only the tuner's own connections, without plugins, the
anti-cheat guard, or saved learning.

The pause belongs to `auto`'s connection to the engine: the engine comes
back on as soon as `auto` ends, however it ends (done, Ctrl+C, its window
closed, the process killed). Meanwhile `fastdpi status` shows `paused (by
fastdpi auto)`. A second `auto` shares the pause, and the engine comes back
on when the last one ends. `fastdpi on`, `off`, `toggle` or the hotkey
during a pause end it: the engine stays as they leave it, and `auto` says
so when it finishes (its measurements may be off if the engine was turned
on meanwhile). An engine started by an older fastdpi cannot be paused this
way; `auto` turns it off and on again instead and warns that closing its
window would leave it off until `fastdpi on`.

1. Each domain is resolved once (DoH, then `77.88.8.8:1253`, then the
   system resolver); domains that do not resolve are skipped.
2. **Baseline** (`Without bypass:`): domains that already work are left
   out; if all work, nothing is tuned.
3. **Candidates**, from the least invasive (plain splits and disorders)
   through fakes every server rejects, TTL-limited fakes (first the two
   that did best in the field tests: `universal`'s first level
   `fake(ttl=auto, fooling=md5sig) split(1)`, then GoodbyeDPI `-5`'s
   `fake(ttl=auto) disorder(2)`), fakes only an MD5 option protects and
   faked splits to IP fragmentation. The tuner's
   engine applies a candidate as auto mode would: fakes only an MD5
   option protects go only to servers whose SYN-ACK says Linux or BSD,
   and a connection to any other goes out untouched. An MD5-only
   candidate is skipped (`skipped: the server of ... looks like Windows`)
   when the SYN-ACK of a domain's server, as the tuner's engine saw it,
   says Windows, which takes such fakes as data; the engine sees a server
   only once a candidate was applied to it, so when such a candidate wins
   while a server's system is still unknown, the result comes with a
   warning. Each blocked domain is probed `--attempts` times and a
   candidate passes only if every probe succeeds. A TLS probe succeeds
   when the connection works as auto mode judges it in the engine: a
   browser-sized ClientHello with a fresh random session ID must get a
   ServerHello that answers it, not a fake hello that reached the server
   (a TLS 1.3 server echoes the session ID of the hello it answers, so an
   `md5sig` fake taken by a Windows server is caught); then, unless that
   echo proved it and the base profile's `[auto] success-bytes` is 0, a
   full handshake on a second connection (which fails when a TLS 1.2
   server answered a fake) and `GET /` must bring `success-bytes` from the
   server (32 KiB by default, counted from its ServerHello), a complete
   response, or the server's close. A connection that goes quiet below
   that (`stalled after N bytes`, the DPI that freezes connections after
   about 16 KB) or is reset fails. HTTP probes use the block-page rules of
   `check`.
4. **Control sites.** A candidate that unblocks every domain is also tried
   on sites that work without bypass: the given
   domains that already work, then `www.wikipedia.org`,
   `www.cloudflare.com`, `www.office.com` and `outlook.live.com` (or the
   `--control` ones), each checked without bypass first (shown as
   `(control)` below the baseline) and used only if it works then. A
   candidate that makes any of them fail most of its probes is refused
   (`refused: breaks ...`) and the next one is tried. Each site gets
   `--attempts` probes but at least 3, and probing stops once a majority
   decides: 2 of 3 failing break the candidate, while a single timeout of
   a flaky site does not. The domains being tuned may need the
   strategy, but it may go into a chain far more sites use (with
   `--base universal`, every site), and the candidates are otherwise only
   tried on the sites that need them. In the field tests an MD5-only fake
   broke 11 of 49 sites that work without it (see
   [field-tests.md](field-tests.md)); `www.office.com` and
   `outlook.live.com` were among them. Auto mode now keeps such fakes
   from Windows servers, and so does the tuner: an MD5-only candidate
   that opens a Linux or BSD site is not refused for Office or Outlook,
   which it leaves untouched. `--no-controls` skips this check (offline,
   or when a control site is unreliable on your line).
5. By default the run stops at the first passing candidate and saves it:
   the least invasive strategy that works, not necessarily the fastest. A
   candidate is dropped at its first failed probe. With `--full` every
   probe of every candidate runs, the winner is the passing candidate with
   the lowest average latency (the earlier one on a tie), and up to three
   runners-up that also passed are kept.

| Flag | Default | Meaning |
|---|---|---|
| `DOMAINS...` | `discord.com youtube.com` | Domains that must become reachable |
| `--protocol tls\|http` | `tls` | Tune HTTPS or plain HTTP |
| `--full` | off | Run every probe of every candidate and save the fastest that passes |
| `--attempts N` | 2 | Probes per domain per candidate (all must pass) |
| `--timeout SECS` | 4 | Per-probe timeout |
| `--save-as NAME` | `auto` | Profile to save; built-in names are refused |
| `--base NAME` | `default` | Profile the result is based on |
| `--dry-run` | off | Report only, save nothing |
| `--apply` | off | Switch the running engine to the saved profile |
| `--control DOMAIN` | the four above | A control site the winner must not break (repeatable; replaces the built-in ones) |
| `--no-controls` | off | Do not try the winner on sites that work without bypass |

**Output.** One line per candidate, `[ 3/N] strategy`, a mark per probe and
`k/n`: passed probes out of blocked domains times attempts (most lines stop
after one mark because of the early drop). The marks of a candidate that
unblocked every domain go on with its probes of the control sites, and
`refused: breaks ...` follows `k/n` when it broke one. A table of `Passed`
and `Avg latency` follows, then `best strategy: ...` and, with `--full`,
`also working: ...`. Ctrl+C stops without saving (exit 130).

**What it saves.** `<data dir>\profiles\<save-as>.toml`: a complete copy of
the base (no `extends`, so later changes to the base do not reach it),
described as `Auto-tuned for ... (base: ...)`. The winner leads the chain
the tuned domains use, followed by the runners-up (with `--full`) and then
that chain's old strategies, without duplicates. Use it with `fastdpi on -p auto` or
`fastdpi use auto`.

Which chain that is follows the base's `[[rules]]`, as the engine picks
them (by name, then by the tuned address): a domain a rule covers gets the
winner in that rule's `tls` (or `http`) chain, and a rule without one gets
its own, built on the profile-level chain; any other domain gets it in the
profile-level `[tls]` (or `[http]`). So `fastdpi auto discord.com --base
turkey` changes the `discord` rule and leaves the profile-level chain
alone. Domains under different chains change each of them. The output
says where the strategy went (`it leads rule discord's tls chain for
discord.com`; `--json`: `placements`), and warns about domains the base's
`targets.exclude` names, which no chain reaches. When the base targets
every site (`targets.all`, as `universal` does) and the winner goes into
the profile-level chain, a warning says that it becomes level 0 for every
site and names the control sites it was tried on (`--json`:
`every_site`).

**When nothing works** (`no candidate unblocked every domain`, exit 1):

- `fastdpi check DOMAIN`: no strategy fixes an `IP block`.
- Tune one domain at a time: a candidate must unblock every domain at once,
  and services often need different strategies. Run the next one with
  `--base auto` to keep the first result; a domain that a `[[rules]]` entry
  covers ([profiles.md](profiles.md)) gets its strategy in that rule.
- `--full` shows which candidates came close (`k/n` above zero).
- A candidate that unblocked every domain but broke a control site is
  listed with `breaks ...`; the hint names it. Check that site with
  `fastdpi check`; `--no-controls` accepts such a candidate, at the risk of
  breaking that site wherever the chain applies.
- Raise `--timeout` on slow or lossy links.
- Stop other DPI tools and VPNs: `auto` measures the path traffic takes now.
- `the engine could not apply the candidate strategies` means the tuner's
  own engine failed, not the strategies: run `fastdpi doctor`.

## Engine state, events and logs

`fastdpi status` shows the state (`on`, `off`, `paused (reason)`,
`failed: error`, `stopped`), profile, uptime and PID, then:

- `traffic`: packets `diverted` to the engine, including one SYN-ACK per
  TLS and HTTP connection (its TTL gives the distance for automatic fake
  TTLs; it goes on unchanged); first flights `desynced`, `passed` unchanged
  or `dropped` on purpose (QUIC blocking, plugins); packets `injected`;
  and, once it happens, `passive DPI dropped` (`advanced.drop-passive-dpi`)
  and `unprocessed (workers behind)`: packets sent on unchanged, without
  a bypass, because the worker of their flow had a full queue (a flood of
  traffic; `queue_full` in `--json`). More `advanced.workers` can help.
  DNS queries the redirect takes, and their answers, are still redirected
  then, and not counted here.
- `fakes`: fakes `sent`, and fakes that `reached the server` (a TLS 1.3
  server answered the fake instead of the real hello, see
  [strategies.md](strategies.md#session-ids)).
- `protocols`: first flights per protocol (QUIC per datagram), DNS queries
  redirected, and those the redirect left to the system's resolver
  (`dns skipped`: local names, reverse lookups of private addresses,
  `dns.exclude-*`; see [profiles.md](profiles.md#dns)).
- `doh`, in doh mode: the DoH server queries go to (or `no server
  answering`), queries `answered` over DoH, requests that `failed`, and
  queries that went to the `fallback` (the redirect upstream or the
  system's resolver); see [profiles.md](profiles.md#dns-over-https).
- `reassembly`, once it happens: first flights put together from several
  packets, and those whose rest `timed out` and went out unchanged.
- `auto`: successes, failures, `stalls` (desynced TLS connections stuck
  below `auto.success-bytes`), escalations and de-escalations.
- `learned`: learned hosts, `unlisted` hosts, tracked flows; then errors
  (when non-zero), plugins and the WinDivert DLL in use. The `plugins` row
  adds, once they happen, first flights judged without the plugins because
  they were `busy` with another call, and outcomes not given to `on_result`
  because too many were waiting (`results dropped`); see
  [plugins.md](plugins.md#on_connectionev).

`status --json` has the same counters. If `desynced` stays at 0 while you
load a blocked site, see [A site is not targeted](#a-site-is-not-targeted).

`fastdpi logs` streams live events; `--kind a,b` filters, `--json` prints
JSON lines. Events name the hosts being connected to, so only an elevated
terminal or the account that started the engine may watch them. The
stream is lossy: a slow terminal misses events rather than slowing
traffic. Lines read `time kind protocol host [app] strategy (L<n>) — detail`.

| Kind | Meaning |
|---|---|
| `desync` | A first flight was rewritten: `N packets, K fake` |
| `drop` | A packet was dropped on purpose (QUIC block, a plugin) |
| `dns-redirect` | `query sent to IP:PORT` (the upstream), or in doh mode `answered by URL` |
| `success` | The server answered: `handshake completed` (for a desynced TLS connection, once `auto.success-bytes` came back) |
| `failure` | `connection reset by peer`, `retransmission`, `no answer (timeout)` (10 s), `no response head (timeout)` (a desynced plain-HTTP request, 10 s), an HTTP 451 or a block-page redirect, `fake reached the server (ttl N)`, `handshake alert from the server`, `stalled after N bytes`, `closed after N bytes without an answer`, `connection reset after N bytes` |
| `escalated` | The host moved up its chain: `level 0 -> 1` |
| `auto-listed` | A host outside the target lists failed and is now targeted |
| `deescalated` | `level 2 -> 1 after a quiet period` |
| `unlisted` | An auto-listed host `left the automatic host list` |
| `enabled`, `disabled` | Interception on or off (`on`, `off`, `toggle`, hotkey) |
| `paused`, `resumed` | Anti-cheat pause (`anti-cheat: X is running`) and its end |
| `reloaded` | The profile was re-read or switched |
| `plugin-error` | A plugin returned an invalid strategy; the policy's decision is kept |
| `error` | The engine could not open its WinDivert handles |

Every event names the plain host. `deescalated` and `unlisted` add the
rule a level was learned under to the detail
(`level 1 -> 0 after a quiet period (rule discord)`).

**Foreground mode.** `fastdpi run [-p NAME | --profile-file FILE]` prints
every event and start-up errors in the terminal; it refuses to start while a
background engine runs. Like everything the elevated engine reads, a
`--profile-file` outside the data directory must be a file on a local drive
(a network or device path is refused without being opened) that only
administrators can change, in a folder only they can change (as under
`%ProgramFiles%`), and reached without junctions or symbolic links;
otherwise `run` refuses it (`refusing to load the profile file ...`): save
it as a profile with `fastdpi profile new NAME` and `fastdpi profile edit
NAME`, then `fastdpi run -p NAME`. `fastdpi profile validate FILE` needs no
rights and checks any file. The header of `run` summarizes the profile:
scope, targets, the `tls`, `http` and `quic` chains, each `[[rules]]` entry
with what it matches and the chains it sets, DNS redirect and auto mode
(with `auto.success-bytes`). `--no-plugins` rules plugins out, `--compact` hides
`success` events. `--strategy DSL` forces one strategy on every diverted TLS
and HTTP first flight in scope, whatever the target lists, exclusions and
rules say, and drops diverted QUIC; it goes to Windows servers too, so a
fake fooled only by `md5sig` breaks them, and `run` warns about one.
Ctrl+C prints a counter summary.

**Log file.** The background engine, the service and an elevated `run`
write `<data dir>\logs\fastdpi.log` (default `C:\ProgramData\fastdpi\logs`),
rotated at 5 MiB into `.1` to `.3`. In the default data directory only
administrators can read the `logs` folder, since the log names hosts: open
it from an elevated terminal or editor. In `config.toml`,
`log-to-file = false` turns it off and `log-level` sets the filter
(default `info`; a tracing filter such as `fastdpi_engine=debug` works).
`-v` sets debug and `-vv` trace for console and file; `fastdpi on -v`
passes it to the daemon.

| Exit code | Meaning |
|---|---|
| 0 | Success (`check` exits 0 whatever its verdicts) |
| 1 | Error; `doctor` found a failure; `auto` found no working candidate |
| 2 | Usage error: bad flags, a name that is not a domain, an unknown event kind |
| 3 | A control command found no running engine |
| 130 | `auto` interrupted with Ctrl+C |

## Auto mode and learned state

A host's **level** is its position in `[strategy, fallback...]`; 0 is the
primary strategy. A failure is a reset before the ServerHello
(`auto.reset-is-failure`), a ClientHello retransmitted twice
(`auto.retransmit-is-failure`; once is often just packet loss), no answer within 10 seconds, a ServerHello
that answers a fake (`fake reached the server`), a plaintext TLS alert from
the server after a desync (`handshake alert from the server`, how a TLS 1.2
server shows that it took a fake for the hello), or for plain HTTP a 451 or
block-page redirect. A success resets the failure count.

A desynced TLS connection only succeeds once `auto.success-bytes` (32768
bytes) came back from the server; one the server closes before that
counts neither way, since a fake that broke the handshake can end it the
same way as a short answer does. One that is
stuck for 15 seconds below that while still open fails as `stalled after
N bytes`, which catches DPI that lets the handshake through and freezes
the connection after about 16 KB: stuck means the server's data stopped
in the middle of a write, or the client's first data after the answer got
nothing back. A connection that is only idle (the server finished writing
and the browser keeps it open for later) is not a stall. If a site works
but its hosts keep escalating on stalls, lower `success-bytes` or set it
to 0 to count the ServerHello alone. Details in
[profiles.md](profiles.md#auto).

- **Escalated**: `auto.fail-threshold` (2) failures within `auto.window`
  (120 s) move the host one level up. Only connections started at the
  host's current level after it got there count, and a host stays at least
  `auto.dwell` (5 s) on a level, so a burst of parallel connections climbs
  one level, not the chain. When the last level fails too, the host starts
  over at level 0 (`level N -> 0`), each time with twice the dwell (up to
  16 times) until a connection succeeds.
- **Auto-listed**: with `targets.auto-hostlist`, a host that is not targeted
  but fails the same way becomes targeted at level 0. Redirects and stalls
  alone never list a host. Connections started before the listing never
  escalate it: only `auto.fail-threshold` failures of new ones do.
- **Decay**: after `auto.decay-after` (a day) without failures and with
  `auto.decay-successes` (3) successes, the level drops by one. A failure at
  the lower level returns at once (logged as `escalated`) and doubles the
  next wait, up to 16 times. Auto-listed hosts are `unlisted` after
  `auto.hostlist-expire` (30 days) without failures; one failure in the
  following period lists them again. Entries unseen for `auto.forget-after`
  (90 days) are deleted without an event.

A host that keeps going round its chain (`escalated` with `level N -> 0`
again and again) fails with every strategy in it: run `fastdpi auto HOST`,
or add strategies to the chain.

`fastdpi learned [-p PROFILE]` shows Host, Rule (when any entry was
learned under a rule; `-` for the profile-level chains), Level, Strategy
(the strategy the level stands for, marked `(http)` when it is in an HTTP
chain; `-` for entries from before fastdpi kept it), Auto-listed,
Successes, Failures, Last success and Last failure; `--json` gives `host`,
`rule`, the learning `key` and the `strategy` (`chain` and `text`, or
null) of each entry. When a profile's chain is reordered or edited, a
level follows its strategy to its new place when the engine starts or the
profile is reloaded, and starts again at 0 when the strategy is gone. It
reads them
from the running engine if it uses
that profile, else from `<data dir>\state\learned.json` (kept per profile;
with `auto.learn` on, saved every 30 seconds and at shutdown). A file
edited by hand may be saved as UTF-8 with or without a byte order mark or
as UTF-16 (Notepad's "Unicode", PowerShell's `Out-File`): all are read,
and the next save writes UTF-8. One that still cannot be used (another
encoding, invalid JSON, a `version` from a newer fastdpi, larger than
16 MiB) never stops the
engine or `fastdpi learned`: it is renamed to
`learned.json.bad-<UTC time>` (for example
`learned.json.bad-20261209T153000Z`, never replacing an earlier one), a
`learned state is unusable (...): moved aside, starting fresh` warning is
logged, and learning starts fresh. While another program keeps the file
open so that it cannot be renamed, the engine still starts, but saving
fails (and the file is left as it is) until it can be moved aside.
Both list the hosts people connect to, so the running engine answers only
an elevated terminal or the account that started it, and in the default
data directory only administrators can read the state file: without
elevation, reading it fails with the hint `the learned state is readable
by administrators only: run this from an elevated terminal`.

**Rules.** A host matched by a `[[rules]]` entry is learned under the key
`host#rule`, for example `discord.com#discord` (`cdn.example#rules[2]` for
an unnamed rule), shown as the host with the rule in the Rule column. Its
levels index the rule's chain, and a level learned under one
rule is never applied to another chain. A host that a profile edit moves
to another rule starts at level 0 there; the old entry fades out through
`auto.forget-after`.

**Forgetting.** `learned --forget HOST` or `--all` (elevated, or the account
that started the engine; without a running engine, the default data
directory's state file needs an elevated terminal):

- `--forget HOST` removes the host's plain entry and every `HOST#rule`
  entry, from the running engine if it uses that profile, else from the
  state file.
- `--forget HOST --rule RULE`, or `--forget HOST#RULE`, removes only the
  entry learned under that rule (its name, or `rules[N]`), for example to
  try that rule's chain from the start again.
- For a profile other than the running one it is refused: stop the engine
  or `fastdpi use` that profile first.

## The WinDivert driver and antivirus

The engine runs elevated, so it loads `WinDivert.dll` and `WinDivert64.sys`
2.2.2 only when both match pinned SHA-256 hashes and no account other than
SYSTEM, Administrators and TrustedInstaller can change them or any folder
above them. It searches the folder of `fastdpi.exe`, its `driver`
subfolder, then `<data dir>\driver`. `FASTDPI_WINDIVERT_DIR` only counts
for programs without administrator rights: elevated commands, the daemon
and the service ignore it and say so (`ignoring FASTDPI_WINDIVERT_DIR=...`).
The folder must be on a local drive (`the folder is a network or device
path ...`), and it, the folders above it and both files must be plain: a
junction, symbolic link or other reparse point is refused even when the
files behind it are genuine.
`fastdpi driver status` lists each folder and, for refused files, why:
`not limited to administrators: ...`,
`... is not the pinned WinDivert 2.2.2 release`,
`... is a link or other reparse point`, `cannot be checked: ...`.
`driver install` and `driver remove` refuse a `driver` folder that is a
link: `the folder is a junction, symbolic link or other reparse point;
fastdpi does not follow it`.

| Pinned file | SHA-256 |
|---|---|
| `WinDivert-2.2.2-A.zip` | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |
| `x64/WinDivert.dll` | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `x64/WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |

**Defender or an antivirus flagged the files.** Any program can use
WinDivert to modify traffic, so security products call it "potentially
unwanted". fastdpi keeps the download in memory, never as a zip on disk. If
the files are quarantined, restore and allow them, then run
`fastdpi driver status`; or download
`https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip`
yourself and run `fastdpi driver install --from-zip FILE` (its hash is
verified). Downloads honour `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`.

| Command | What it does |
|---|---|
| `driver status` | Searched folders, the one in use, the kernel service state and the file it is registered for (any user) |
| `driver install [--from-zip ZIP]` | Download or extract, and verify, into `<data dir>\driver` (elevated) |
| `driver unload` | Stop the kernel driver; a running engine is turned off first (elevated) |
| `driver remove` | Delete the files and the driver service's registration; refused while the engine runs (elevated) |

If the engine cannot open WinDivert, the error reads
`WinDivertOpen failed (code N): hint`:

| Code | Cause |
|---|---|
| 2, 3 | `WinDivert64.sys` is not next to `WinDivert.dll`: `fastdpi driver install` |
| 5 | Administrator rights are missing |
| 577 | Windows rejected the driver signature (Secure Boot policy, test signing, or no SHA-2 code signing support) |
| 654 | A previous WinDivert instance is still unloading, or another version is loaded: retry, stop other tools, or reboot |
| 1058, 1060 | The WinDivert driver service is disabled, or not installed |
| 1072 | The service is marked for deletion: close programs that use WinDivert, or reboot |
| 1275 | Windows blocked the driver: the vulnerable driver blocklist, an anti-cheat, or security software |
| 1753 | The Base Filtering Engine (BFE) service is not running |

`driver unload` fails with `cannot stop the WinDivert driver` while another
program (GoodbyeDPI, zapret, ...) holds the driver.

`WinDivertOpen` starts a `WinDivert` driver service that is already
registered, whatever file it names, so the engine checks the registration
before it opens WinDivert. It must name the verified `WinDivert64.sys` next
to the `WinDivert.dll` in use, or another file with the pinned hash in a
folder only administrators can change; otherwise nothing is opened:
`the WinDivert driver service is registered for X, which is not the
WinDivert 2.2.2 driver fastdpi verifies (another program's?); close the
program that installed it (GoodbyeDPI, zapret, ...) and run `fastdpi
driver remove`, or restart Windows`. `driver status` and `doctor` show the
same. The driver fastdpi loaded itself stays usable after the engine stops:
the service then still names `<data dir>\driver\WinDivert64.sys`.

## Anti-cheat and games

With `[anticheat] mode = "pause"` (the default) the engine checks running
processes every 2 seconds. When one matches `processes` (case-insensitive;
a trailing `*` matches a prefix) and, for a built-in anti-cheat service
such as `EasyAntiCheat.exe`, runs elevated, as a service account, or from a
folder only administrators can change (built-in game executables such as
`VALORANT-Win64-Shipping.exe` match by name alone, since games run
unelevated from folders users can change; see
[profiles.md](profiles.md#anticheat)), it closes its handles, so traffic flows
untouched, stops the WinDivert driver when `unload-driver` is true (the
default), and reports `paused` (`anti-cheat: X is running`). It resumes
`resume-delay` seconds (default 10) after the last match exits; reopening
the handles loads the driver again. If the running processes cannot be
listed, nothing changes: a pause holds until a list shows the game gone for
`resume-delay` seconds, and the log says `anti-cheat guard: cannot list
running processes` once per failure streak. A `fastdpi reload` while paused
keeps the pause: with the new settings it holds as long as they still match
a running process, and otherwise ends `resume-delay` seconds after the last
match was seen.

The default `processes`: `EasyAntiCheat.exe`, `EasyAntiCheat_EOS.exe`,
`BEService.exe`, `BEService_x64.exe`, `EAAntiCheat.GameService.exe`,
`VALORANT-Win64-Shipping.exe`, `League of Legends.exe`, `FACEIT.exe`,
`GameMon.des`, `GameMon64.des`, `xxd-0.xem`, `SGuard64.exe`. Only processes
that run while a protected game runs belong there: Vanguard's `vgc.exe` may
run all the time, so it is left out. The `game-safe` profile limits the
scope to browsers and `Discord*`, turns voice off and waits 30 seconds
before resuming.

If a game still complains:

- Look at `fastdpi status` while it runs. Not `paused`? The log may say
  `anti-cheat guard: ignoring X`: a built-in anti-cheat service name ran as
  a standard user from a folder standard users can change, which the real
  service never does. Otherwise add its anti-cheat executable, or the
  game's own executable, to `processes` in your own profile; names that are
  not built-in match by name alone. Arrays replace inherited
  ones, so start from the list in `fastdpi profile show default`, then
  `fastdpi reload`.
- The pause starts only after a listed process appears. If the anti-cheat
  objects earlier, run `fastdpi off --unload` before the game and
  `fastdpi on` after it.
- Use `game-safe`, or `scope.mode = "apps"`, so the game's own traffic is
  never touched.
- `fastdpi auto` does not watch for games: do not tune while one runs.

## Common problems

### Elevation and UAC

- `on` starts the engine through UAC in a hidden window; `run` and `auto`
  continue in a new elevated window that waits for Enter at the end and
  passes back its exit code (`the elevated window exited with code N`).
  Declining UAC gives `the elevation prompt was declined`.
- The account that ran `fastdpi on` may control the engine it started
  without elevation (`on`, `off`, `stop`, `use`, `reload`, `logs`,
  `learned`), even when an administrator approved the UAC prompt with their
  own account for a standard user: that is what lets the standard user turn
  their own bypass off. `on` says so in that case (`the engine runs as
  PC\admin, ...; this account (PC\bob) may turn it on and off ...`), and
  `fastdpi status` and `fastdpi doctor` show the accounts (`control:
  without elevation: ...`) to those accounts and to elevated terminals. To
  start the engine without that grant, `fastdpi stop`, then `fastdpi on`
  from an administrator terminal. `service install` grants the account that
  installed the service the same way.
- `driver install|unload|remove` and `service install` need an elevated
  terminal: `administrator privileges are required to ...`.
- `permission denied: only an elevated (administrator) process or the
  account that started the engine can change it`: `on`, `off`, `toggle`,
  `use`, `reload`, `stop`, `learned --forget` or `driver unload` came from
  another account.
- `permission denied: only an elevated (administrator) process or the
  account that started the engine can see which hosts it handles`: `logs`,
  or `learned` against the running engine, came from another account. On a
  shared computer those would show other users' browsing. `status` works
  for everyone.
- The data directory is read-only for standard users on purpose: edit
  profiles and plugins elevated. In the default data directory `state` and
  `logs` are not even readable without elevation. A `--home` you typed is
  passed to the elevated window, and that folder gets the same treatment
  there (see [Links in the data directory](#links-in-the-data-directory)).
  `FASTDPI_HOME` is not: with administrator rights only `--home` chooses
  the data directory (see below).
- `ignoring FASTDPI_HOME=X: with administrator rights fastdpi only takes
  the data directory from --home on its command line ...`: an elevated
  command, the daemon or the service found `FASTDPI_HOME` and used
  `%ProgramData%\fastdpi`. Any program running as you can set that
  variable, so it does not decide what the elevated engine loads. Pass
  `--home X` if you chose X yourself, or remove the variable (`reg delete
  HKCU\Environment /v FASTDPI_HOME`, or in System Properties > Environment
  Variables).
- `` `fastdpi on` runs with administrator rights, which do not take the
  data directory from FASTDPI_HOME (X) ``: the same, caught before the
  elevation prompt. `on`, `run` and `auto` without elevation stop there
  rather than start an engine on another folder than the one they
  checked. Pass `--home X`, or remove the variable.
- `refusing to use X as the data directory: Y is a quarantine folder ...`:
  X is a `quarantine-<date>-<time>` folder that a rebuild of the data
  directory filled with files another account could have planted (or a
  `<name>.quarantine-<date>-<time>` that was moved aside from where the
  data directory belongs), or lies in one. fastdpi never loads anything
  from those, whichever way X was named. Point `--home` at a data directory
  of its own, or leave it out; review the quarantine folder from an
  elevated terminal and copy back (do not move) only files you recognize.
- `fastdpi runs with administrator rights from a folder other accounts can
  change`: move `fastdpi.exe` to `%ProgramFiles%\fastdpi` (see the README).
- `service install` fails with `cannot copy fastdpi to ...: ... is no longer
  the program that is running` when the file was moved or replaced while it
  ran, or with `... is on a FAT32 drive` (any drive but NTFS), where that
  cannot be ruled out: run `fastdpi.exe` from `%ProgramFiles%\fastdpi`.

### Control commands fail

| Message | Fix |
|---|---|
| `fastdpi is not running` (exit 3) | `fastdpi on` |
| `the last used profile 'X' does not load (...); starting the default profile 'Y'` (`on`, `run`), or `fastdpi on` starts another profile than you expected | Plain `fastdpi on` resumes the profile the engine ran last, else `default-profile` (see [`config.toml`](profiles.md#global-settings-configtoml)); `fastdpi profile list` marks which one. Fix the profile, name one with `-p`, or `fastdpi profile default NAME` to make `on` start `NAME` |
| `the engine failed to start: ...`, `the engine exited while starting`, `the engine did not answer within 20s` | Read `<data dir>\logs` (elevated), or start with `fastdpi run` to see errors directly |
| `refusing to talk to \\.\pipe\ProtectedPrefix\Administrators\fastdpi: the pipe was created by X, not by SYSTEM or an administrator` (or `the process serving it (pid N, ...) is not elevated`) | Another program holds fastdpi's control pipe and may be impersonating the engine: end that program (see the pid) or restart Windows, then start fastdpi again |
| `refusing to use the data directory: ...`, `cannot secure the data directory ...` | A link or a permission problem in the data directory: see [Links in the data directory](#links-in-the-data-directory) |
| `fastdpi is already running in the background` (`run`, `service install`) | `fastdpi stop` first, or watch it with `fastdpi logs` |
| `another fastdpi engine is already running` | Control it with `status` / `stop` |
| `the running engine (fastdpi X) speaks protocol vN, this CLI speaks vM` | `fastdpi stop`, then `fastdpi on` (or restart the service) |
| `the fastdpi engine is busy and did not accept the connection`, or `lost the connection to the fastdpi engine` right after connecting | Try again in a moment. If it keeps happening to a standard account, programs of other accounts are holding the main pipe's 32 connections (each account may hold 4); an elevated terminal, and the account that started the engine, use their own pipe and still get through (`fastdpi stop`) |
| `the engine refused the connection: this account already has too many connections to the engine` | This account already holds 4 connections to the main pipe (other `fastdpi` windows, `status` loops, scripts): close some. Elevated terminals and the account that started the engine are not limited this way |
| `the engine failed: ...` | WinDivert could not be opened: see the codes above, run `fastdpi doctor` |

### Links in the data directory

The engine runs with administrator rights and loads profiles, plugins,
lists, learned state and driver files from the data directory, so a link
there would let whoever made it choose what the engine loads. fastdpi
therefore never follows a junction, symbolic link, mount point or other
reparse point inside it.

- **The data directory** (`%ProgramData%\fastdpi`, or the one `--home`
  names) is locked down before elevated code uses it: by `on`, `run`,
  `auto`, the `profile` and `plugin` commands that change something,
  `driver install`, `driver remove`, `service install`, the service
  itself, and an elevated `learned` that reads the state file. Junctions, symbolic links and mount
  points are removed, only the link, never what it points to: `removed X
  from the data directory: it was a link to somewhere else (what it
  pointed to was not touched)`. A second name of a hard-linked file is
  removed the same way. Everything gets Administrators as owner: other
  users may read the folder, but not `state` and `logs`. Each file is
  rewritten as a new file, so a program that opened it earlier no longer
  reaches it. An already secure directory is left as it is. The folder is
  the `ProgramData` Windows defines; `ProgramData` or `SystemDrive` set
  in the environment do not move it.
- **A directory another account could change is rebuilt**, because a
  program keeps the access it opened a folder with after its permissions
  change. That is the case when another account owns anything in it (it
  created the folder before the first elevated start, say), when a folder
  in it lets other accounts change it, when a file in it lets them change
  what it holds, or when an entry cannot even be checked. A new folder
  next to it, `.fastdpi.fastdpi-new-<pid>-<n>`, that only administrators
  can open, gets new folders and copies of the files (links and second
  names of hard-linked files are left out, as above); the old folder is
  renamed to `.fastdpi.fastdpi-old-<pid>-<n>`, the new one takes its name
  and the old one is deleted: `rebuilt the data directory X from new
  folders and files: another account owned part of it or could change
  it, and handles opened there before no longer reach it`. Windows does
  not rename a folder while anything in it is open, so that is also how
  fastdpi knows no such handle is left.
- **Files that may have been planted are quarantined, not carried
  over.** A standard user can create `%ProgramData%\fastdpi\profiles\default.toml`
  (or `config.toml`, a plugin or a list) before the first elevated start;
  the rebuilt directory would otherwise hand it to the engine with
  administrator rights. So a rebuild only keeps the files that SYSTEM,
  Administrators or TrustedInstaller own, that no other account could
  write (their contents or their permissions), and that were not in or
  below a folder another account owned or could change (whoever owns the
  file: an unelevated program can move a file Administrators own into a
  folder it made). Every other file is copied
  to the same place under `quarantine-<date>-<time>` at the top of the
  data directory, a folder only SYSTEM and administrators can open and
  that fastdpi never loads anything from: `quarantined X: PC\bob owns it,
  so it may have been planted; fastdpi runs without it`, then `N file(s)
  quarantined in Y ...`. Files your own account created without elevation
  (in Explorer, say) are among them: an unelevated program of yours is
  not allowed to decide what the elevated engine loads. The start goes
  on without them. The background engine and the service have no
  console, so the log has each one at error level, and `fastdpi status`,
  `fastdpi on` and `fastdpi doctor` (`quarantine`) warn for as long as
  the folder exists. To restore a file, read it first, then from an
  elevated terminal copy it (`copy`, not `move`, so it takes the
  permissions of its new folder) back to its place, and delete the
  quarantine folder.
- **Files too large or sparse are not copied at all.** A standard user
  can also plant a sparse file of terabytes that takes no disk space;
  copied by the elevated rebuild, at every start, it would fill the
  system drive. A file over 64 MiB, or any sparse file, is neither
  carried over nor quarantined, and is deleted with the old folder:
  `deleted X from the data directory: it is a sparse file of N bytes, so
  it was not copied into the rebuilt directory or the quarantine` (also
  in the log at error level). Nothing fastdpi keeps there comes near
  that size.
- **A file or link in place of the data directory is moved aside.** A
  standard user can create `%ProgramData%\fastdpi` as a file, or as a
  junction or symbolic link to somewhere else, before the first elevated
  start; refusing it would stop every start until an administrator
  removed it. When another account owns it (anyone but SYSTEM,
  Administrators and TrustedInstaller), it is renamed, never followed, to
  `%ProgramData%\fastdpi.quarantine-<date>-<time>` next to it, and a new
  data directory takes its place: `moved X aside to Y: it was a junction
  or symbolic link that PC\bob owns, not a data directory ...`, also in
  the log at error level. Nothing is read from it and what a link points
  to is not touched; review it from an elevated terminal, then delete it
  (`rmdir` for a link to a folder, `del` for a file). If a program keeps
  it open, it cannot be moved and nothing starts: `X is a file that
  PC\bob owns, not a folder fastdpi can use as its data directory, and it
  cannot be moved aside (a program has it open); sign PC\bob out, or
  restart Windows, and try again, or remove it from an elevated
  terminal`. A folder that account owns and keeps something open in fails
  the rebuild the same way, and the message names the account too.
- **That fails and nothing starts** when a folder above the data
  directory is a link, or the data directory itself is a link or file an
  administrator made; when an entry is another kind of reparse
  point, such as a cloud-storage placeholder (`... is a reparse point (a
  placeholder or link of some kind) whose contents fastdpi cannot vouch
  for; replace it with a plain file or folder`); or when another program
  keeps a file open (`... is in use by another program (close
  it, or restart Windows, and try again)`). A directory to rebuild fails
  while a program has anything in it open: `X must be rebuilt because
  another account owns part of it or could change it, but it, or
  something in it, is in use by another program (close it, or restart
  Windows, and try again)`. When that program is the WinDivert driver
  loaded from its `driver` folder, the message says so: `fastdpi driver
  unload` (or a restart) frees it. If the new folder cannot take the
  name, the old one is put back: `cannot put the rebuilt data directory
  in place of X: ...`; nothing is lost, and the next start tries again.
- **Then every file is checked** before the engine gets it: `config.toml`,
  the profiles folder and every profile in it, the plugins and list files
  the profile names, the `state` folder and `learned.json`, and the `logs`
  and `driver` folders. A link on the way is refused with `refusing to use
  the data directory: X is a junction, symbolic link or other reparse
  point; fastdpi does not follow those in its data directory (replace it
  with a plain file or folder)`. With administrator rights, so is a file
  that other accounts can change. The engine then reads each profile (its
  `extends` bases and a `--profile-file` included), plugin and list from
  the handle it checked, so a file swapped in after the checks, through a
  link or as a second name of another file, is refused rather than loaded
  or run. Switching profiles, `reload` and the base profile of `auto` go
  through the same checks. A linked `logs` folder only costs the log file:
  the engine starts without one.
- **A `--home` directory** (`FASTDPI_HOME` only counts without
  administrator rights) is locked down, or rebuilt,
  like the default one. Before anything changes, elevated commands refuse
  it when a folder above it lets other accounts delete or rename what is
  in it, which no permissions on the directory itself can stop: `refusing
  to use the data directory X with administrator rights: BUILTIN\Users
  can delete or rename what is in Y, so another account could put a
  folder of its choice in its place`. Every folder in a user profile is
  like that for its owner, so choose a folder created from an elevated
  terminal (under `%ProgramData%`, say), or leave `--home` out. They also
  refuse a folder holding anything but fastdpi's own files, which they
  would otherwise restrict to administrators: `refusing to use X as the
  data directory: it holds Y, which is not part of one ...`, and one whose
  folder does not exist yet, rather than create folders that take what
  their parent passes on: `refusing to use X as the data directory with
  administrator rights: the folder it would be in, Y, does not exist ...`
  (create Y from an elevated terminal first). A quarantine folder, or a
  folder in one, is refused by every command (`refusing to use X as the
  data directory: Y is a quarantine folder ...`).
  Without elevation, `on`, `run` and `auto` warn about such a folder before
  they ask for rights (`the data directory X can be changed by other
  accounts ...`).
- Profile commands that read or write a user profile, the plugin commands
  and saving `config.toml` refuse links as well, for every user. Every
  file written, the learned state the engine saves every 30 seconds
  included, goes to a new file with a random name that replaces the old
  one through checked handles, and deletes go through checked handles: a
  link that appears meanwhile is refused, never followed. The log file is
  appended to in place instead, in a `logs` folder checked to be one only
  administrators can open, and never through a link.

To fix it, replace the link with a plain folder or file holding the same
content, from an elevated terminal. `fastdpi doctor`, run elevated, lists
what the next elevated start would repair under `data security`. Leave
owners and permissions to fastdpi: fixing them by hand (`takeown`,
`icacls`) does not take back access that a program already has, and
afterwards the directory looks secure, so it is not rebuilt and a file
someone planted is trusted instead of quarantined.

### A profile or list does not load

Validation errors name the field: `tls.fallback[1]: ...`,
`rules[1].tls.fallback[0]: ...`, `rules[0].ips[2]: ...`,
`dns.upstream: must be an IPv4 address; use upstream-v6 for IPv6`,
`rules[2]: the rule matches nothing: give it lists, domains, ips or ip-lists`.
Unknown keys are rejected, so a typo shows as `invalid TOML in ...`.
Built-in profiles are read-only: `fastdpi profile new my-turkey --from turkey`.
Check with `fastdpi profile validate NAME|FILE`, apply with `fastdpi reload`.
An invalid `config.toml` fails the commands that read it, with the hint
`fix or delete <path> to use the defaults`.

User lists live in `<data dir>\lists`; profiles name them by file name
(`.txt` added when there is no extension) or absolute path. `profile
validate` and `doctor` do not open list files, so a missing one first shows
when the engine starts: `host list 'NAME': failed to read host list ...`
(or `IP list 'NAME': ...`). A network path (`\\server\share\x.txt`), a
device path, a path relative to a drive (`C:x.txt`), `..` or `:` in a
list name, or a Windows device name such as `NUL` is a validation error
(`targets.lists[0]: '...': network (UNC) and device paths are not
allowed ...`). With administrator rights, a list outside the data
directory is refused unless it exists on a local drive, is reached
without links and only administrators can change it: `refusing to load
the list X can be changed by other accounts: ...`, `... does not exist`,
`... is not on a local drive ...` (see [profiles.md](profiles.md#targets)). `fastdpi list show`
marks unreadable files `error: ...`; `fastdpi list match HOST` marks
unreadable lists, of `[targets]` and of the rules, with `!`.

### A site is not targeted

`fastdpi list match HOST [--ip ADDRESS] [-p PROFILE]` shows which of
`targets.lists` and `targets.domains` match, `targets.all`, the
auto-listed state, the `[[rules]]` entry that decides (picked as the
engine does: by name, then by address, each rule's `exclude` honoured) and
the `exclude` match (which always wins), then `targeted: yes|no`. For a
targeted host it prints the `tls`, `http` and `quic` chains with the rule
or profile level they come from, and the key auto mode learns the host
under, with its current level. `HOST` may be an IP address, for
connections without a name; `--ip` adds the address a host connects to,
so `targets.ips`, `ip-lists` and the rules' addresses are checked too
(they are, by address only, when no rule lists the name). The auto-listed
state comes from the running engine or the state file; without the rights
to read either, `list match` says so. Other reasons for no `desync`:
the app is out of scope (`scope.mode = "apps"`), the port is not in
`tls.ports` / `http.ports`, or `tls.enabled = false` (rules cannot enable a
disabled protocol).

### DNS redirect does not work

- It needs `[dns] mode = "redirect"`. With `only-targets = true` (default)
  only targeted names are redirected; `turkey` redirects every query,
  because hijacked answers never reach a DPI that auto mode could detect.
- Only plain DNS to UDP port 53 is rewritten: encrypted DNS (DoH or DoT in
  Windows or the browser) never passes through it.
- Queries to an IPv6 DNS server pass untouched unless `dns.upstream-v6` is
  set (`turkey` sets `[2a02:6b8::feed:ff]:1253`) and this machine has a
  route to it from a global IPv6 address. The engine checks that every 30
  seconds, and after three IPv6 queries in a row go unanswered it leaves
  IPv6 queries alone for ten minutes (see [profiles.md](profiles.md#dns)).
  The log file says when IPv6 redirection pauses.
- Windows may have cached answers from before the engine started:
  `ipconfig /flushdns`. `fastdpi logs --kind dns-redirect` shows each query.
- Local names, reverse lookups of private addresses, queries to
  `dns.exclude-servers` and queries sent through a VPN or tunnel adapter
  are never redirected; `fastdpi status` counts them as `dns skipped`.
- Queries to a resolver at a private address are redirected only when it
  is the gateway of the network (the home router, at its IPv4 address or
  at its IPv6 link-local one such as `fe80::1`, whether or not it gives an
  IPv6 default route). Behind a second router
  or a mesh node whose DNS server is the main router, or a router that
  hands out another of its addresses as DNS server, `fastdpi doctor` warns
  that the resolver's queries are left alone; set `[dns] private-resolvers
  = "all"` in your own profile if its answers are hijacked (see
  [profiles.md](profiles.md#dns)).
- Answers over 1232 bytes come back truncated and Windows asks again over
  TCP, which is not redirected: such answers come from the system's
  resolver. A, AAAA and HTTPS answers for web sites are far smaller.

### DNS over HTTPS does not answer

- `fastdpi status` shows `doh: no server answering` when every DoH server
  is paused after failing three times in a row: queries then go to the
  redirect upstream, or to the system's resolver (`doh-fallback`). The
  log file names each server as it pauses. A network that blocks `1.1.1.1` and `8.8.8.8` (or
  HTTPS to them) has that effect; list servers it lets through in `[dns]
  doh`, by address, or by name with their addresses after `#`.
- A server that answers HTTP/1.1 with an error, as Quad9 does (it requires
  HTTP/2), fails every request; fastdpi speaks HTTP/1.1 only.
- `fastdpi on --doh` applies when the engine starts: against an engine
  that would not answer over DoH with that profile, it refuses before
  changing anything and says so. `fastdpi stop` first, or set
  `mode = "doh"` in your own profile.
- The engine never desyncs its own connections to the DoH servers, nor
  other programs' connections to the same addresses and ports.

### Local or VPN names stop resolving

With `only-targets = false` (`turkey`) every other query goes to the
public upstream, which cannot know names that only a company, VPN or LAN
resolver serves. Names under `.local`, `.lan`, `.internal`, `.home.arpa`
and the other suffixes in [profiles.md](profiles.md#dns), single-label
names, queries through a tunnel adapter (WireGuard, Tailscale, OpenVPN)
and queries to a private resolver that is not the network's gateway (an
office DNS server at `10.0.0.5`, a Pi-hole) are already left alone, unless
the profile sets `private-resolvers = "all"`. For the rest, such as a
company resolver at a public address or one that is also the gateway, add
the resolver's address or block to `[dns] exclude-servers`, or the domain
to `exclude-suffixes`, in your own profile. Keep `exclude-tunnels = true`
unless the tunnel's resolver is the one that hijacks answers.

### QUIC and HTTP/3

TLS strategies do not apply to QUIC (UDP 443). The default
`quic.action = "block"` drops QUIC Initials to targeted hosts (`drop`
events), so browsers fall back to TCP, where the TLS strategy applies.
`minimal` leaves QUIC untouched (`action = "pass"`), so a site whose QUIC is
blocked gets no help there. A rule can still block or desync QUIC for its
own hosts while the profile-level action is `"pass"`: QUIC Initials are
diverted whenever the profile or any rule acts on them, and every other
host's pass straight through.

### IPv6, VPNs and proxies

`check` and `auto` probe an IPv4 address whenever their resolver returns
one, and `check` counts only IPv4 answers when it looks for poisoning.
`this machine has no route to ...` (`unknown`) means no route to that
address, typically IPv6 on an IPv4-only connection: not a block.
`check` and `auto` measure the path traffic takes at that moment, so turn
a VPN off to diagnose or tune your ISP. Against an `IP block` a VPN or proxy
is the only fix.

### Encrypted Client Hello (ECH)

With ECH the readable server name of every ECH-enabled Cloudflare site is
`cloudflare-ech.com`, so lists naming the real site never match. Censors
that block ECH match on that name: add the built-in list `cloudflare-ech`
to `targets.lists` (`ru-blocked` includes it), or use `targets.ips`.

### Post-quantum ClientHellos spanning packets

Chrome, Edge and Firefox send 1.8 to 2 KB ClientHellos over two TCP
segments, the server name possibly in the second; QUIC Initials span
datagrams the same way. The engine holds the first packet up to 150 ms
until the whole hello is in, then decides once. If the rest is late, the
held packets go out unchanged and that connection gets no bypass
(`timed out` in the `reassembly` row of `fastdpi status`, `hold_timeouts`
in `--json`). Holding is capped: one hello is at most about 17 KB (a full
TLS record), and no more than 1 MiB of packets is held per table shard
(16 MiB in all); past a cap the packets go out unchanged, or a new hello
is decided on its first packet alone. Connections whose name cannot be
read can still be targeted by address with `targets.ips`.

## More help

- [strategies.md](strategies.md): the strategy language and each action.
- [profiles.md](profiles.md): every profile key, `[[rules]]`, `[auto]`,
  `[anticheat]` and `config.toml`.
- [plugins.md](plugins.md): Lua plugins.
- [turkey.md](turkey.md): the `turkey` profile and Turkish ISPs.
