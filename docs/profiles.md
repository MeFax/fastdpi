# Profile reference

A profile is a TOML file that says which programs and sites fastdpi
touches, which [strategies](strategies.md) it uses for them, and how it
learns. The engine runs one profile at a time (`fastdpi on -p NAME`,
`fastdpi use NAME`); plain `fastdpi on` resumes the one it ran last, or
starts the default profile, `universal` unless `config.toml` names another
(see [Global settings](#global-settings-configtoml)).

- [Where profiles live](#where-profiles-live)
- [Inheritance](#inheritance)
- [Top-level keys](#top-level-keys)
- [`[scope]`](#scope): which programs
- [`[targets]`](#targets): which sites and addresses
- [`[tls]` and `[http]`](#tls-and-http): TCP strategies
- [`[quic]`](#quic): HTTP/3
- [`[[rules]]`](#rules): other strategies for some hosts
- [`[voice]`](#voice): Discord voice and STUN
- [`[dns]`](#dns): DNS redirect and DNS over HTTPS
- [`[auto]`](#auto): adaptive mode, learning and decay
- [`[anticheat]`](#anticheat)
- [`[plugins]`](#plugins)
- [`[advanced]`](#advanced)
- [Host lists and IP lists](#host-lists-and-ip-lists)
- [Global settings: `config.toml`](#global-settings-configtoml)

## Where profiles live

| Path | Content |
|---|---|
| `%ProgramData%\fastdpi\` | the data directory (`--home DIR` changes it; `FASTDPI_HOME` too, without administrator rights) |
| `profiles\<name>.toml` | user profiles |
| `lists\<name>.txt` | user host lists and IP lists |
| `plugins\<name>.lua` | plugins |
| `state\learned.json` | what auto mode learned, per profile (administrators only) |
| `logs\` | log files (administrators only) |
| `config.toml` | global settings |

The engine runs with administrator rights, so in the default data
directory only administrators can change anything, and only they can read
`state` and `logs`, which name the hosts people connect to. fastdpi never
follows a junction or symbolic link inside the data directory; see
[troubleshooting.md](troubleshooting.md#links-in-the-data-directory).

Built-in profiles are compiled into `fastdpi.exe` and read-only:

| Profile | Purpose |
|---|---|
| `default` | balanced and list-based: all programs; Discord, YouTube, Twitter and Telegram lists plus automatic detection; GoodbyeDPI `-5` style TLS chain. Every profile's keys default to this one's |
| `turkey` | Turkish ISPs: DNS redirect, `tr-blocked` + `discord` + `roblox` with chains of their own, the listed sites starting with an MD5-signed fake (`fake(fooling=md5sig) split(1)`), sites auto mode lists with a low-TTL MD5-signed one; GoodbyeDPI `-5`/`-9` as fallbacks ([turkey.md](turkey.md)) |
| `discord` | only Discord and browsers, Discord list, voice enabled |
| `browsers` | only common browsers, every site |
| `minimal` | segmentation only, no fakes, QUIC untouched |
| `aggressive` | every site, several fakes per connection, QUIC blocked |
| `game-safe` | browsers and Discord only, strict anti-cheat pause |
| `universal` | **the default profile**: every site, GoodbyeDPI-style (its chain has modes known to work on other DPIs, GoodbyeDPI `-5`/`-9`, `fakeddisorder`, sequence overlap, but was only measured in Turkey, see [field-tests.md](field-tests.md)): a low-TTL MD5-signed fake first, then GoodbyeDPI `-5`, auto mode climbs a chain of the other kinds per site (the MD5-only fake, which breaks Windows servers, third, and only for servers whose SYN-ACK says Linux or BSD; its `known` rule starts the `tr-blocked` and `common` lists' sites on it), DNS redirect to OpenDNS:5353 |

A user file named like a built-in profile replaces it. Profile names are 1
to 64 ASCII letters, digits, `-` and `_`, and not a name Windows reserves
for a device (`CON`, `PRN`, `AUX`, `NUL`, `COM0` to `COM9`, `LPT0` to
`LPT9`, in any case), whose file would open the device. Manage profiles
with:

```text
fastdpi profile list                   built-in and user profiles; * marks the default profile, >
                                       the last used one when `fastdpi on` resumes it
fastdpi profile show NAME              the resolved profile, with inheritance applied, after a summary
                                       in comments (targets, chains, each rule with its chains, auto)
fastdpi profile new NAME --from BASE   a new profile that extends BASE, with common keys as comments
fastdpi profile edit NAME              open it in an editor
fastdpi profile validate NAME          check it; prints warnings
fastdpi profile default NAME           the profile `on` and `run` use without -p (forgets the
                                       last used one)
fastdpi profile delete NAME
```

`fastdpi reload` makes a running engine read the profile again.

## Inheritance

A profile may start with `extends = "BASE"`. The base is loaded first (and
its own base, up to 16 levels; cycles are an error), then the profile's
TOML is merged on top:

- tables merge key by key, recursively;
- arrays and plain values replace the base's value as a whole.

So a profile only needs the keys it changes:

```toml
extends = "turkey"
description = "turkey, plus YouTube"

[targets]
lists = ["tr-blocked", "discord", "roblox", "youtube"]   # the whole array is replaced

[tls]
strategy = "fake(fooling=badseq) disorder(1, midsld)"   # fallback stays turkey's
```

`[[rules]]` is an array too: a profile that sets any rule replaces all of
the base's rules, and `rules = []` removes them. A profile without
`extends` is merged the same way onto the built-in defaults, which are
exactly the `default` profile: every key it leaves out has the `default`
profile's value, also inside a table it sets only in part. So `[http]`
with nothing but `strategy = "split(2)"` keeps HTTP on port 80 with the
HTTP fallback chain. Unknown keys are errors, so a typo does not silently
do nothing.

## Top-level keys

| Key | Default | Meaning |
|---|---|---|
| `name` | file name | set from the file name when loaded |
| `description` | the base's (`extends`), else the `default` profile's | shown by `profile list` |
| `extends` | none | base profile |

## `[scope]`

Which programs are affected.

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"global"` | `"global"`: every program; `"apps"`: only `apps` |
| `apps` | `[]` | executable names (`chrome.exe`), case-insensitive; a trailing `*` matches a prefix (`Discord*`) |
| `exclude-apps` | `[]` | never touched, in both modes |

Names are file names, not paths. A name without an extension also matches
`name.exe` (validation warns about it). With `mode = "apps"` a connection
whose program cannot be identified is left alone. `apps` must not be empty
in that mode.

## `[targets]`

Which destinations are affected.

| Key | Default | Meaning |
|---|---|---|
| `all` | `false` | every host name (`exclude` still applies) |
| `all-intended` | `false` | `all` with `scope.mode = "global"` is meant to change every connection of every program: no warning about it (see below) |
| `lists` | `["discord", "youtube", "twitter", "telegram"]` | built-in list names, or list files in `lists\` (`.txt` added when there is no extension) or absolute paths |
| `domains` | `[]` | inline host patterns, same syntax as list files |
| `exclude` | `[]` | host patterns that are never touched; they win over everything, rules included |
| `ips` | `[]` | destination addresses: `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`, `198.51.100.10-198.51.100.20`; the only way to reach a local destination (below) |
| `ip-lists` | `[]` | files of such addresses in `lists\`, one per line |
| `auto-hostlist` | `true` | add hosts that look blocked automatically (see [`[auto]`](#auto)) |

Connections to this network or a VPN's are never touched, whatever the
targets say (even `all = true`): loopback, RFC 1918, 100.64.0.0/10 (CGNAT,
Tailscale), link-local and unique-local addresses. Nobody censors them,
and a fake sent there arrives with a full TTL. List such an address in
`ips` to have it handled anyway.

Every entry of `domains` and `exclude` (here and in `[[rules]]`) must be a
valid [host pattern](#host-lists-and-ip-lists): a host name, optionally
with `.`, `*.` or `=` in front. Anything else is an error that names the
key and the pattern, and says what was probably meant: a URL
(`https://bank.example`), a port (`bank.example:443`), a path or a `*`
without its dot (`*bank.example`) is never silently ignored, so an
`exclude` always protects what it names.

A connection is targeted when its host name (TLS server name, HTTP Host,
QUIC server name) matches `lists` or `domains`, when `all` is set, when auto
mode listed it, or when a [rule](#rules) matches it. The addresses in `ips`
and `ip-lists` target connections that have no usable name (no server
name, an Encrypted Client Hello outer name, a bare IP) or whose name
matches nothing; an excluded name still passes.

An HTTP request in absolute form, as sent to a proxy (`GET
http://a.example/ HTTP/1.1` with `Host: b.example`), names two hosts: the
server goes by the request line, DPI boxes mostly by the Host header. It is
targeted when either name is, and judged (and learned) by the targeted one;
without a Host header the request line's name is used. The `host` markers
and the Host header tricks still work on the Host header.

`all = true` with the global scope changes every connection of every
program, so validation warns about it (`profile validate`, `profile show`,
`on`, `run`). Set `all-intended = true` next to it when that is the plan.
The built-in profiles made for every site, `universal` and `aggressive`,
set it, so they and profiles extending them start without the warning; a
profile that sets `all` itself gets it until it sets `all-intended` too.

A file that `lists` or `ip-lists` names by an absolute path outside the
data directory must be a full path on a local drive (`C:\...`) that
exists, is reached without junctions or symbolic links, and that only
administrators can change, when the engine uses the default data
directory or runs as a service; otherwise the engine refuses the profile
(`refusing to load the list ...`). Network paths (`\\server\share\...`)
and device paths are refused by validation: the engine runs with
administrator rights, as SYSTEM for the service, and opening a file on
another computer hands that computer its credentials. Names in `lists\`
may not use `..`, `:` or a Windows device name (`NUL`, `COM1`, ...). The
engine opens each list once, checks that handle and reads from it. Keep
list files in `lists\`.

Built-in lists: `discord`, `youtube`, `twitter`, `telegram`, `roblox`,
`wattpad`, `cloudflare-ech`, and the compositions `tr-blocked` (Turkey),
`ru-blocked` (Russia) and `common`. `fastdpi list show` lists them,
`fastdpi list cat NAME` prints one, and `fastdpi list match HOST` explains
why a host is or is not targeted.

## `[tls]` and `[http]`

TLS (HTTPS over TCP) and plain HTTP have the same keys.

| Key | `[tls]` default | `[http]` default | Meaning |
|---|---|---|---|
| `enabled` | `true` | `true` | handle this protocol at all |
| `ports` | `"443"` | `"80"` | destination ports: `"443"`, `"80, 8080"`, `"50000-65535"` |
| `strategy` | `"fake(ttl=auto) disorder(2)"` | `"split(host+1)"` | level 0 of the chain |
| `fallback` | five strategies, below | three strategies, below | levels 1, 2, ... that auto mode climbs |

The default TLS fallback chain:

```toml
fallback = [
    "fake(fooling=badseq|badsum) disorder(2)",
    "fake(fooling=badseq, repeat=3) disorder(1, midsni)",
    "fakeddisorder(sni+1, fooling=badseq)",
    "fake(fooling=badseq|md5sig, repeat=6) fakedsplit(1, midsni, fooling=badseq)",
    "fake(fooling=badseq, tlsmod=rnd|dupsid|padencap) split(1) seqovl(681)",
]
```

and the HTTP one:

```toml
fallback = [
    "hostcase split(host+1)",
    "fake(fooling=badseq) disorder(host+1)",
    "hostmixcase hostspace fake disorder(2, midhost)",
]
```

An enabled protocol needs at least one port. Every strategy is checked on
load; errors name the field (`tls.fallback[2]: invalid strategy at column
...`). Validation warns when `tls.ports` and `http.ports` share a port
while both are enabled: connections to it are taken for TLS or HTTP by
their first bytes.

## `[quic]`

QUIC (HTTP/3) runs over UDP; DPI reads the server name from its Initial
packet.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | handle QUIC at all |
| `ports` | `"443"` | destination ports |
| `action` | `"block"` | `"pass"`: leave it; `"block"`: drop Initials to targeted hosts, so browsers fall back to TLS over TCP where the `tls` strategies apply; `"desync"`: apply `strategy` |
| `strategy` | `"fake(repeat=6)"` | used with `action = "desync"` |

Only targeted hosts are affected. With `targets.all` a QUIC Initial without
a readable server name is targeted too.

## `[[rules]]`

Rules give groups of hosts their own strategies, like zapret's `--new`
profiles. Each `[[rules]]` entry is one group:

```toml
[[rules]]
name = "discord"
lists = ["discord"]
tls.strategy = "fake(fooling=badseq) disorder(1, midsld)"
tls.fallback = [
    "fake(ttl=auto) disorder(2)",
    "fakeddisorder(1, midsld, fooling=badseq)",
]
quic.action = "block"

[[rules]]
name = "game"
domains = ["game.example"]
ips = ["198.51.100.0/24"]

[rules.http]
strategy = "hostcase split(midsld)"
```

Both table styles work: dotted keys (`tls.strategy = ...`) or a
`[rules.tls]` table after the `[[rules]]` line it belongs to.

| Key | Default | Meaning |
|---|---|---|
| `name` | none | label in logs and learned state; letters, digits, `-`, `_`; unique. An unnamed rule is called `rules[0]`, `rules[1]`, ... by position |
| `lists` | `[]` | as `targets.lists` |
| `domains` | `[]` | as `targets.domains` |
| `exclude` | `[]` | hosts that skip this rule (a later rule or the profile level may still take them) |
| `ips` | `[]` | as `targets.ips` |
| `ip-lists` | `[]` | as `targets.ip-lists` |
| `tls.strategy`, `tls.fallback` | profile's `[tls]` | the rule's TLS chain; `strategy` is required when `tls` is given |
| `http.strategy`, `http.fallback` | profile's `[http]` | the rule's HTTP chain; `strategy` is required when `http` is given |
| `quic.action` | profile's `quic.action` | `"pass"`, `"block"` or `"desync"` for these hosts |
| `quic.strategy` | profile's `quic.strategy` | used with `action = "desync"` |

**Matching.** For each connection:

1. Hosts in `targets.exclude` are left alone, whatever the rules say.
2. The rules are checked in order by host name (`lists`, `domains`); the
   first rule that contains the name, and does not `exclude` it, wins.
3. If no rule matched the name, or there is none, the rules are checked in
   order by destination address (`ips`, `ip-lists`). A name in a rule's
   `exclude` skips that rule here too.
4. A connection that matches no rule uses the profile-level sections and
   `[targets]` as before.

A host that matches a rule is targeted, even when `[targets]` does not list
it, and with `dns.only-targets` its DNS queries are redirected too. What a
rule leaves out comes from the profile level: in the example above, Discord
uses the profile's HTTP chain and `game.example` the profile's TLS chain.
`enabled` and `ports` stay profile-level: a rule cannot turn a protocol on
that the profile turns off.

**Learning.** Auto mode's levels index into a chain, so hosts are learned
per rule: under the key `host#rule` (`discord.com#discord`), which
`fastdpi learned` shows as the host with the rule in its Rule column, and
on the profile-level chains under the plain name. A level learned under
one rule is never applied to another chain: a host that an edit moves to
another rule, or that a rule matches only by address on some connections,
starts at level 0 on each chain it uses. The old entry fades out (see
`forget-after`). Within a rule's chain, a level follows its strategy when
the chain is reordered (see [`[auto]`](#auto)). `fastdpi learned --forget discord.com` forgets the host
under every rule; `--forget discord.com --rule discord` only its entry
under that rule.

`fastdpi list match HOST` names the rule a host falls under and the chains
it gets; `fastdpi profile show` and the `fastdpi run` header list every
rule with the chains it sets.

**Validation** names the exact field, for example
`rules[1].tls.fallback[0]: invalid strategy at column 10: ...`. A rule must
name at least one of `lists`, `domains`, `ips` or `ip-lists`. Warnings
point out rules that cannot have an effect:

- a rule without `tls`, `http` or `quic` (its hosts use the profile-level
  strategies; listing them in `[targets]` does the same);
- `tls` or `http` in a rule while that protocol is disabled;
- `quic` in a rule while `quic.enabled` is false;
- `quic.strategy` without the `"desync"` action.

A rule's `quic.action` works whatever the profile-level action is: QUIC
Initials are diverted whenever the profile or any rule blocks or desyncs
them, so `quic.action = "block"` in one rule blocks QUIC for its hosts
only, even with the profile-level action `"pass"`.

`fastdpi auto` puts the strategy it finds at the head of the chain the
tuned domains use in the profile it saves: the `tls` (or `http`) chain of
the rule that covers them, which gets one built on the profile-level chain
if it had none, or the profile-level `[tls]` (or `[http]`) for domains no
rule covers. It says which chain got it.

The built-in [`turkey`](turkey.md) profile uses two rules, `discord` and
`roblox`.

## `[voice]`

Discord voice IP discovery and STUN (UDP), for voice chats that stay on
"RTC connecting".

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | handle voice packets |
| `discord` | `true` | Discord IP discovery packets (74 bytes) |
| `stun` | `true` | STUN binding requests |
| `ports` | `"19294-19344, 50000-65535"` | destination ports |
| `strategy` | `"fake(repeat=6, ttl=auto)"` | applied to every matching packet |

Voice packets carry no host name, so `[targets]` and rules do not apply;
`scope` does.

## `[dns]`

Many ISPs answer DNS queries for blocked sites with a block page address,
and intercept every query to port 53 whatever resolver it is sent to.
Redirect sends plain DNS to a resolver on another port instead; doh mode
answers it over HTTPS (see [DNS over HTTPS](#dns-over-https)).

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"off"` | `"redirect"` rewrites outgoing UDP/53 queries to `upstream` and the answers back; `"doh"` answers them over DNS-over-HTTPS, redirecting while no DoH server answers |
| `upstream` | `"77.88.8.8:1253"` | IPv4 resolver (address and port) |
| `upstream-v6` | none | IPv6 resolver, e.g. `"[2a02:6b8::feed:ff]:1253"`; IPv6 queries pass untouched when unset or unreachable |
| `only-targets` | `true` | only queries for targeted (or auto-listed) hosts |
| `exclude-suffixes` | `[]` | more name suffixes left to the system's resolver, e.g. `["corp.example.com"]` (the name and every name under it) |
| `exclude-servers` | `[]` | resolvers whose queries are never redirected: addresses, CIDR blocks or ranges as in `targets.ips`, e.g. `["10.8.0.1", "fd00::/8"]` |
| `exclude-tunnels` | `true` | leave queries sent through a VPN or tunnel adapter alone |
| `private-resolvers` | `"gateway"` | queries to a resolver at a private address: `"gateway"` redirects them only when it is the gateway of the network the query leaves through, `"all"` always, `"none"` never (see below) |
| `doh` | `["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]` | DNS-over-HTTPS servers of `mode = "doh"`, tried in order (at most 8, each host and port once, 16 addresses in all) |
| `doh-fallback` | `"upstream"` | where doh mode sends the queries no DoH server answers: `"upstream"` redirects them as redirect mode does, `"system"` leaves them to the system's resolver (see [DNS over HTTPS](#dns-over-https)) |

`upstream` must be an IPv4 address with a real port, `upstream-v6` an IPv6
one. Programs that use DNS-over-HTTPS themselves (browsers can) are not
affected.

**What is not redirected.** The public upstream can only answer names of
the public DNS, so these queries always go to the server the system
asked, even with `only-targets = false`:

- anything but a standard query of class IN, and signed queries (TSIG,
  SIG(0)): a dynamic update registering this PC with Active Directory, for
  example, is meant for that one server;
- single-label names (`nas`, `wpad`) and names under these suffixes, none
  of which is delegated in the public DNS:

  | Suffixes | Why |
  |---|---|
  | `localhost`, `test`, `invalid`, `example` | RFC 6761; only the `example` TLD, `example.com`/`.net`/`.org` are real names |
  | `local` | Multicast DNS (RFC 6762), and the domain of many Active Directory networks |
  | `home.arpa`, `service.arpa` | home networks, answered by the router (RFC 8375, RFC 9665) |
  | `internal` | reserved by ICANN for private use (2024), never delegated |
  | `lan`, `home`, `corp`, `intranet`, `private` | private names in wide use (RFC 6762 Appendix G); ICANN will not delegate `home` and `corp` |
  | `localdomain` | default domain of many routers and Linux systems |
  | `onion`, `alt` | names outside the DNS (RFC 7686, RFC 9476) |
  | `ipv4only.arpa`, `resolver.arpa` | NAT64 and resolver discovery, which must ask the network's own resolver (RFC 8880, RFC 9462) |

- reverse lookups (`in-addr.arpa`, `ip6.arpa`) of addresses whose reverse
  zones every resolver answers itself (RFC 6303, RFC 7793): `10/8`,
  `172.16/12`, `192.168/16`, `100.64/10` (CGNAT), `127/8`, `169.254/16`,
  `0/8`, the documentation ranges, `::1`, `fc00::/7`, `fe80::/10` and
  `2001:db8::/32`. A lookup of `192.168.1.20` asks the router for the
  device's name;
- names under `exclude-suffixes` and queries to `exclude-servers`;
- queries to a private resolver that is not the network's gateway (see
  **Private resolvers** below);
- with `exclude-tunnels`, queries Windows routes into a tunnel adapter.
  Those are for the tunnel's resolver (Tailscale's MagicDNS, a company
  VPN's internal names), not the ISP's; behind a full-tunnel VPN the
  redirect has nothing to do anyway. Tunnel adapters are those of type
  `IF_TYPE_PROP_VIRTUAL` (WireGuard, Tailscale and other Wintun clients,
  OpenVPN's TAP-Windows6 and DCO adapters) and `IF_TYPE_TUNNEL` (IP-HTTPS,
  Teredo, 6to4). Windows' own VPN client uses PPP links, as does PPPoE
  dial-up, which is the line to the ISP itself, so PPP links are not
  counted: add such a VPN's resolver to `exclude-servers`, as for VPNs
  whose adapter looks like an Ethernet card (Cisco, Fortinet,
  GlobalProtect).

**Private resolvers.** A resolver at a private address (`10/8`,
`172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`, `fe80::/10`) is
either the home router, which passes queries on to the ISP's resolver (the
one that hijacks answers), or a resolver of the local network that answers
names of its own: a company DNS server with the intranet's names, a
Pi-hole that filters on purpose. With `private-resolvers = "gateway"` (the
default) the redirect tells them apart by the routing and neighbor tables:
a query to the gateway of the interface it leaves through is redirected, a
query to any other private address is not. The gateway is the next hop of
a default route of that interface (the router at `192.168.1.1`, or
`fe80::1` with an IPv6 default route) and, on an interface that has a
default route, an IPv6 link-local neighbor Windows has marked as a router
(it sent a Router Advertisement): a home router without IPv6 from the ISP
gives no IPv6 default route but still announces itself, often as the IPv6
DNS server, at `fe80::1`. A link-local resolver that is not a router (a
Pi-hole at `fe80::2`), and one on an interface without a default route or
on a tunnel adapter, is not the gateway. The gateways of each interface
are looked up at most once a minute; when they cannot be looked up, the
query is redirected.

- `"all"` redirects queries to every private resolver, as fastdpi did
  before the setting existed: use it behind a second router or a mesh node
  whose DNS server is the main router rather than the gateway, or a router
  that hands out a DNS address of its own other than its gateway address
  (an IPv6 unique-local one, for example), when their answers are hijacked.
  `exclude-servers` still applies.
- `"none"` redirects no query to a private address: only those sent to a
  public resolver straight away.

Public resolvers (an ISP's, `8.8.8.8`) are redirected whatever this says,
and CGNAT addresses (`100.64/10`) count as public. `fastdpi doctor` warns
when one of the system's resolvers is private and not the gateway, so its
queries are left alone. `fastdpi status` counts the queries left alone as
`dns skipped`.

**Answer size.** A redirected query asks for answers of at most 1232
bytes (the DNS Flag Day 2020 value: it fits one packet on any path), so
answers are not fragmented. A larger one comes back truncated and the
client asks again over TCP; TCP/53 is not redirected, so that question
goes to the server the system asked. Should the upstream fragment an
answer anyway, the engine gives the client an empty truncated answer in
its place, with the same effect.

IPv6 queries go to `upstream-v6` only while it is reachable. When the
engine starts or the `[dns]` settings change, and every 30 seconds after,
the engine checks that this machine has a route to it from a global IPv6
address (a link-local or unique-local one does not count); the check sends
nothing. Whenever IPv6 redirection is off, IPv6 queries pass untouched to
the server the system asked, so a machine without IPv6 Internet access does
not wait for lost answers.

No built-in profile but `turkey` sets `upstream-v6`: `universal` and the
others redirect IPv4 queries only. On a dual-stack line Windows also asks
its resolvers over IPv6 (the router's `fe80::1`, or the ISP's own IPv6
resolver), and those queries reach the ISP unredirected, where their
answers can be hijacked like any other. `fastdpi doctor` warns (`dns ipv6`)
when the profile `fastdpi on` starts redirects DNS without `upstream-v6`
while this machine has a route to the IPv6 Internet and an adapter with an
IPv6 default route has an IPv6 DNS server. To redirect them too, set an
IPv6 resolver on a port other than 53 in your own profile, such as the
`turkey` profile's:

```toml
[dns]
upstream-v6 = "[2a02:6b8::feed:ff]:1253"   # Yandex
```

A query is redirected only when its source address can reach the
upstream. Windows asks a link-local resolver (a router's `fe80::1`, learnt
from router advertisements) from its own link-local address, and a
unique-local one (`fd00::/8`) from its unique-local address; no router
passes such a source on to a global upstream, and the answer must come
back to the address that asked, so these queries go to the server the
system asked, and do not count as lost. The same goes for an IPv4
link-local source (`169.254/16`); private IPv4 addresses are fine, since
NAT gives them a public one on the way out.

Under heavy traffic, when the engine's workers fall behind and other
packets pass unprocessed, DNS queries the redirect takes and the
upstream's answers are still handled, so no lookup slips through to a
resolver that may hijack its answer.

**An upstream that does not answer.** A network may let UDP out only to
port 53, or only to its own resolver: a hotel or captive-portal Wi-Fi (the
portal's own page could not load), a company firewall, an ISP that filters
the upstream's port. Redirected, every lookup would fail. So the engine
pauses the redirect to an upstream (IPv4 and IPv6 each on their own), and
its queries pass untouched to the server the system asked, when

- the test query it sends the upstream when the engine starts or the
  `[dns]` settings change (an `A` query for `example.com`, sent again after
  a second and a half) gets no answer within three seconds;
- or three redirected queries in a row get no answer within 10 seconds,
  with no answer from the upstream since they left.

Any answer counts, a "no such name" too, but only an answer: a reply to
one of the redirected queries (its client, ID and question) or to the
test query. Anyone can send packets from the upstream's address, and
replies that answer nothing do not keep a dead upstream in use. A burst
of lookups for names that do not exist, a few queries lost among
answered ones or one slow answer do not pause it. While paused, the engine sends a test query every
minute; the first answer (or a late answer to a query) resumes the
redirect, and without one the pause lasts until ten minutes after the last
test query. Each pause is logged once as a warning, and `fastdpi status`
shows it (`dns: upstream … not answering`; `dns_paused` and `dns_pauses`
in `--json`). `fastdpi on` and `fastdpi doctor` send a test query of their
own (no administrator rights needed) and warn when it goes unanswered.

### DNS over HTTPS

With `mode = "doh"` (or `fastdpi on --doh`, which runs any profile that
way until the engine stops, without changing it; against an engine
already running without it, it refuses before changing anything),
the engine answers the queries the redirect would take itself: it posts
each one to a DNS-over-HTTPS server (RFC 8484, `application/dns-message`)
and hands the answer to the program that asked as a UDP packet from the
server it asked, so the program sees an ordinary DNS answer. The ISP sees
a TLS connection to the DoH server instead of the queries. `only-targets`
and everything under **What is not redirected** apply as in redirect mode:
local names, private reverse lookups, `exclude-*` and private resolvers
other than the gateway still go to the server the system asked, as plain
DNS. IPv6 queries are answered too, whether or not `upstream-v6` is set: the
DoH server is reached at the addresses of its entry, whatever the family
of the query.

```toml
[dns]
mode = "doh"
only-targets = false
doh = ["https://1.1.1.1/dns-query", "https://dns.example/dns-query#192.0.2.53,2001:db8::53"]
doh-fallback = "upstream"
```

An entry is an `https://` URL. Its host is an IP address (an IPv6 one in
brackets), or a name followed by up to four addresses to reach the server
at after `#`: the engine never looks a DoH server up, since that lookup
would be one of the queries it answers. A host and port may be listed
once, and the entries may have 16 addresses in all: the kernel filter
names each one (see below), and WinDivert compiles filters of limited
length. The certificate is checked against the
URL's host, address or name. The defaults, Cloudflare `1.1.1.1` and Google
`8.8.8.8`, serve DoH on their addresses with certificates that cover them.
The server must accept HTTP/1.1: Quad9 (`9.9.9.9`) answers HTTP/1.1 with
an error and requires HTTP/2, which fastdpi does not speak.

The query goes out with ID 0 (RFC 8484) and otherwise as the program sent
it; the answer gets the program's ID back and is used only when it is a
DNS response that repeats the question asked, or an error answer without
a question (RFC 1035 allows one; redirect mode passes it on too). One
larger than the program accepts over UDP (512 bytes, or the EDNS size its
query advertises, at most 1232, the DNS Flag Day 2020 value, so the
packet fits any path) is replaced by an empty truncated answer, and the
program asks again over TCP, which the engine does not take: that question
goes to the server the system asked. A program that asks the same question
again while its query is with a DoH server (same port, server and ID) gets
that answer. The connections are kept open for the next
queries; four queries are posted at a time and up to 64 wait.

**Servers and fallback.** A query goes to the first server in use. Each
request may take three seconds, a query five in all: a server that fails
hands the query to the next one. Three failures of a server in a row (no
connection, a TLS or HTTP error, an answer that is not a DNS response, no
answer within the whole three seconds) pause it for ten minutes; an HTTP
4xx, an answer to another question, or no answer within the shorter time
left of a query's five seconds count against the message, not the
server. While every server is paused, each is tried again by one query a
minute; an answer ends its pause, a failure renews it.

A query no server can take (all paused, too many waiting) or answer in
time goes to the fallback. With `doh-fallback = "upstream"` (the default)
it is redirected to `upstream` (`upstream-v6`) as in redirect mode, with
its own pauses, or, while that does not answer either, sent on unchanged
to the server the system asked. With `"system"` it goes straight to the
server the system asked, `upstream` is not needed, and the engine sends
it no test query. `"upstream"` keeps answers from a resolver that hijacks
them (as in Turkey), at the price of plain DNS to a third party; `"system"`
sends nothing to a third party but leaves those queries to the ISP's
resolver. Queries still waiting when the `[dns]` settings change go to
the new settings' fallback. A query is lost only when its answer (or its
fallback) is ready while interception is off or being turned off: the
engine has nothing to send it with, and the program asks again, natively.

**The engine's own connections.** The engine's TLS connections to the DoH
servers leave through the same TLS port it watches. TCP to and from every
address and port of the `doh` entries is therefore never diverted, sniffed
or desynced, whatever the targets say: other programs' connections to
those addresses and ports included. The requests use no proxy and follow
no redirect. Their hellos carry no server name when
the URL's host is an address (TLS sends none for an address).

`fastdpi status` shows the server in use and how many queries were
answered, how many requests failed and how many queries went to the
fallback (`doh: https://1.1.1.1/dns-query · answered 120 · failed 0 ·
fallback 0`; `stats.doh` in `--json`). In doh mode `fastdpi logs` and
`fastdpi run` show each answer as a `dns-redirect` event naming the
server.

What it does not do: the sites you then connect to still see, and show
the ISP, their names in the TLS handshake (SNI), and their addresses;
that is what the rest of the profile is for. The ISP can see that you talk
to a DoH server, and can block it: then the fallback's plain DNS is all
there is, as without doh mode. Queries over TCP, and those left to the
system's resolver above, stay plain DNS.

## `[auto]`

Auto mode watches how targeted connections end and climbs a host's chain
(`[strategy, fallback...]`) when the current level keeps failing.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | `true` | | escalate along the fallback chain on failures |
| `learn` | `true` | | persist learned levels in `state\learned.json` |
| `fail-threshold` | `2` | 1..=100 | failures within `window` before a host moves up one level |
| `window` | `120` | 1..=86400 s | how long failures are counted |
| `dwell` | `5` | 0..=600 s | least time on a level before the host can move up again; doubled after each restart, at most four times (16 times as long) |
| `reset-is-failure` | `true` | | a TCP reset before the server's answer (or before `success-bytes` came back) is a failure |
| `retransmit-is-failure` | `true` | | a ClientHello or request sent a third time (retransmitted twice) is a failure |
| `success-bytes` | `32768` | 0 or 1024..=16777216 | bytes a desynced TLS connection must receive, counted from the ServerHello, before it counts as a success; `0`: the ServerHello is enough |
| `decay-after` | `86400` | 0 or 60..=31536000 s | quiet period after which a level drops by one |
| `decay-successes` | `3` | 1..=1000 | successes needed during that period |
| `hostlist-expire` | `2592000` | 0 or 60..=31536000 s | an auto-listed host leaves the list after this long without failures |
| `forget-after` | `7776000` | 0 or 60..=31536000 s | entries neither reached nor failed for this long are deleted |

**Success and failure.** An HTTP response that is not a block is a
success. For TLS, the ServerHello is a success when `success-bytes` is 0,
and for hosts auto mode only observes for the automatic host list. A
desynced TLS connection must also receive `success-bytes` from the server,
counted from its ServerHello, because some DPI lets the handshake through
and freezes the connection after about 16 KB. Failures are:

- no answer within 10 seconds of the last hello. Not 5: a slow server
  answers, late, and two connections blamed on it move it up its chain
  for nothing (in the field `nordvpn.com`, which the ISP slows down,
  took 7 to 9 seconds at every level, see
  [field-tests.md](field-tests.md)); one slower than 10 seconds still is. A
  DPI that blackholes a connection never answers at all, and resets and
  hellos sent a third time count as they come, so the price is that a
  block that only goes silent escalates about 5 seconds later. A
  handshake cut off mid-flight is still judged after 5 seconds (below).
  For plain HTTP only a desynced request
  counts, and as weak evidence (`no response head (timeout)`): it moves the
  host's HTTP level like a stall, never lists it. A long poll or a slow
  upload gets no response head in time either, while a request a DPI drops
  is retransmitted and one it blocks gets a reset or a block page. A
  request sent unchanged (only observed) that goes unanswered says nothing,
  and neither does a connection the client closes or resets before the
  answer (a tab closed, a request aborted, a slow server given up on),
  unless its first packet was already sent again;
- a reset before the answer (`reset-is-failure`);
- a first packet the client sends a third time (`retransmit-is-failure`).
  One retransmission is not enough: on a lossy link (Wi-Fi) a hello is
  lost now and then, and two such connections within `window` would list
  or escalate a site nobody blocks. A hello a DPI drops is sent again and
  again, the second time about a second after the first, so the
  connection still moves to the new level in flight. A connection whose
  hello was sent again once and then got no answer still fails by the
  timeout;
- HTTP 451, and a redirect that leaves the site for something that looks
  like a block page (an IP address, a known block page host, a host or
  path that names the block);
- a ServerHello that answers one of the fakes instead of the real hello:
  the fake reached the server (`fake reached the server`, see
  [strategies.md](strategies.md#session-ids)). When its TTL should have
  stopped it, with or without other fooling such as `md5sig`, the server's
  hop estimate is lowered instead of escalating;
- a plaintext TLS alert from the server after a desync (`handshake alert
  from the server`): it gave up on the handshake, most often because it
  took a fake for the hello. A TLS 1.2 server answers with a session ID of
  its own, so this is how a fake that reached it shows (see
  [strategies.md](strategies.md#session-ids)). It counts like any other
  failure, even when every fake of the connection was TTL-limited: an
  alert is no proof that a fake got there, so it never lowers the hop
  estimate that every site on the address shares;
- with `success-bytes`: a connection that is stuck below it for 15 seconds
  while still open (`stalled after N bytes`), or that is reset after the
  answer (`connection reset after N bytes`, with `reset-is-failure`) in
  the middle of a server write or while the client waits for a reply. A
  reset once the server answered the client's first data and ended its
  write counts neither way, like a close there: many servers end an
  exchange that way. It is stuck when the server's data stopped in the middle of a write (the
  rest is held up, as by a DPI that freezes the connection), or when the
  client's first data after the answer (the end of its handshake, its
  first request) got nothing back. A server that closes the connection
  right after that data, without a byte in reply, fails the same way
  (`closed after N bytes without an answer`). A server that stops in the
  middle of its first flight (under 16 KB, before the client could send
  anything) is judged after 5 seconds instead of 15: nothing on the
  client's side holds such a write up. The same holds for a TLS 1.2
  server that does not answer the client's Finished, which it must answer
  at once; in the field a government site's server went silent right
  there after a fake reached the firewall in front of it.

Only what the client's own TCP stack would take counts: a reset whose
sequence number is outside the server's receive window, or an answer
(alert, ServerHello, HTTP response, data) entirely outside it, is ignored
(a middlebox's, or one sent from off the path by someone who guessed the
addresses and ports). The connection carries on regardless, so such
resets never list or escalate a host.

A connection that is merely *idle* below `success-bytes` is not stuck: the
server finished its last write and owes the client nothing, as an HTTP/2
or WebSocket connection that fetched a small file and stays open for
later. It counts neither way, nor does a connection the client closes
before `success-bytes` came back (an unused connection a browser opened in
advance, for example), one still receiving 45 seconds after the answer, or
one the server closes below `success-bytes` after answering the client. A
short exchange the server ends (an API call answered with `Connection:
close`) looks just like a handshake a fake broke that the server ends
without an alert, so neither is a success: a success would keep the host
on a level that breaks its server.
The engine follows the server's progress from the sequence numbers of a
sample of its packets: those that end a write, its FIN, and about one in
sixteen of the rest, which the kernel copies to the engine without holding
them; and the client's side from the packets that end its writes. A
freeze whose sampled packets all happen to end writes looks idle and is
missed on that connection: a missed failure costs a slower escalation, a
false one would move a working site off its strategy.

**Escalation.** After `fail-threshold` failures within `window` a targeted
host moves one level up its chain. Only failures of connections started at
the host's current level, after it got there, count: a browser opens
several connections at once, and those that failed at the previous level,
or that sent their hello again with the new level's strategy, say nothing
about the new level. A host also stays at least `dwell` seconds on a
level: failures in that time count, but only a failure after it moves the
host on, so a burst of failing connections climbs one level, not the
chain. Successes reset the failure count. A host has one level for its
TLS connections and another for its plain-HTTP ones, each on its own
chain, so what plain HTTP runs into never moves its TLS connections; under
a [rule](#rules) they are the rule's levels. Either kind failing can
auto-list a host, and a listed host is targeted on both.

**Windows servers.** A fake that only an MD5 option protects
(`fake(fooling=md5sig)` without `ttl`, `badseq`, `badsum` or `datanoack`)
breaks a Windows server, which accepts such segments. Unless the
server's last confirmed SYN-ACK TTL says Linux or BSD (64 or less), a
level with such a fake is skipped for that connection: for Windows
(65..=128), a TTL above 128 and a server with no confirmed SYN-ACK
alike. The next level up without one is used, else the nearest one
below, else the connection passes untouched. Rules are covered too:
`universal`'s `known` rule and `turkey`'s rules start on the MD5-only
fake, which their sites' Linux front ends get from the first connection
on (the SYN-ACK is confirmed before the hello is decided); any other
server behind one of their sites gets the second level. The skip is no failure, and the learned level stays; a
failure on the level skipped to escalates from there, and a success there
counts for the learned level (towards decay, and it ends a restarted
host's doubled `dwell`) (see
[strategies.md](strategies.md#fooling-methods-and-when-a-fake-is-sent)).

**The end of the chain.** When the last level fails the same way, every
level has: the host starts over at level 0 (logged as `escalated`,
`level N -> 0`) rather than staying on a level that keeps failing. Each
such restart doubles `dwell` for that host, at most four times (16 times
as long: 80 seconds with the default), so a host that nothing works for is retried ever more
slowly; a success ends the doubling.

**Automatic host list.** With `targets.auto-hostlist`, a host that is not
targeted but fails `fail-threshold` times becomes *auto-listed* at level 0.
Redirects and stalls alone never auto-list a host: at least one failure
must be a TLS timeout, a reset before the answer, a second retransmission or HTTP
451. Stalls and resets after the answer still count towards escalating a
targeted host. Listing starts the host afresh, like reaching a new level:
connections started while it was only observed (sent without any
strategy) do not count towards escalating it even when they fail after
it was listed, so it takes `fail-threshold` new failures at level 0 to
move it on. There is no `dwell` before that first step.

**Outages are not censorship.** A captive portal (a hotel's, resetting
TLS and redirecting HTTP to its address) or an uplink that went down makes
every site fail at once; with `targets.all` (`universal`) every site
contacted would climb its chain or be listed. So when at least 8 sites
(registrable domains: `www.a.com` and `cdn.a.com` are one) failed within
20 seconds without succeeding, and at most one site worked for every 4
failing ones, learning holds: failures are still reported, but they
neither count nor escalate nor list a host, and those counted just before
are dropped. What those earlier failures already changed is undone too:
with `fail-threshold = 2` the first sites escalate (or are listed) before
the eighth shows the outage, so every escalation, listing, relisting and
restart made in the 20 seconds before is rolled back, each entry restored
exactly as it was (its strategy and decay state included), and a log line
says how many hosts that was. It ends once 3 sites worked since it began, or 60 seconds
after the last failure that still met the rule. It is logged once as a
warning, and `fastdpi status` shows `outages` and `learning held` while
it lasts. A real block looks different (a few sites fail while the rest
of the page loads) and is never held; at worst, a burst of only blocked
sites with nothing else open delays learning by that minute.

**Decay.** One bad evening should not pin a host to an aggressive strategy
or the automatic list forever:

- after `decay-after` seconds without a failure since the level last
  changed, and `decay-successes` successes in that time, the level drops
  by one; the level it came from is remembered as proven;
- a failure below the proven level goes straight back to it, without
  waiting for `fail-threshold`, and doubles the next quiet period (up to 16
  times); a probe that holds for a full period clears the doubling;
- an auto-listed host leaves the list after `hostlist-expire` without
  failures, and for another such period one failure lists it again;
- entries not seen for `forget-after`, or left with nothing to remember,
  are deleted (a host that restarted is remembered at level 0 until a
  connection succeeds).

`0` turns a rule off. `fastdpi learned` shows the learned levels,
`fastdpi learned --forget HOST` or `--all` clears them, and
`fastdpi logs --kind escalated,deescalated,auto-listed,unlisted` shows
changes as they happen (see [troubleshooting.md](troubleshooting.md)).

`learned.json` keeps one section per profile, since levels index into that
profile's chains. Each level is stored with the strategy it stands for
(`"strategy": { "chain": "tls", "text": "..." }`). When the engine starts,
or a profile is reloaded or switched, a level whose strategy moved in its
chain (a reordered or edited profile) follows it, and one whose strategy
left the chain starts again at level 0; strategies are compared as
`fastdpi` writes them, so spacing does not matter. The level a decayed
host goes straight back to follows its own strategy
(`"proven_strategy"`) the same way, and is forgotten when that strategy
left the chain. Entries written before
fastdpi kept the strategy keep their bare level until a connection at that
level succeeds or the level changes. Hosts learned under a rule use the key
`host#rule`; files written before rules existed load unchanged. While the
profile has no such rule (removed, or renamed), its entries keep their
level and strategy, decay included, and are only deleted after
`forget-after`: when the rule comes back, the level follows the strategy
as above. Plain-HTTP
levels use the same keys behind `http:` (`http:example.com`,
`http:discord.com#discord`). Files written when TLS and HTTP shared one
level load it as the TLS level, unless HTTP set it last (its strategy names
the `http` chain): then it becomes the HTTP level. `fastdpi learned` shows
a Protocol column once plain HTTP has levels of its own. Each profile keeps
at most 4096 entries, so wildcard subdomains cannot grow the file (rewritten
every 30 seconds) without bound, and at most 64 of one site (registrable
domain: `a.example.co.uk`, `http:b.example.co.uk` and `example.co.uk#rule`
are all `example.co.uk`): a new host of a site that has 64 takes the place
of that site's least valuable entry, never another site's, so a page that
makes the browser hit thousands of subdomains of one site, even ones that
work, cannot push out the levels of your other sites. Beyond 4096, entries
that never had a success go first, fewest failures first, so a page that hits thousands of
failing subdomains cannot push out the levels your sites were learned at;
an entry that had a success goes only when no such entry is left. Within
each group, level-0 entries that are not auto-listed go first, longest
unseen first, then the others in the same order. A file saved as UTF-16 or with a byte order mark loads too; one that cannot be
used, or is larger than 16 MiB, is renamed to `learned.json.bad-<UTC time>`
and learning starts fresh
(see [troubleshooting.md](troubleshooting.md#auto-mode-and-learned-state)).
A full profile takes 1 to 4 MB of the file; a save that would write more than
16 MiB first drops the levels of the profiles used longest ago.

## `[anticheat]`

Kernel anti-cheats may flag any driver that touches network packets. While
a listed program runs, fastdpi stops intercepting.

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"pause"` | `"pause"` or `"off"` |
| `unload-driver` | `true` | also stop the WinDivert driver while paused |
| `processes` | built-in list | executable names that trigger the pause; `*` suffix allowed |
| `resume-delay` | `10` | seconds after the last listed program exits before resuming (0..=3600) |

The built-in list covers Easy Anti-Cheat (`EasyAntiCheat.exe`,
`EasyAntiCheat_EOS.exe`), BattlEye (`BEService.exe`, `BEService_x64.exe`),
EA Javelin (`EAAntiCheat.GameService.exe`), Riot Vanguard protected games
(`VALORANT-Win64-Shipping.exe`, `League of Legends.exe`), FACEIT
(`FACEIT.exe`), nProtect GameGuard, XIGNCODE3 and Tencent ACE. Setting
`processes` replaces the list; copy it from `fastdpi profile show default`
to extend it.

Any program can be started under any name, so the built-in list has two
kinds of entries, matched differently:

- **Anti-cheat services** (`EasyAntiCheat.exe`, `EasyAntiCheat_EOS.exe`,
  `BEService.exe`, `BEService_x64.exe`, `EAAntiCheat.GameService.exe`,
  `GameMon.des`, `GameMon64.des`, `xxd-0.xem`, `SGuard64.exe`) pause
  fastdpi only for a process a standard user could not have started: one
  that runs elevated or as a service account (SYSTEM, LocalService,
  NetworkService), or whose executable and every folder above it only
  SYSTEM, Administrators and TrustedInstaller can change (as under
  `%ProgramFiles%`). These services run as SYSTEM from `%ProgramFiles%`
  wherever the game itself is installed, so no real one is missed, while a
  renamed copy in Downloads or a Steam library is ignored, with a warning
  in the log.
- **Game executables** (`VALORANT-Win64-Shipping.exe`,
  `League of Legends.exe`, `FACEIT.exe`) match by name alone. A game client
  runs unelevated from a folder standard users can change (`C:\Riot Games`
  inherits Modify for Authenticated Users from `C:\`), and Riot Vanguard
  has no service that runs only while a game does. A false pause, which
  any program by such a name can cause, only stops the bypass for a while;
  a missed pause can get an account flagged.

Every entry you add that is not a built-in name, including `*` patterns,
matches by name alone too: only administrators can change profiles, so
adding it means accepting that any program by that name can pause
fastdpi.

## `[plugins]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `[]` | plugin names (`plugins\<name>.lua`), loaded in this order |
| `settings.<name>` | none | a table handed to the plugin's `on_load` |

```toml
[plugins]
enabled = ["app-bypass"]

[plugins.settings.app-bypass]
apps = ["steam.exe"]
```

Settings for a plugin that is not enabled produce a warning. See
[plugins.md](plugins.md) for the plugin API.

## `[advanced]`

| Key | Default | Range | Meaning |
|---|---|---|---|
| `workers` | `2` | 1..=16 | packet worker threads |
| `queue-length` | `8192` | 32..=16384 | WinDivert queue length (packets) |
| `queue-time` | `2000` | 100..=16000 ms | WinDivert queue time |
| `fallback-ttl` | `5` | 1..=255 | TTL of `ttl=auto` and `auto:...` fakes while the hop count to a server is unknown (no confirmed SYN-ACK from it or from an address in its /24 or /48, or an implausible TTL); the guess gets `badseq` as a backup. Voice servers are often in that case: raise it when the DPI is farther away (see [strategies.md](strategies.md#fake-options)) |
| `max-flows` | `65536` | 256..=4194304 | tracked connections (oldest evicted first) |
| `priority` | `0` | -30000..=30000 | WinDivert handle priority |
| `drop-passive-dpi` | `false` | | drop TCP resets and HTTP 302 redirects that passive DPI injects (IPv4 ID 0..=15, GoodbyeDPI `-p`); legitimate packets with such an ID are dropped too |

## Host lists and IP lists

List files are plain text, one entry per line. Empty lines and lines
starting with `#` or `;` are ignored, as is anything after whitespace and
`#`.

| Pattern | Matches |
|---|---|
| `example.com` | `example.com` and every subdomain |
| `.example.com` | the same |
| `*.example.com` | subdomains only |
| `=example.com` | exactly `example.com` |

Names are compared lowercase, without a trailing dot, with international
names in punycode. A pattern is a host name alone: no scheme, port, path
or other `*`.

A line of a list file that holds no valid pattern is skipped, so one bad
line in a large community list does not stop the engine, but not
silently: the engine logs a warning with the number of such lines and
the first few (`host list 'mine': 2 lines skipped: line 4: 'https://x.example/'
is not a host pattern: ...`), `fastdpi list show` counts them for each
list, and `fastdpi list cat NAME` prints the same warning. Inline
`domains` and `exclude` entries are checked strictly instead (see
[`[targets]`](#targets)).

IP list files (`ip-lists`) hold one address, CIDR block or range per line,
with the same comment rules. Files may be UTF-8 (with or without BOM) or
UTF-16 with BOM.

## Global settings: `config.toml`

| Key | Default | Meaning |
|---|---|---|
| `default-profile` | `"universal"` | profile for `on`, `run` and the service without `-p`, when `last-profile` does not apply (`fastdpi profile default NAME`) |
| `last-profile` | none | the profile the background engine ran last; written by fastdpi, see below |
| `hotkey` | none | global toggle hotkey such as `"ctrl+alt+f12"` (interactive engine only) |
| `log-level` | `"info"` | log filter, e.g. `"info"` or `"fastdpi_engine=debug"` |
| `log-to-file` | `true` | write rotating log files to `logs\` |
| `auto-update` | `true` | the background engine looks for a newer signed release once a day and installs it at the next start (see [Updates](security.md#updates)) |

Which profile starts when none is named (`fastdpi on`, `fastdpi run`, a
service installed without `-p`):

1. `last-profile`, when it is set and the profile still exists and loads;
2. otherwise `default-profile`.

The background engine (the daemon `fastdpi on` starts, and the service)
writes `last-profile` when it starts and whenever it switches profiles
(`fastdpi on -p NAME`, `fastdpi use NAME`, `fastdpi auto --apply`), so
after a reboot or `fastdpi stop` the next `fastdpi on` resumes where it
was. It is only kept while it differs from `default-profile`. Only that line
of the file changes; comments and other keys stay. When the file cannot be
written (or does not parse) the engine logs a warning and runs on.

- `fastdpi profile default NAME` sets `default-profile` and removes
  `last-profile`: the explicit choice wins, until the engine is switched to
  another profile again.
- `fastdpi profile delete NAME` of the remembered profile removes
  `last-profile`; a remembered profile that no longer loads is passed over
  with a warning (`profile list`, `doctor` and the engine log say so).
- `fastdpi run` in the foreground and `run --profile-file FILE` never change
  it: a profile file is not resumed by name.
- A service installed with `-p NAME` always starts `NAME`.

`fastdpi status` (when the engine is not running) and `fastdpi profile
list` say which profile `fastdpi on` would start. A `config.toml` written
before `universal` became the default and that names `default-profile`
keeps its choice.
