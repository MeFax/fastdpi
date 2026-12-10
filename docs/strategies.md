# Strategy reference

A strategy tells fastdpi how to send the first packet of a connection (a TLS
ClientHello, a plain HTTP request, a QUIC Initial, a voice handshake) so
that a DPI box cannot read the name in it while the real server still
receives the bytes the application sent (for plain HTTP, `hostcase`,
`hostmixcase` and `hostspace` are the exception: they edit the real
request). It is a short line of text:

```text
fake(fooling=badseq) disorder(1, midsld)
```

Strategies appear in profiles (`tls.strategy`, `tls.fallback`,
`http.strategy`, `http.fallback`, `quic.strategy`, `voice.strategy`, and
the `tls`, `http` and `quic` keys inside `[[rules]]`, see
[profiles.md](profiles.md)), in
`fastdpi run --strategy "..."`, in the answers of [plugins](plugins.md), and
in the candidate lists `fastdpi auto` tries.

- [Syntax](#syntax)
- [What happens to a packet](#what-happens-to-a-packet)
- [Actions](#actions)
- [Positions and markers](#positions-and-markers)
- [Fake options](#fake-options)
- [Fooling methods and when a fake is sent](#fooling-methods-and-when-a-fake-is-sent)
- [Fake payloads](#fake-payloads)
- [Per protocol](#per-protocol)
- [Examples](#examples)
- [Coming from GoodbyeDPI or zapret](#coming-from-goodbyedpi-or-zapret)
- [Trying a strategy](#trying-a-strategy)

## Syntax

A strategy is a whitespace-separated list of actions. An action is a name,
optionally followed by a parenthesised, comma-separated argument list.
Arguments are positions (`2`, `sni+1`, `midsld`) or `key=value` options.
Names, markers and option keys are case-insensitive.

```text
fake(ttl=auto) disorder(2)
fake(fooling=badseq|badsum, repeat=2) split(1, midsni)
fakedsplit(midsni, fooling=md5sig)
hostcase hostmixcase split(host+1)
drop
```

Structural rules, checked when a profile is loaded:

| Rule | Error |
|---|---|
| At most one of `split`, `disorder`, `fakedsplit`, `fakeddisorder` | `only one of split, disorder, fakedsplit and fakeddisorder is allowed` |
| Segmentation actions need at least one position | `'split' needs at least one position` |
| `drop` and `pass` stand alone | `'drop' must be the only action` |
| At most one `ipfrag`, with exactly one position | `only one ipfrag is allowed` |
| At most one `seqovl`, only together with `split` | `seqovl needs a split action (...)` |
| At most one `cutoff`, with exactly one limit of at least 2 | `only one cutoff is allowed`, `cutoff d1 never applies: ...` |
| A fake needs a fooling method; `repeat` is 1..=20 | `fake needs at least one fooling method` |
| At most 32 fake packets and 64 packets in all per planned packet: every `fake`'s `repeat`, a faked split's `repeat` once per segment (positions + 1), the real segments and an `ipfrag`'s extra fragment, as if every position fell inside the payload | `the strategy sends up to 33 fake packets per packet; at most 32 are allowed` |

Errors point at a column (`invalid strategy at column 6: ...`) and, inside a
profile, at the field (`rules[1].tls.fallback[0]: ...`). An empty strategy
does nothing, like `pass`.

fastdpi prints strategies in a canonical form: options that equal their
default are left out and lists are sorted, so `fake(ttl=auto) disorder(2)`
appears as `fake disorder(2)` in logs and `fastdpi learned`.

## What happens to a packet

For each first-flight packet a strategy applies to, the planner works in
this order:

1. Past the strategy's `cutoff` the packet goes out unchanged. `drop`
   drops the packet; `pass` (or an empty strategy) leaves it alone.
2. HTTP only: `hostcase`, `hostmixcase` and `hostspace` edit the request,
   in the order written. They never change its length.
3. Every `fake` action sends its fake packets, in order, before any real
   data.
4. The real data goes out, cut by the segmentation action (TCP only), with a
   fake segment in front of each real one for `fakedsplit` and
   `fakeddisorder`, and with the `seqovl` decoy on the first segment.
5. `ipfrag` splits the real segment that holds its position into two IP
   fragments.
6. If the result is the original packet, it is passed unchanged.

A hello that rides on a SYN (TCP Fast Open) goes out unchanged, whatever
the strategy: cut up, every piece would be a SYN of its own, and a fake
would be another connection attempt. If the server does not take the
data with the SYN, the client sends it again after the handshake, and
that copy is desynced like any other hello.

Real packets keep their TTL and valid checksums, and the TCP stream keeps
its length. Its bytes reach the server unchanged, except for what step 2
edits: with `hostcase`, `hostmixcase` or `hostspace` the server receives
the edited HTTP request, not the one the application sent (the built-in
HTTP chains of every profile but `minimal` use them, see
[profiles.md](profiles.md)). TLS hellos, QUIC Initials and voice packets
are never edited. Apart from that, only fakes (which the server discards)
and the `seqovl` decoy bytes (which lie before the server's receive window)
carry anything else.

Post-quantum ClientHellos from current browsers (about 2 KB) and some HTTP
request heads span several TCP segments. fastdpi holds the first segment
until the rest arrives, plans the strategy on the whole hello (positions
count from its first byte) and then cuts the plan so that no real segment
crosses a boundary of the original segments and nothing is longer than the
largest original packet. A hello that came in one packet is cut the same
way when its plan outgrows it (the 20-byte option of `md5sig`, a longer
name in the fake, the `seqovl` decoy): nothing goes out longer than that
packet, or than 1280 bytes when that is more, so a small hello keeps the
shape of its plan. A first segment too short to show a whole record header
(1 to 5 bytes of a handshake record, possibly behind a ChangeCipherSpec)
is held the same way, so a hello sent in tiny segments is desynced too; if
the next bytes show it is not a hello, it goes out unchanged.

A ClientHello can come behind a ChangeCipherSpec record in the same
segment: a TLS 1.3 client in middlebox compatibility mode sends one right
before its second hello, the answer to a HelloRetryRequest, and often in
one piece with it. Such a hello is desynced too. The record (up to four of
them) goes out first, unchanged, in a segment of its own, and the strategy
is planned on the hello alone: positions count from the hello's first
byte, not from the segment's, and fakes stand in for the hello at its own
sequence number. A hello cut over several segments behind its record is
held and put together the same way. A connection gets one such second
hello, and only when its first segment carries the hello's whole 6-byte
header: unlike a first hello, a few bytes that might start one are not
held, so no connection can keep itself held by sending them again after
every timeout.

## Actions

| Action | Arguments | Effect |
|---|---|---|
| `split(p, ...)` | positions | TCP segments cut at the positions, sent in order |
| `disorder(p, ...)` | positions | the same segments, sent last to first |
| `fakedsplit(p, ..., opts)` | positions, fake options | each real segment preceded by a fake segment of the same size and sequence number |
| `fakeddisorder(p, ..., opts)` | positions, fake options | as `fakedsplit`, real segments last to first |
| `fake(opts)` | fake options only | fake packets sent before the real data |
| `ipfrag(p)` | one position | IP fragmentation of the real segment that holds `p` |
| `seqovl(n)` | byte count 1..=1000 | with `split`: the first segment starts `n` bytes early |
| `hostcase` | none | HTTP: `Host:` becomes `host:` |
| `hostmixcase` | none | HTTP: the Host value's letters alternate case (`eXaMpLe.CoM`) |
| `hostspace` | none | HTTP: the space after `Host:` moves behind the value (`Host:a.com `) |
| `cutoff(dN)`, `cutoff(sN)` | one limit | TCP: apply the strategy only near the start of a connection |
| `drop` | none | the packet is dropped |
| `pass` | none | nothing is done |

**`split` and `disorder`** cut the payload at every position that resolves
(see below). Several positions give several cuts, like zapret's
`multisplit` and `multidisorder`. `disorder` sends the segments in reverse:
many DPI boxes only look at the first segment they see, and the server's
TCP stack puts the pieces back in order.

**`fakedsplit` and `fakeddisorder`** shadow every real segment with a fooled
fake segment carrying the same byte range of the fake payload (zero-padded
when the fake is shorter). A DPI that reassembles the stream gets two
versions of every byte. They take the same options as `fake`. When no
position resolves there is a single segment and no fake is sent with it.

**`fake`** sends `repeat` copies of a fooled fake packet. For TCP the fake
carries the real packet's sequence number (unless `badseq` moves it), so
for a DPI box it competes with the real data; for UDP it is a separate
datagram with the same ports. Several `fake` actions are allowed and run in
order.

**`ipfrag(p)`** fragments the real segment that holds position `p` (the
first one when there is no segmentation), measured from that segment's
start; the `seqovl` decoy in front of the first segment does not count, so
the cut lands `p` bytes into its real data. The fragment boundary counts the transport header and is rounded
down to a multiple of 8 bytes; each fragment keeps at least 8 bytes, or the
segment is sent whole. IPv4 and IPv6 are supported. Some networks drop IP
fragments outright, so `ipfrag` strategies come last in the tuner.

**`seqovl(n)`** (zapret's `split-seqovl`) makes the first segment of a
`split` start `n` bytes before the real data. Those `n` bytes are the start
of an automatic fake (a hello for `www.google.com`, or a request for it in
plain HTTP) and lie before the server's receive window, so the server trims them while a DPI reading the segment sees the
decoy first. It needs `split`: with `disorder` servers differ in which copy
of overlapping out-of-order data they keep. A popular value is `681`. Only
a flight at the connection's first byte gets the decoy: in front of a later
one (a second ClientHello after a HelloRetryRequest, a request on a
kept-alive connection) it would cover bytes the server may not have yet,
and the server would keep it as data if their segment were lost. Later
flights are split without it.

**HTTP edits** keep the request valid for real servers (header names are
case-insensitive and optional whitespace may sit on either side of a value)
but break naive DPI matching. They run only for plain HTTP, never for TLS.

**`cutoff(dN)` and `cutoff(sN)`** (zapret's `--dpi-desync-cutoff`) limit a
strategy to the start of a TCP connection. The engine plans a connection's
first flight again when the client sends it again (a retransmission), and
plans every new request on a kept-alive HTTP connection; past the cutoff
those go out unchanged. Both count from 1 and mean "less than N", as in
zapret:

- `cutoff(dN)`, or just `cutoff(N)`: flights that start with one of the
  first N-1 data packets the client sent on the connection. `cutoff(d2)`
  touches only the first flight; a resent hello is a new data packet and
  goes out unchanged.
- `cutoff(sN)`: flights that start before byte N of the client's stream,
  its first byte being 1. A resent first flight starts at byte 1 again and
  is desynced again; requests that start at byte N or later are not.

N must be at least 2. zapret's `n` (every packet) is refused: the engine
does not see the client's packets that carry no data. One `cutoff` is
allowed per strategy, anywhere in it; a strategy that is only a `cutoff`
does nothing, like `pass`. UDP packets (QUIC, voice) have no position in a
connection, so `cutoff` does not limit them.

## Positions and markers

A position is an absolute offset or a marker, optionally followed by `+N`
or `-N`.

| Position | TLS ClientHello | HTTP request |
|---|---|---|
| `N` | byte `N` of the hello record | byte `N` of the request |
| `-N` | `N` bytes before the end | same |
| `sni`, `host` | first byte of the server name | first byte of the Host value |
| `midsni`, `midhost` | middle of the server name (`start + len/2`) | middle of the Host value |
| `endsni`, `endhost` | byte after the server name | byte after the Host value (with `:port`) |
| `sniext` | start of the server_name extension (its type field; zapret's `sniext` is the start of its data, 4 bytes later) | start of the `Host:` line |
| `method` | not resolved | 0, the start of the request |
| `sld` | start of the second-level domain in the server name | same, in the Host value |
| `midsld` | middle of the second-level domain | same |
| `endsld` | byte after the second-level domain | same |

`host*` and `sni*` are aliases: for TLS they mean the server name, for HTTP
the Host header value.

**Second-level domain.** `sld`, `midsld` and `endsld` mark the label in
front of the public suffix, the part that names the site:

| Host | Second-level domain |
|---|---|
| `www.youtube.com` | `youtube` |
| `gateway.discord.gg` | `discord` |
| `api.example.com.tr` | `example` |
| `www.bbc.co.uk` | `bbc` |
| `com.tr` | `com` |
| `localhost`, `192.0.2.1`, `[2001:db8::1]` | none: the marker is not resolved |

The suffix is the last label, or the last two for a built-in set of common
two-label suffixes (`com.tr`, `net.tr`, `org.tr`, `gov.tr`, `co.uk`,
`org.uk`, `com.br`, `com.au`, `co.jp`, `co.kr`, `com.cn`, `co.in`, ...). It
is a compact heuristic, not the full Public Suffix List. Splitting inside
the second-level domain (`disorder(1, midsld)`) keeps any single segment
from carrying the registered name whole, which defeats DPI that matches on
it.

**Resolution rules.** Positions are resolved against each packet:

- A marker that does not apply (no server name, `method` in TLS, a QUIC or
  voice packet) is ignored, as is a position outside the payload.
- Cuts at 0 or at the end are dropped, duplicates merged, the rest sorted.
  If no cut is left, the segmentation action sends the payload whole.
- `+N` and `-N` move the marker: `sni+1` cuts after the first letter of
  the name, `endsld-1` before the last letter of the second-level domain.
  They count bytes of the hello: in a ClientHello spread over several TLS
  records they step over the record headers, so no cut lands inside one.
- `tlsrec=` positions (below) are resolved against the fake, not the real
  packet.

## Fake options

`fake`, `fakedsplit` and `fakeddisorder` take these options. `fake` with no
options means `fake(ttl=auto, fooling=ttl, repeat=1, payload=auto)`.

| Option | Values | Default | Meaning |
|---|---|---|---|
| `ttl` | `auto`, `auto:<delta>:<min>:<max>`, `1`..`255` | `auto` when `fooling` has `ttl` | TTL (hop limit) of the fakes |
| `fooling` | `ttl`, `badsum`, `badseq`, `md5sig`, `datanoack`, `ts`, joined with `\|` | `ttl` | how the server is made to reject the fake |
| `repeat` | `1`..`20` | `1` | copies of each fake |
| `payload` | `auto`, `random`, `zero`, `sni:<host>`, `hex:<bytes>` | `auto` | content of the fake |
| `tlsmod` | `rnd`, `rndsni`, `dupsid`, `padencap`, joined with `\|` | none | changes to fake TLS hellos |
| `tlsrec` | a position | none | split the fake TLS hello into two records there |

**`ttl`**. The automatic forms start from the hop count to the server:

| Value | TTL of the fake |
|---|---|
| `auto` | GoodbyeDPI's `--auto-ttl 1-4-10`: the hop count minus a margin that grows with the distance (1 hop at 3 hops, 2 at 4 to 6, 3 at 7, 4 from 8 on), at most 10; no TTL is trusted for a server closer than 3 hops |
| `auto:<delta>:<min>:<max>` | the hop count plus `delta` (-128..=127), clamped to `min..=max` (1..=255) |
| `1`..`255` | this TTL, used as is |

The hop count comes from the TTL of the server's SYN-ACK: the initial TTL
is taken to be 64 or 128, whichever is the smaller one not below the
observed value, and, as in GoodbyeDPI, only distances up to 29 hops are
trusted. Any other TTL (one that starts from 255, say) leaves the distance
unknown. The engine holds each SYN-ACK from a TLS or HTTP port until it has
read its TTL, so the client cannot send its hello before the distance is
known; that costs one diverted packet per connection. The TTL counts only
once the client's hello answers that SYN-ACK (its sequence and
acknowledgment numbers match it), which is checked right before the hello
is planned: a SYN-ACK forged in the server's name, which would otherwise
set the TTL of every fake to that server, is ignored.

While the distance to an address is unknown, the automatic forms are
computed from the distance of its neighbours instead: the address in the
same /24 (IPv4) or /48 (IPv6) whose SYN-ACK was confirmed last. Only when
no neighbour is known either do they use `advanced.fallback-ttl` (default
5). Either way the TTL is a guess, so TCP fakes get `badseq` as a backup
(see [the safety rule](#fooling-methods-and-when-a-fake-is-sent)).

Distances come from TCP connections to TLS and HTTP ports, so **voice**
and QUIC servers, which are reached over UDP, have one only when the
client also opened such a connection to the same address or a neighbour
(a voice gateway next to its media servers, say). Otherwise their fakes
go out with `fallback-ttl`, which stops short of a DPI farther away than
that: about 8 hops out on some Turkish ISPs. A UDP fake that reaches the
server is harmless (it is discarded there), so in that case raise
`advanced.fallback-ttl`, or give `voice.strategy` a fixed TTL past the
DPI, such as `fake(repeat=6, ttl=12)`.
Setting `ttl=` implies `ttl` fooling; `fooling=ttl` without `ttl=` means
`ttl=auto`.

The distance is measured on the way back, and routes are often
asymmetric: a fake can still reach a server whose way there is shorter.
The margin of `auto` covers that. In a field test on a Turkish ISP, fakes
one hop short of the measured distance (`auto:-1:3:20`, zapret's default)
reached Roblox's servers, while `auto` reached neither them nor fell short
of the DPI, which sat about 8 hops out: fixed TTLs of 3 to 7 expired before
it. When a fake reaches the server anyway, the engine notices and adjusts
(see [Session IDs](#session-ids)).

**`payload`**. See [Fake payloads](#fake-payloads). `sni:<host>` keeps the
automatic fake but names `<host>`; `hex:` takes up to 1400 bytes.

**`tlsmod`** (zapret's `--dpi-desync-fake-tls-mod`):

| Mod | Effect on the fake hello |
|---|---|
| `rnd` | fresh random and session ID on every fake, so fakes differ between connections |
| `rndsni` | the server name replaced by random letters of the same length and dot positions |
| `dupsid` | the real hello's session ID copied into the fake, for DPI that ties the two together by it; turns off the check below |
| `padencap` | the padding extension lengthened to cover the real hello that follows at the same sequence number, so a reassembling DPI reads the real hello as padding (only when padding is the last extension) |

**`tlsrec=<pos>`** splits the fake hello into two TLS records at `pos`
(`tlsrec=sni`, `tlsrec=midsld`), resolved against the fake itself.

### Session IDs

Every fake TLS hello gets a fresh session ID of the same length as the
real hello's, unless `tlsmod=dupsid` copies the real one. A TLS 1.3 server
echoes the session ID of the hello it answers, so a ServerHello that
echoes a fake's ID shows that the fake reached the server and was taken
for the real hello. Then:

- the connection is reported as a failure, `fake reached the server`
  (with `(ttl N)` when the fake was *TTL-limited*: sent with a TTL that
  the measured hop count says expires before the server);
- if the fake was TTL-limited, with or without other fooling, the engine
  lowers its hop estimate for that address below that TTL for an hour
  (routes change; a fake that gets through again renews it), so later
  automatic TTLs to it are smaller. That is a measuring error, not a
  failing strategy, so auto mode does not escalate the host for it. This
  includes `fake(ttl=auto, fooling=md5sig)`: a Windows server accepts the
  MD5 option, so the fake reaches it only when its TTL got too far, and
  escalating would move the host off a level that works once the TTL is
  right (in Turkey, onto fakes the DPI ignores). Below 3 hops no TTL is trusted, so the
  fakes are no longer TTL-limited (they carry `badseq`, or only their
  other fooling);
- a fake that was not TTL-limited (no `ttl`, a hop count that is only a
  guess, or a server too close) and still got through counts towards
  escalation like any other failure;
- `fastdpi status` counts it in the `fakes` row as `reached the server`.

The check works only for fakes whose session ID the real hello does not
have. It is off with `dupsid`, when the real hello has an empty session
ID, for `payload=random` and `payload=zero`, and against TLS 1.2 servers,
which answer with a session ID of their own. A TLS 1.2 server that took a
fake for the hello shows it another way: the real hello's extra bytes, or
the client's Finished, which does not match the hello the server saw, make
it give up on the handshake with a plaintext alert. Auto mode counts that
alert as a failure (`handshake alert from the server`), even when every
fake of the connection was TTL-limited: servers send such alerts for
reasons of their own too (`unrecognized_name`, `handshake_failure`), and
the hop estimate, which every site on the address shares, is lowered only
on the proof of an echoed session ID. A server that
just hangs up on the client's Finished fails as `closed after N bytes
without an answer`; one that closes after answering counts neither way.

## Fooling methods and when a fake is sent

| Method | What it does to the fake | Why the server drops it | UDP |
|---|---|---|---|
| `ttl` | low TTL / hop limit | it expires on the way, after the DPI and before the server | yes |
| `badsum` | broken TCP/UDP checksum | the server's stack discards bad checksums | yes |
| `badseq` | sequence number 10000 behind, acknowledgment 66000 behind | it lies outside the receive window | ignored |
| `md5sig` | adds a TCP MD5 signature option (RFC 2385) | the server has no key for it; Linux and BSD stacks, which serve nearly all sites and CDNs, drop such segments, but Windows does not implement RFC 2385 and accepts them | ignored |
| `datanoack` | clears the ACK flag | an established connection drops segments without ACK | ignored |
| `ts` | TCP timestamp moved 600000 back | PAWS (RFC 7323) drops old timestamps; only when the connection uses timestamps, which Windows does not by default | ignored |

**The safety rule.** A TCP fake that reaches the server and is accepted
would corrupt the stream, so fastdpi sends a TCP fake only when the server
is expected to reject it. The gap is `md5sig` against a server on
Windows, which takes the fake as data. The engine guesses the server's
system from its SYN-ACK: a TTL of 65..=128 (initial 128) is Windows, 64
or less Linux, BSD or a CDN front end, above 128 unknown. A fake that
only `md5sig` protects (no `ttl`, `badseq`, `badsum` or `datanoack`)
goes only to an address whose last confirmed SYN-ACK says Linux or BSD
(TTL 64 or less). For any other address (Windows, a stack that starts
at 255 and may front a Windows server, or no confirmed SYN-ACK, as after
the hop table overflowed) the levels whose strategy has such a fake are
skipped: the host gets the next level up without one, else the nearest
one below, else the connection passes untouched. The engine holds a
SYN-ACK until the client's hello confirms it, and the hello is decided
after that, so the first connection to a Linux front end already
qualifies. The skip is no failure and changes no learned level; a
failure on the level skipped to moves the host on from there. A server
behind a Linux front end that passes segments on rather than ending TCP
there can still take such a fake: for TLS 1.3 the [session ID
check](#session-ids) reports it as `fake reached the server`, for TLS
1.2 the server's alert does, and auto mode moves the host on. A strategy
forced with `fastdpi run --strategy` skips none of this (see [Trying a
strategy](#trying-a-strategy)). The rule:

- A `ttl` fake is *safe* when the hop count is known and the fake's TTL is
  not larger than the hop count. A packet with TTL `t` crosses `t - 1`
  routers, so it reaches a server `hops` routers away exactly when
  `t > hops`. `ttl=auto` trusts no TTL for a server closer than 3 hops,
  the other forms none for a server one hop away or closer.
- When the hop count is unknown, the TTL is a guess; when the server is too
  close or the TTL would reach it, no TTL is trusted. In both cases the
  fake gets `badseq` as a backup, unless another rejecting method
  (`badsum`, `datanoack`, `ts`) already applies. `md5sig` is no backup
  here, since a Windows server takes the fake anyway:
  `fake(ttl=auto, fooling=md5sig)` to a server 2 hops away goes out with
  the real TTL, the MD5 option and `badseq`, and is not sent at all when
  it is too long for `badseq`.
- `badseq` is applied only when the whole fake, moved 10000 bytes back,
  still ends before the packet's first byte: a fake for a segment that
  starts `s` bytes into the packet must be at most `10000 - s` bytes long.
  A longer one (a fake behind a cut deep inside a large TSO packet, or a
  long fake of its own) would lay its tail over real bytes the server has
  not received yet, and the server would keep the fake's bytes in their
  place. `md5sig` is applied only when the TCP header has room for the
  option; `ts` only when the packet carries a timestamp.
- If no method applied and the TTL is not safe, the fake is not sent at all.

UDP fakes are always sent: datagrams are independent, a QUIC fake has its
own connection ID, and a fake that reaches the server is discarded there.
`badsum` and `ttl` apply to UDP; the TCP-only methods are ignored.

## Fake payloads

| `payload=` | TLS | HTTP | QUIC | Other UDP |
|---|---|---|---|---|
| `auto` | the real hello with the server name swapped for `www.google.com`, so its fingerprint matches; a generated hello of the same length when the real one is incomplete | `GET /` for `www.google.com` | a decryptable Initial carrying a hello for `www.google.com`, same version and size, own connection ID | zeros |
| `sni:<host>` | as `auto`, naming `<host>` | as `auto`, for `<host>` | as `auto`, naming `<host>` | zeros |
| `random` | random bytes of the real payload's length | same | same | same |
| `zero` | zero bytes of the real payload's length | same | same | same |
| `hex:<bytes>` | exactly these bytes (at most 1400) | same | same | same |

`tlsmod` and `tlsrec` apply to TLS fakes. A fake that cannot be built is
skipped.

## Per protocol

| Where | Packet | What applies |
|---|---|---|
| `tls`, `rules[].tls` | TCP, first ClientHello of a connection | everything |
| `http`, `rules[].http` | TCP, an HTTP request head | everything; `hostcase`, `hostmixcase`, `hostspace` only here |
| `quic.strategy`, `rules[].quic.strategy` | UDP, QUIC Initial (`action = "desync"`) | `fake`, `ipfrag`, `drop`, `pass`; segmentation, `seqovl` and `cutoff` are ignored |
| `voice.strategy` | UDP, Discord IP discovery or STUN | as for QUIC; fakes carry zeros unless `payload=` says otherwise |

A QUIC ClientHello too large for one Initial (Chrome's and Edge's
post-quantum hellos) comes in several Initials with the same connection
ID. They are held and decided on together, once the server name (or the
end of the hello) is in: the strategy runs on the first of them, the
others follow unchanged. Initials can arrive in any order; one that
carries only a later piece of the hello waits for the start too, so the
decision always sees the name. A group still incomplete after 150 ms goes
out unchanged.

## Examples

```text
split(1)                                   cut after the first byte; no fakes at all
disorder(1, midsld)                        three segments, sent last to first, one cut inside the site name
fake(ttl=auto) disorder(2)                 low-TTL fake hello, then the real one split at byte 2, reversed
fake(ttl=auto:-1:3:20) disorder(2)         the same, one hop short of the server (zapret's autottl)
fake(fooling=badseq|badsum) disorder(2)    fakes that every server rejects, regardless of the path
fake(fooling=badseq, repeat=3) disorder(1, midsni)
                                           three fakes, then the real hello in three reversed pieces
fakeddisorder(sni+1, fooling=badseq)       every real segment shadowed by a fake one
fakedsplit(midsld, fooling=badseq)         the same, in order, cut inside the site name
split(1) seqovl(681)                       first segment starts 681 bytes early with decoy bytes
fake(fooling=badseq, tlsmod=rnd|dupsid) split(1)
                                           a fresh fake per connection that shares the real session ID
fake(fooling=badseq) disorder(1, midsld) cutoff(d2)
                                           only the first flight; a resent hello goes out unchanged
fake(fooling=badseq, tlsrec=sni) disorder(1)
                                           the fake hello split into two TLS records at the name
fake(repeat=3) split(1) ipfrag(sni)        fakes, a split, and the name cut by IP fragmentation
hostcase split(host+1)                     HTTP: "host:" header and a cut after the first letter of the name
hostmixcase hostspace fake disorder(2, midhost)
                                           HTTP: every trick at once
fake(repeat=6)                             QUIC: six decoy Initials before the real one
drop                                       QUIC: block it, browsers fall back to TLS over TCP
```

## Coming from GoodbyeDPI or zapret

Rough equivalents; the built-in profiles use the first group.

| Elsewhere | fastdpi |
|---|---|
| GoodbyeDPI `-5` (auto-TTL fake, split, reverse) | `fake(ttl=auto) disorder(2)` |
| GoodbyeDPI `--auto-ttl` (default `1-4-10`) | `ttl=auto` |
| GoodbyeDPI `-6` (wrong-seq fake) | `fake(fooling=badseq) disorder(2)` |
| GoodbyeDPI `-7` (wrong-checksum fake) | `fake(fooling=badsum) disorder(2)` |
| GoodbyeDPI `-9` (both) | `fake(fooling=badseq\|badsum) disorder(2)` |
| GoodbyeDPI `-f 2` (HTTP fragment) | `split(2)` in `http` |
| zapret `--dpi-desync=multisplit --dpi-desync-split-pos=1,midsld` | `split(1, midsld)` |
| zapret `--dpi-desync=fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-fooling=badseq` | `fake(fooling=badseq) disorder(1, midsld)` |
| zapret `--dpi-desync=fakeddisorder --dpi-desync-split-pos=midsld` | `fakeddisorder(midsld)` |
| zapret `--dpi-desync-split-seqovl=681` | `seqovl(681)` with `split` |
| zapret `--dpi-desync-repeats=6` | `repeat=6` |
| zapret `--dpi-desync-autottl` / `--dpi-desync-ttl=5` | `ttl=auto:-1:3:20` / `ttl=5` |
| zapret `--dpi-desync-fake-tls-mod=rnd,dupsid` | `tlsmod=rnd\|dupsid` |
| zapret `--dpi-desync-cutoff=d3` / `=s1000` | `cutoff(d3)` / `cutoff(s1000)` (`n` is not supported) |
| zapret `--dpi-desync=ipfrag2` | `ipfrag(...)` |
| zapret `--new` profiles | `[[rules]]` in a profile, see [profiles.md](profiles.md#rules) |

fastdpi sends a TCP fake only where the [safety
rule](#fooling-methods-and-when-a-fake-is-sent) expects the server to drop
it, so a TTL-only fake may go out with `badseq` added or be left out, and
an MD5-only fake is left out for a server not known to run Linux or BSD,
where zapret would send them as written.

## Trying a strategy

- `fastdpi profile validate NAME` parses every strategy of a profile and
  names the field of the first error.
- `fastdpi run --strategy "fake(fooling=badseq) disorder(1, midsld)"` runs
  the engine in the foreground with this strategy forced on every in-scope
  TLS and HTTP connection, regardless of targets and learning, and with QUIC
  Initials the profile intercepts dropped so browsers stay on TCP (with a
  profile that passes QUIC, such as `minimal`, QUIC is left alone). The
  strategy is forced on every server, without the check auto mode makes
  for fakes that only `md5sig` protects: such a fake breaks connections to
  Windows servers, which take it as data, and `run` warns when the
  strategy has one.
- `fastdpi auto SITE` tries curated candidates (plain cuts first, then
  fakes every server rejects, then TTL fakes, led by `universal`'s first
  level `fake(ttl=auto, fooling=md5sig) split(1)` and GoodbyeDPI `-5`'s
  `fake(ttl=auto) disorder(2)`, then MD5-only fakes, faked splits and IP
  fragmentation; MD5-only fakes are skipped when the site's server
  looks like Windows, and like auto mode the tuner sends them only to
  servers whose SYN-ACK says Unix, so a Windows control site is probed
  untouched) and saves the first one that works as a profile (with
  `--full` it tries them all and saves the fastest), see
  [troubleshooting.md](troubleshooting.md).
