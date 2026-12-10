# Using fastdpi in Turkey

Sites are blocked in Turkey under law 5651, by court orders and by
decisions of the Information and Communication Technologies Authority
(BTK), which the ISPs carry out on their own networks. Discord, Roblox
and Wattpad have been blocked since 2024, alongside long-standing blocks
such as Ekşi Sözlük. fastdpi's built-in `turkey` profile was tuned on a
Türk Telekom line and is expected to suit other ISPs that use the same
kind of DPI; no other ISP was measured (see
[field-tests.md](field-tests.md)).

```text
fastdpi check discord.com      see how the site is blocked on your line (no admin needed)
fastdpi on -p turkey           start the engine with the turkey profile
fastdpi logs                   watch what it does
```

## How the blocking works

Turkish ISPs combine several techniques, and a blocked site is usually
caught by more than one. What follows was seen on Türk Telekom:

| Technique | What you see | What fastdpi does |
|---|---|---|
| **DNS** | the ISP's resolver answers with a block page address (Türk Telekom's is `195.175.254.2`), and queries sent to other resolvers on port 53 are intercepted too, so switching to `8.8.8.8` is not enough | `[dns] mode = "redirect"` sends plain DNS to a resolver on a non-standard port (`77.88.8.8:1253`), which the interception does not see |
| **SNI filtering** | the TLS connection is reset or silently stalls right after the browser sends the ClientHello naming the site | TLS strategies hide the name from the DPI box: fakes, split and reordered segments |
| **HTTP filtering** | plain `http://` requests are redirected to a warning page (`.../guvenli_internet_uyari`) or a BTK notice ("5651 sayılı ...") | HTTP strategies: Host header tricks and splits |
| **IP blocking and throttling** | the address itself is unreachable, or a service is slowed down during events | nothing: a VPN or proxy is needed |

DNS comes first: with a hijacked answer the browser connects to the block
page server, never to the real one, so no strategy can help and auto mode
never sees a DPI failure to react to. That is why the `turkey` profile
redirects every DNS query, not only those for listed sites. Queries the
public resolver cannot answer stay with your router or VPN: local names
(`.local`, `.lan`, `.home.arpa`, single labels such as `nas`), reverse
lookups of private addresses, queries sent through a VPN adapter, and
queries to a DNS server at a private address other than your router (see
[profiles.md](profiles.md#dns)).

`fastdpi check SITE` tells these cases apart: it compares the system DNS
answer with DNS-over-HTTPS, then tries TLS (and, with `--http`, plain
HTTP) to the real address and names the kind of blocking it found (see
[troubleshooting.md](troubleshooting.md)).

## The `turkey` profile

`fastdpi profile show turkey` prints it in full. It extends `default` and
changes:

| Section | Setting | Why |
|---|---|---|
| `[targets]` | `lists = ["tr-blocked", "discord", "roblox"]` | `tr-blocked` holds Ekşi Sözlük, WikiLeaks, the Tor Project site, Grindr, Pastebin, ProtonVPN, NordVPN, Discord, Roblox and Wattpad |
| `[tls]` | for sites the automatic host list picks up: `fake(ttl=auto, fooling=md5sig) split(1)` first, then GoodbyeDPI `-5`, then MD5-signed fakes with different cuts, and GoodbyeDPI `-9` and a sequence overlap last | an MD5-signed fake alone breaks Windows servers that are not blocked (see below), and a slow one that timed out twice gets listed too: these sites get a fake that also has a low TTL first, and the MD5-only fake only after two levels failed; fakes the Turkish DPI ignored (`badseq`, `badsum`) only come at the end, for lines where the DPI differs |
| `[http]` | `split(2)` (GoodbyeDPI `-f 2`), then Host tricks | |
| `[dns]` | `redirect` to `77.88.8.8:1253` and `[2a02:6b8::feed:ff]:1253` (the IPv6 one only while this machine can reach it), `only-targets = false`; local names, private reverse lookups, queries through a VPN adapter and queries to private DNS servers other than the router are left alone | see above |
| `[[rules]]` | `discord`, `roblox` and `tr-blocked` with chains of their own; `tr-blocked` starts with `fake(fooling=md5sig) split(1)` | the MD5-signed fake got through every time in the field tests (see below) |

Inherited from `default`: every program is in scope, QUIC to targeted
sites is blocked (browsers fall back to TCP, where the TLS strategies
apply), auto mode and the automatic host list are on, and the anti-cheat
pause is active.

**Rules for the listed sites.** The listed sites get their own TLS
chains through [`[[rules]]`](profiles.md#rules), checked in this order.
Discord and Roblox each start with what worked for them in the field
tests and try the other kind next, then MD5-signed fakes with a cut inside
the registered name (`midsld`, see [strategies.md](strategies.md)), and
GoodbyeDPI `-9` last. The rest of `tr-blocked` (Wattpad, Grindr, ...),
which also lists Discord and Roblox and so comes after their rules, starts
with the MD5-signed fake that opened Wattpad:

```text
discord   fake(ttl=auto) disorder(2)
          → fake(fooling=md5sig) split(1)
          → fake(ttl=auto) disorder(1, midsld) → fake(fooling=md5sig) disorder(1, midsld)
          → fakedsplit(midsld, fooling=md5sig)
          → fake(fooling=badseq|badsum) disorder(2)

roblox    fake(fooling=md5sig) split(1)
          → fake(ttl=auto) disorder(1, midsld) → fake(fooling=md5sig) disorder(1, midsld)
          → fakedsplit(midsld, fooling=md5sig)
          → fake(ttl=auto, fooling=md5sig) split(1)
          → fake(fooling=badseq|badsum) disorder(2)

tr-blocked fake(fooling=md5sig) split(1)
          → fake(ttl=auto) disorder(2) → fake(ttl=auto, fooling=md5sig) split(1)
          → fake(fooling=md5sig) disorder(1, midsld) → fakedsplit(midsld, fooling=md5sig)
          → fake(fooling=badseq|badsum) disorder(2)
          → fake(fooling=badseq, tlsmod=rnd|dupsid) split(1) seqovl(681)
```

Their hosts no longer climb a general chain level by level before
reaching something that suits them. Auto mode keeps their levels per
rule, under keys such as `discord.com#discord`, `www.roblox.com#roblox`
and `www.wattpad.com#tr-blocked` (`fastdpi learned` shows the host, with
the rule in its Rule column), and a level learned under a rule is never
applied to another chain. HTTP and QUIC for them come from the profile.
Sites no rule matches, the ones auto mode lists on its own, use the
`[tls]` chain.

## Field notes

The full measurements are in [field-tests.md](field-tests.md).

From tests on a Türk Telekom line in December 2026, with this profile:

- The DPI box sits about 8 hops out, near the international exit. TTL
  fakes have to live that long: fixed TTLs of 3 to 7 expired before it and
  every connection was reset. `ttl=auto` (GoodbyeDPI's 1-4-10) worked for
  Discord (13 hops) and Roblox (16 hops).
- Fakes one hop short of the measured distance reached Roblox's servers,
  whose route back is longer than the way there. The engine notices that
  from the ServerHello and lowers that server's TTL instead of leaving the
  strategy.
- Fakes fooled only by a bad sequence number (`badseq`) did not fool the
  DPI: those connections were reset.
- Wattpad (CloudFront, through Deutsche Telekom) and Roblox's content host
  `cdn.foundation.roblox.com` were reset with every TTL fake. `fastdpi
  auto www.wattpad.com cdn.foundation.roblox.com --base turkey` found
  `fake(fooling=md5sig) split(1)` in seconds: a fake with a TCP MD5
  signature option, which the DPI reads and servers without the key drop.
  With it, Discord, Roblox, its content host and Wattpad passed 20 of 20
  checks and loaded in Chrome, so it now leads the `tr-blocked` and
  `roblox` chains.

- A wider test in December 2026 over 57 sites showed where MD5-signed
  fakes fall short: sent to every site, they broke e-Devlet, ÖSYM, SGK,
  MEB, GİB, Ziraat, Garanti, İş Bankası, Outlook, Office and Netflix,
  Windows servers that accept segments with an MD5 option. That is why
  `turkey` starts with them only for its listed sites. A site the
  automatic host list picks up need not be blocked at all (a slow
  government server that took more than 10 seconds to answer twice gets
  listed too), so it starts with a fake that has a low TTL as well, and
  reaches the MD5-only fake only after that and GoodbyeDPI `-5` failed.
  Only a server whose SYN-ACK TTL says Linux or BSD (64 or less) gets an
  MD5-only fake: auto mode skips those levels for any other, on the
  listed sites' chains too. Should such a fake break a server anyway (a
  Windows server behind a Linux front end that passes segments on),
  auto mode notices (the server answers the fake, or gives up on the
  handshake with an alert or without a word) and moves on. The [`universal`](profiles.md#built-in-profiles)
  profile, which handles every site, is built the same way. Pastebin, ProtonVPN,
  NordVPN and WikiLeaks opened with either kind; Ekşi Sözlük and the Tor
  Project site only needed the DNS redirect.

## Want every site, not only the listed ones?

`fastdpi on -p universal` applies to every site, like GoodbyeDPI without a
blacklist. It was measured on one Turkish line only, and there its first
levels cost some sites that are not blocked a request or all of them
(see [field-tests.md](field-tests.md)). Auto mode finds the level each site
needs and remembers it, so a blocked site that is not on any list may fail
once or twice before it opens. It sends DNS to OpenDNS (port 5353) instead
of Yandex.

## What to try

1. **Diagnose.** `fastdpi check discord.com roblox.com` without admin
   rights. "DNS poisoning" means the redirect is needed; "DPI: TLS reset",
   "DPI: TLS blackhole" or (with `--http`) "HTTP block page", "DPI: HTTP
   reset" or "DPI: HTTP blackhole" mean a strategy is needed;
   "IP block" is beyond fastdpi.
2. **Start.** `fastdpi on -p turkey`, then open the site. Close and reopen
   the browser (or wait a minute) so it forgets connections and DNS answers
   from before.
3. **Watch.** `fastdpi logs` shows a `desync` event for every handled
   connection, then `success` or `failure`. After two failures within two
   minutes a host moves up its chain (`escalated`), at most one level every
   5 seconds; give a stubborn site a few reloads. Levels learned before
   fastdpi stored their strategy (`-` in the Strategy column of
   `fastdpi learned`) index the chains as they were then, and these chains
   were reordered in December 2026: clear them once with
   `fastdpi learned --all` from an elevated terminal.
4. **Tune.** If a site keeps failing at every level,
   `fastdpi auto SITE --base turkey` tries the curated candidates on your
   line and saves the first one that works as the profile `auto`
   (`fastdpi on -p auto`, or add `--apply`). The winner leads the chain the
   site actually uses: the `discord` or `roblox` rule's for those services,
   the profile-level `[tls]` chain otherwise; the output says which.
5. **Make it yours.** `fastdpi profile new mine --from turkey` creates a
   profile that only holds your changes, for example:

   ```toml
   extends = "turkey"

   [targets]
   lists = ["tr-blocked", "discord", "roblox", "youtube"]

   [voice]
   enabled = true          # Discord voice stuck on "RTC connecting"
   ```

   then `fastdpi profile default mine` and `fastdpi on`.

**Other tips**

- Voice fakes take their TTL from the distance to the voice server's
  network, which the engine knows only when a TLS connection went there
  too; otherwise they use `advanced.fallback-ttl` (5) and stop short of a
  DPI about 8 hops out. If voice still hangs on "RTC connecting", give the
  fakes a fixed TTL past it: `strategy = "fake(repeat=6, ttl=12)"` under
  `[voice]`. A voice fake that reaches the server does no harm.

- Browsers with "secure DNS" (DNS-over-HTTPS) enabled bypass the DNS
  hijacking on their own; the redirect still helps every other program,
  such as the Discord and Roblox apps.
- If `77.88.8.8:1253` stops answering, set `[dns] upstream` to another
  resolver that answers plain DNS on a non-standard port.
- If names of your workplace or a VPN stop resolving while fastdpi runs,
  add its DNS server to `[dns] exclude-servers` (or the domain to
  `exclude-suffixes`) in your own profile. A DNS server at a private
  address that is not your network's gateway (an office server, a Pi-hole)
  is already left alone. Your home router's address does not belong there:
  it passes queries on to the ISP's resolver, which is the one that hijacks
  them, and as the gateway it stays redirected. Behind a second router or a
  mesh node whose DNS server is the main router, `fastdpi doctor` warns
  that its queries are left alone; set `[dns] private-resolvers = "all"`.
- ISPs, and mobile and fixed lines of the same operator, filter
  differently. A chain that works on one line may need a few escalations
  on another; auto mode keeps what it learns per profile.
- Games with a kernel anti-cheat pause fastdpi while they run (see
  [troubleshooting.md](troubleshooting.md)). Roblox is not on that list.
- `fastdpi off` turns the bypass off instantly if something misbehaves;
  `fastdpi on` turns it back on.

Laws on circumventing blocks change; you are responsible for how you use
fastdpi (see the README).
