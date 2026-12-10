# Field tests

The built-in `turkey` and `universal` profiles are tuned from these
measurements. They come from a home line on Türk Telekom (Turkey) and an
office line of TPSIS, whose traffic crosses Türk Telekom's backbone, in
December 2026, so they show what worked there, not everywhere; other
Turkish ISPs (Superonline, Vodafone, TurkNet) and other countries were not
measured. Reports from other lines are welcome (see
[troubleshooting.md](troubleshooting.md)).

## Method

- The engine ran in the background (`fastdpi on`) with a profile limited
  to the test client, and auto mode off unless stated, so that every
  connection used the strategy under test.
- Each site was fetched twice with `curl https://SITE/` (8 s limit, 8 in
  parallel); a request counts as working when an HTTP status came back.
  A blocked site fails with a reset, a stall or a timeout.
- DNS went to a resolver on a non-standard port in every run (`77.88.8.8:1253`
  for the strategy matrix, `208.67.222.222:5353` for the `universal`
  runs), since the ISP's resolver answers blocked names with its block page.
- 57 sites: Turkish banks and government sites, large web services and
  CDNs, game platforms, and sites blocked in Turkey (Wattpad, Grindr,
  WikiLeaks, Pastebin, VPN providers, piracy and shadow libraries).

## One strategy for every site (December 9)

Working requests of 2 per site; `t0` is the baseline without any TLS
desync. Discord and Roblox are left out: they had rules of their own.

| Site | `t0` | `t1` | `t2` | `t3` | `t4` | `t5` | `t6` | `t7` | `t8` | `t9` |
|---|---|---|---|---|---|---|---|---|---|---|
| 1337x.to | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 0 | 2 |
| archive.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| eksisozluk.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 1 | 2 |
| github.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| imgur.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| libgen.is | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| mullvad.net | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| nordvpn.com | 0 | 1 | 2 | 0 | 0 | 0 | 1 | 2 | 2 | 2 |
| outlook.live.com | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| pastebin.com | 0 | 2 | 2 | 0 | 0 | 0 | 2 | 2 | 1 | 2 |
| protonvpn.com | 0 | 2 | 2 | 0 | 0 | 0 | 2 | 2 | 2 | 2 |
| rust.facepunch.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| rutracker.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 0 | 2 |
| sci-hub.se | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| signal.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| steamcommunity.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| store.steampowered.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| thepiratebay.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| web.telegram.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 1 | 2 |
| wikileaks.org | 0 | 2 | 2 | 0 | 0 | 0 | 2 | 2 | 2 | 2 |
| www.amazon.com.tr | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.apple.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.bbc.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.cloudflare.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.dailymotion.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.easy.ac | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.epicgames.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.facepunch.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 0 | 2 |
| www.garantibbva.com.tr | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 0 | 0 |
| www.gib.gov.tr | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| www.google.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.grindr.com | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 2 | 2 | 2 |
| www.hepsiburada.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.hurriyet.com.tr | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.instagram.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.isbank.com.tr | 2 | 0 | 0 | 0 | 2 | 2 | 2 | 0 | 0 | 0 |
| www.meb.gov.tr | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| www.microsoft.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.netflix.com | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 1 | 0 |
| www.ntv.com.tr | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 1 | 2 |
| www.office.com | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 0 | 0 |
| www.osym.gov.tr | 2 | 2 | 0 | 2 | 1 | 0 | 1 | 0 | 2 | 0 |
| www.reddit.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.sahibinden.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.sgk.gov.tr | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| www.spotify.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.torproject.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.trendyol.com | 2 | 2 | 2 | 2 | 2 | 2 | 1 | 2 | 2 | 2 |
| www.turkiye.gov.tr | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| www.twitch.tv | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.wattpad.com | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 2 |
| www.whatsapp.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.wikipedia.org | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.yandex.com.tr | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.youtube.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 1 | 2 |
| www.ziraatbank.com.tr | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| x.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| **total (of 114)** | **98** | **103** | **88** | **96** | **97** | **96** | **103** | **88** | **90** | **88** |

- `t0`: `none (DNS redirect only)`
- `t1`: `fake(ttl=auto) disorder(2)`
- `t2`: `fake(fooling=md5sig) split(1)`
- `t3`: `fake(fooling=badseq|badsum) disorder(2)`
- `t4`: `split(1)`
- `t5`: `disorder(1, midsld)`
- `t6`: `fake(ttl=auto, fooling=md5sig) split(1)`
- `t7`: `fakedsplit(midsld, fooling=md5sig)`
- `t8`: `fake(ttl=auto:-1:3:20) disorder(2)`
- `t9`: `fake(fooling=md5sig) disorder(1, midsld)`

What it shows:

- Without desync (`t0`), Ekşi Sözlük, the Tor Project site and the
  piracy sites already open: they are only blocked by DNS. WikiLeaks,
  Pastebin, ProtonVPN, NordVPN, Grindr and Wattpad need a strategy.
- An MD5-signed fake alone (`t2`, `t7`, `t9`) opens every blocked site a
  strategy could open, but breaks 11 sites that work without it: e-Devlet,
  ÖSYM, SGK, MEB, GİB, Ziraat, Garanti, İş Bankası, Outlook, Office and
  Netflix. The fake reaches them: the engine counted 13 to 15 fakes that
  reached a server in each of these runs, and none with `t1` or `t6`,
  whose fakes are TTL-limited. `t8`, one hop short of the server by
  design, had 8 reach it. Windows accepts segments carrying an MD5
  option, so these are taken to be Windows servers; that is inferred
  from this behaviour, not measured (no SYN-ACK TTL was recorded).
- The same fake with a low TTL as well (`t6`) opens most blocked sites;
  Wattpad and Grindr still need the MD5-only fake. It hurt two sites that
  work without desync, each partly: `www.osym.gov.tr` and
  `www.trendyol.com` answered 1 of 2 requests. GoodbyeDPI `-5` (`t1`) had
  the same total, 103 of 114, but broke `www.isbank.com.tr` entirely (see
  below). That is why `universal` starts with `t6`, not `t1`.
- Fakes the DPI should drop for a bad sequence number or checksum (`t3`),
  and plain splits or disorders without fakes (`t4`, `t5`), open nothing
  the DNS redirect alone did not.
- GoodbyeDPI `-5` (`t1`) is not harmless on this line either: its fakes
  reached no server, yet `www.isbank.com.tr`, a bank site that
  opens without desync (2 of 2 in `t0`), failed both requests with it
  (0 of 2). In `universal` it is the second level, so a host only gets
  there after the first level failed. With two requests per site, a
  difference on a single site is weak evidence; it was not re-measured.
- `libgen.is` and `sci-hub.se` fail in every run, the baseline included:
  their addresses are blocked, which no desync can help with.
- Three of `universal`'s seven TLS levels opened nothing extra on this
  line: the bad sequence number or checksum fake (GoodbyeDPI `-9`, `t3`,
  which opened nothing the DNS redirect alone did not), the faked disorder
  (`fakeddisorder`) and the sequence overlap (`seqovl`). The last two were
  not in this matrix; in the auto mode rounds below every site a strategy
  could open was already open at an earlier level. They stay in the chain
  for DPIs elsewhere that these modes are known to work on.

## `universal` with auto mode (December 9 and 10)

126 requests per round (the 57 sites, Discord's and Roblox's hosts, twice
each), with auto mode on and the learned levels kept between rounds.

| Profile version | Round 1 | Round 2 | Round 3 | Round 4 | Round 5 |
|---|---|---|---|---|---|
| MD5-only fake second in the chain | 106 | 117 | 117 | 118 | 116 |
| MD5-only fake third (after GoodbyeDPI `-5`) | 110 | 108 | 112 | 117 | 116 |
| plus the `known` rule (MD5-only first for listed services) | 119 | 117 | 119 | | |
| plus the 5 s judgement of a handshake cut off mid-flight | 119 | 120 | | | |

- Moving the MD5-only fake behind GoodbyeDPI `-5` (so that a slow Windows
  server that times out is not pushed onto it) made the listed services
  climb two failing levels first: Discord, Roblox's content host and
  Wattpad needed 3 to 4 rounds. The `known` rule starts them on the fake
  that works for them, since they run on Linux-based front ends where an
  MD5-signed fake cannot reach the server.
- `www.osym.gov.tr` was the one site the first level hurt: after the
  TTL-limited fake, the firewall in front of it let 3544 bytes of the
  TLS 1.2 handshake through and then answered nothing. Auto mode only
  judged that after the 15 s stall timeout. A handshake flight cut off in
  the middle, or an unanswered TLS 1.2 Finished, is now judged after 5 s:
  the host fails twice, moves to GoodbyeDPI `-5` and opens from then on.
- The remaining failures are `libgen.is` and `sci-hub.se` (address
  blocks) and `nordvpn.com`, which the ISP slows down: its TLS handshake
  took 7 to 9 s, beyond the 8 s limit of the test.

## A second line: TPSIS (December 10)

An office line of TPSIS Teknoloji (AS214021). Its traffic leaves through
Türk Telekom's backbone (the first public hops are `212.156.x.x`), so it
may well pass the same DPI as the home line above; it is a second line,
not a second kind of DPI. The method was the same, with three differences:
the engine ran the build from the night of December 9 to 10, the test
profiles extended `default` (no list rules), and the site list was cut to
the blocked sites and the ones the first matrix showed to be fragile.

The line does not hijack DNS: the system's resolver answered every name
with its real address. The block is on the TLS server name: a blocked name was
reset about one round trip after the hello, while `www.wattpad.com`'s
address answered a hello for another name with the server's own alert.

Working requests of 2 per site, 20 sites:

| Site | `f0` | `f21` | `f1` | `f2` | `f6` | `f8` | `f22` | `f23` |
|---|---|---|---|---|---|---|---|---|
| www.wattpad.com | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| cdn.foundation.roblox.com | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| www.roblox.com | 0 | 0 | 2 | 2 | 2 | 2 | 2 | 2 |
| pastebin.com | 0 | 0 | 2 | 2 | 2 | 1 | 2 | 2 |
| wikileaks.org | 0 | 0 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.grindr.com | 0 | 0 | 0 | 2 | 1 | 2 | 0 | 1 |
| protonvpn.com | 0 | 0 | 2 | 2 | 2 | 2 | 2 | 2 |
| nordvpn.com | 0 | 0 | 0 | 2 | 1 | 2 | 0 | 0 |
| discord.com | 0 | 0 | 0 | 2 | 0 | 2 | 1 | 1 |
| gateway.discord.gg | 0 | 0 | 1 | 2 | 0 | 2 | 0 | 1 |
| cdn.discordapp.com | 0 | 0 | 1 | 2 | 1 | 2 | 0 | 0 |
| www.isbank.com.tr | 2 | 2 | 0 | 2 | 2 | 0 | 0 | 2 |
| www.osym.gov.tr | 2 | 2 | 2 | 2 | 0 | 2 | 2 | 0 |
| www.turkiye.gov.tr | 1 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.trendyol.com | 1 | 1 | 1 | 2 | 2 | 2 | 2 | 2 |
| www.netflix.com | 2 | 2 | 2 | 0 | 2 | 2 | 2 | 2 |
| www.office.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| www.garantibbva.com.tr | 2 | 2 | 2 | 0 | 2 | 1 | 2 | 2 |
| www.google.com | 2 | 2 | 2 | 2 | 2 | 1 | 2 | 2 |
| www.youtube.com | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| **total (of 40)** | **16** | **17** | **25** | **32** | **27** | **31** | **25** | **27** |

- `f0`: no TLS desync; `f21`: the same with `drop-passive-dpi = true`
- `f1`: `fake(ttl=auto) disorder(2)` (GoodbyeDPI `-5`)
- `f2`: `fake(fooling=md5sig) split(1)`
- `f6`: `fake(ttl=auto, fooling=md5sig) split(1)` (`universal`'s first level)
- `f8`: `fake(ttl=auto:-1:3:20) disorder(2)`
- `f22`, `f23`: `f1` and `f6` with `drop-passive-dpi = true`

Sixteen other strategies were run on the same sites. Each one either had
the result of `f0` (16 or 17 of 40) or that of the MD5-only fake (31 or 32
of 40, with Netflix and Garanti BBVA broken):

- like `f0`: `fake(fooling=badseq|badsum) disorder(2)`, `split(1)`,
  `disorder(1, midsld)`, `split(1, sld, midsld, endsld)`,
  `fakeddisorder(sni+1, fooling=badseq)`,
  `fake(fooling=badseq, tlsmod=rnd|dupsid|padencap) split(1) seqovl(681)`,
  `fake(fooling=datanoack) split(1)`, `fake(ttl=2) split(1)`
- like `f2`: `fakedsplit(midsld, fooling=md5sig)`,
  `fake(fooling=md5sig) disorder(1, midsld)`,
  `fake(fooling=md5sig, tlsmod=rnd|dupsid) split(1)`,
  `fake(fooling=md5sig, payload=zero) split(1)`,
  `fakeddisorder(midsld, fooling=md5sig)`,
  `fake(fooling=md5sig, repeat=6) fakedsplit(1, midsld, fooling=md5sig)`
- in between: `fake(ttl=auto, fooling=md5sig, repeat=6) split(1)` (28),
  `fake(ttl=auto, fooling=md5sig, tlsrec=sni) disorder(1, midsld)` (26)

What it shows:

- The pattern of the home line holds here. Fakes the DPI should drop for
  a bad sequence number, checksum or missing ACK, and splits or disorders
  without fakes, open nothing. The MD5-only fake opens every blocked site
  any strategy opened, and breaks Netflix and Garanti BBVA, which work
  without it. GoodbyeDPI `-5` (`f1`) again broke `www.isbank.com.tr`
  (0 of 2), as on the home line, and so did `f8`, whose fakes live one
  hop longer.
- The DPI is inline, not passive: dropping the resets a passive box would
  inject (`f21`, `f22`, `f23`) changed nothing.
- `universal`'s first level (`f6`) opened most blocked sites but not
  Discord, and failed `www.osym.gov.tr` (0 of 2). Auto mode covers both:
  Discord's hosts are in the `common` list, so the `known` rule starts
  them on the MD5-only fake, and a host that fails the first level moves
  on (see the rounds below).
- No strategy opened `www.wattpad.com` or `cdn.foundation.roblox.com`, both
  served by CloudFront; on the home line the MD5-only fake opened both.
  Wattpad's address answered a hello for another name, so it is not
  blocked by address. Why this line's DPI still catches them was not
  found.

With `universal` itself (auto mode on, the learned levels of the home
line kept), two rounds over the 63 hosts of the rounds above, 126 requests
each, had 116 and 118 working requests. Every failure was a site no
strategy opened on this line: `www.wattpad.com`,
`cdn.foundation.roblox.com`, `libgen.is` and `sci-hub.se`, plus
`www.trendyol.com` in the first round only. Without fastdpi the same list
had 100.
