//! fastdpi strategy language and desynchronization planner.
//!
//! # Strategy language
//!
//! A strategy is a whitespace-separated list of actions. An action is a name
//! optionally followed by a parenthesised, comma-separated argument list.
//! Arguments are either positional (positions) or `key=value`.
//!
//! ```text
//! fake(ttl=auto) disorder(2)
//! fake(fooling=badseq|badsum, repeat=2) split(1, midsni)
//! fakedsplit(midsni, fooling=md5sig)
//! hostcase hostmixcase split(host+1)
//! drop
//! ```
//!
//! ## Positions
//!
//! `N` absolute payload offset (`-N` counts from the end), and markers with an
//! optional `+N`/`-N` offset: `sni`, `midsni`, `endsni`, `sniext`, `host`,
//! `midhost`, `endhost`, `method`, `sld`, `midsld`, `endsld`. For TLS the
//! `host*` markers are aliases of the `sni*` markers; for HTTP the `sni*`
//! markers are aliases of `host*` (the Host header value). `method` is the
//! start of the HTTP request (0). `sld`, `midsld` and `endsld` are the start,
//! middle and end of the second-level domain inside that name (`youtube` in
//! `www.youtube.com`, `example` in `example.com.tr`; see
//! [`strategy::second_level_domain`]), zapret's markers of the same names.
//! A position that cannot be resolved for the packet at hand is ignored; if
//! no position resolves, a split action degrades to "no split".
//!
//! ## Actions
//!
//! | action | effect |
//! |---|---|
//! | `split(p, ...)` | TCP segmentation at the positions, sent in order |
//! | `disorder(p, ...)` | same segments, sent last-to-first |
//! | `fakedsplit(p, ..., <fake opts>)` | each real segment is preceded by a fooled fake segment of the same size |
//! | `fakeddisorder(p, ..., <fake opts>)` | as above, real segments in reverse order |
//! | `fake(<fake opts>)` | send fooled fake packet(s) before the real data |
//! | `ipfrag(p)` | IP-level fragmentation of the (first) real packet at payload offset p |
//! | `seqovl(n)` | with `split`: the first segment starts n bytes early, with decoy bytes the server discards (only for a flight at the connection's first byte) |
//! | `hostcase` / `hostmixcase` / `hostspace` | length-preserving HTTP Host tampering |
//! | `cutoff(d<n>)` / `cutoff(s<n>)` | apply the strategy only to flights starting at a data packet number (or client byte) below n, as zapret's `--dpi-desync-cutoff` (TCP only) |
//! | `drop` | drop the packet (e.g. block QUIC) |
//! | `pass` | do nothing |
//!
//! Fake options: `ttl=auto | auto:<delta>:<min>:<max> | <n>`,
//! `fooling=ttl|badsum|badseq|md5sig|datanoack|ts` (combine with `|`),
//! `repeat=<1..=20>`, `payload=auto|random|zero|sni:<host>|hex:<bytes>`,
//! `tlsmod=rnd|rndsni|dupsid|padencap` and `tlsrec=<pos>` (fake TLS hellos).
//! `fake` without options means `fake(ttl=auto, fooling=ttl)`.
//!
//! `ttl=auto` is GoodbyeDPI's auto-TTL (`--auto-ttl 1-4-10`): the hop count
//! to the server, measured from its SYN-ACK, less a margin of 1 to 4 hops
//! that grows with the distance, and at most 10 ([`auto_ttl`]). The margin
//! covers asymmetric routes, where the way back (which the SYN-ACK TTL
//! measures) is longer than the way there. `auto:<delta>:<min>:<max>` is
//! `hops + delta` clamped to `min..=max`, without that margin.
//!
//! Every fake TLS hello carries a fresh session id (unless `tlsmod=dupsid`
//! copies the real one). A TLS 1.3 server echoes the session id of the
//! hello it answers, so [`plan_packet`] reports the fakes' ids: a
//! ServerHello that echoes one of them proves the fake reached the server.
//!
//! At most one segmentation action (`split`/`disorder`/`fakedsplit`/
//! `fakeddisorder`) and one `cutoff` are allowed per strategy; `drop`/`pass`
//! must be alone.
//!
//! # Planner
//!
//! [`apply`] turns one captured packet into a [`Verdict`]. Planning order:
//! payload transforms → fakes (all `fake` actions, in order, before any real
//! data) → segmentation (with interleaved fakes for `faked*`) → `ipfrag` on
//! the first real packet. Real packets keep their original TTL, and the TCP
//! stream keeps its length. Its content is changed only by the HTTP payload
//! transforms (`hostcase`, `hostmixcase`, `hostspace`), which edit the real
//! request the server receives; everything else reaches the server byte for
//! byte (`seqovl` only adds bytes before the receive window, which the
//! server discards).
//!
//! A TCP fake is sent only if the server is certain to reject it; see
//! [`fake_ttl`] for when a TTL counts as safe. A TTL is trusted only when
//! the hop count is known and the TTL expires before the server; a guessed
//! one (unknown hop count: from a neighbouring address's, see
//! [`guessed_ttl`], or the fallback) gets `badseq` as a backup, and a
//! server too close for any TTL (`auto`: fewer than 3 hops) gets no
//! TTL-only fake at all.

pub mod plan;
pub mod presets;
pub mod strategy;
mod tlsfake;

pub use plan::{
    DesyncContext, FakeHello, FakeTtl, Plan, Verdict, apply, auto_ttl, effective_ttl, fake_payload, fake_ttl,
    guessed_ttl, plan_packet, real_packet, resolve_pos,
};
pub use strategy::{
    Action, Cutoff, FakeOpts, FakePayload, FlowPosition, Fooling, MAX_PLAN_FAKES, MAX_PLAN_PACKETS, Marker, Pos,
    SEQOVL_RANGE, Strategy, StrategyError, TlsMod, TtlSpec,
};
