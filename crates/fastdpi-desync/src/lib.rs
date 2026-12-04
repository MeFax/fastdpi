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
//! `midhost`, `endhost`, `method`. For TLS the `host*` markers are aliases of
//! the `sni*` markers; for HTTP the `sni*` markers are aliases of `host*`
//! (the Host header value). `method` is the start of the HTTP request (0).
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
//! | `seqovl(n)` | with `split`: the first segment starts n bytes early, with decoy bytes the server discards |
//! | `hostcase` / `hostmixcase` / `hostspace` | length-preserving HTTP Host tampering |
//! | `drop` | drop the packet (e.g. block QUIC) |
//! | `pass` | do nothing |
//!
//! Fake options: `ttl=auto | auto:<delta>:<min>:<max> | <n>`,
//! `fooling=ttl|badsum|badseq|md5sig|datanoack|ts` (combine with `|`),
//! `repeat=<1..=20>`, `payload=auto|random|zero|sni:<host>|hex:<bytes>`,
//! `tlsmod=rnd|rndsni|dupsid|padencap` and `tlsrec=<pos>` (fake TLS hellos).
//! `fake` without options means `fake(ttl=auto, fooling=ttl)`.
//!
//! At most one segmentation action (`split`/`disorder`/`fakedsplit`/
//! `fakeddisorder`) is allowed per strategy; `drop`/`pass` must be alone.
//!
//! # Planner
//!
//! [`apply`] turns one captured packet into a [`Verdict`]. Planning order:
//! payload transforms → fakes (all `fake` actions, in order, before any real
//! data) → segmentation (with interleaved fakes for `faked*`) → `ipfrag` on
//! the first real packet. Real packets keep their original TTL; the TCP
//! stream content and length are never changed (`seqovl` only adds bytes
//! before the receive window, which the server discards).
//!
//! A TCP fake is sent only if the server is certain to reject it; see
//! [`fake_ttl`] for when a TTL counts as safe.

use fastdpi_packet::Packet;
use fastdpi_proto::L7;

pub mod plan;
pub mod presets;
pub mod strategy;
mod tlsfake;

pub use plan::{DesyncContext, FakeTtl, Verdict, apply, effective_ttl, fake_payload, fake_ttl, resolve_pos};
pub use strategy::{
    Action, FakeOpts, FakePayload, Fooling, Marker, Pos, SEQOVL_RANGE, Strategy, StrategyError, TlsMod, TtlSpec,
};

#[doc(hidden)]
pub fn _assert_types(_: &Packet, _: &L7) {}
