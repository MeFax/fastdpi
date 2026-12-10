//! Where the server's sequence numbers may be on the connections auto mode
//! watches, so that a sniffed reset or answer the client's stack would
//! ignore is not taken for the server's.
//!
//! The client's stack takes a reset only when its sequence number is in
//! its receive window, `RCV.NXT ≤ seq < RCV.NXT + RCV.WND` (RFC 793; RFC
//! 5961 §3.2 asks for an exact match and challenges the rest), and data
//! only when it overlaps that window. A reset or a plaintext alert outside
//! it comes from a middlebox, or from someone off the path who guessed the
//! addresses and ports but not the sequence: the connection carries on,
//! and auto mode must not count it as a failure. Two of them would
//! otherwise escalate the host.
//!
//! The engine does not see every segment, so it keeps bounds that contain
//! the client's `RCV.NXT`: `acked`, what the client's first flight (the
//! diverted original, never a fake the engine built) and its later data
//! segments (diverted too) acknowledged, and `high`, the furthest the
//! server's sniffed data in the window or the client's acknowledgments
//! got. A segment is the server's if it lies in `[acked, high +
//! MAX_WINDOW)`. Without progress sampling (`auto.success-bytes = 0`) none
//! of the server's data is sniffed, and only the client's later ACKs move
//! the window on: a genuine reset after more than a window of data would
//! otherwise be ignored. On a long transfer with no new client segment
//! `acked` follows `high` to stay within `MAX_LAG`, the largest window TCP
//! can advertise, so the bounds keep their meaning in modular arithmetic
//! however much data passes.
//! `MAX_WINDOW` is the largest window Windows advertises at its default
//! scale (receive-window auto-tuning "normal"), so no reset or data the
//! client's stack takes is refused; an off-path sender needs about 256
//! guesses for each one it gets in, instead of one.
//!
//! A connection the table does not know (a first flight without ACK, or
//! one evicted) is trusted, as it was before the table existed.

use fastdpi_packet::FlowKey;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The largest receive window Windows advertises at its default window
/// scale (8): 65535 << 8.
pub(crate) const MAX_WINDOW: u32 = 65_535 << 8;
/// The largest window TCP can advertise at all (65535 at scale 14, RFC
/// 7323). The server sends nothing further than that past what the client
/// acknowledged, so the client's `RCV.NXT` is never further behind the end
/// of the server's data, whatever window scale it uses.
const MAX_LAG: u32 = 65_535 << 14;
/// Connections tracked at once, as many as the policy's flow table holds
/// by default. On overflow the quiet ones go, then the oldest eighth.
const CAPACITY: usize = 65_536;
/// How long a connection is kept after its last accepted segment; longer
/// than the policy keeps a flow (60 s).
const IDLE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy)]
struct Window {
    /// The server's sequence number the client last acknowledged.
    acked: u32,
    /// The end of the furthest server data seen in the window (`acked`
    /// when none was). At most [`MAX_LAG`] past `acked`: `acked` follows
    /// it up, so the window stays far shorter than half the sequence space.
    high: u32,
    last_seen: Instant,
}

impl Window {
    /// The client acknowledges `ack`: its `RCV.NXT` is at least there. An
    /// older value (a reordered segment) changes nothing; one outside the
    /// window starts it afresh (a new connection on the same ports, or more
    /// than a window of data that the engine saw nothing of).
    fn ack(&mut self, ack: u32, now: Instant) {
        let behind = -i64::from(ack.wrapping_sub(self.acked) as i32);
        if self.admits(ack, 0) {
            self.acked = ack;
            if seq_after(ack, self.high) {
                self.high = ack;
            }
        } else if (1..i64::from(MAX_WINDOW)).contains(&behind) {
            // A reordered older segment: the client's stack has moved on
            // since.
        } else {
            *self = Window { acked: ack, high: ack, last_seen: now };
        }
        self.last_seen = now;
    }

    /// Whether a segment of `len` sequence numbers at `seq` overlaps
    /// `[acked, high + MAX_WINDOW)`; an empty one (a reset) must start in it.
    fn admits(&self, seq: u32, len: u32) -> bool {
        // Offsets from `acked`, modulo 2^32. The window is at most
        // MAX_LAG + MAX_WINDOW < 2^31 long, so a segment before it cannot
        // alias one in it.
        let span = self.high.wrapping_sub(self.acked) + MAX_WINDOW;
        if seq.wrapping_sub(self.acked) < span {
            return true;
        }
        // Or it starts before `acked` and reaches into the window.
        len > 0 && self.acked.wrapping_sub(seq) < len
    }
}

#[derive(Default)]
pub(crate) struct ServerSeqs {
    windows: Mutex<HashMap<FlowKey, Window>>,
}

impl ServerSeqs {
    /// The client's first flight on `flow` acknowledges `ack`: the server's
    /// next byte. A value outside the known window starts afresh (a new
    /// connection on the same ports).
    pub(crate) fn acked(&self, flow: FlowKey, ack: u32, now: Instant) {
        let mut windows = self.windows.lock();
        if let Some(w) = windows.get_mut(&flow) {
            w.ack(ack, now);
            return;
        }
        if windows.len() >= CAPACITY {
            make_room(&mut windows, now);
        }
        windows.insert(flow, Window { acked: ack, high: ack, last_seen: now });
    }

    /// A later data segment of the client on `flow` acknowledges `ack`: the
    /// server sent everything before it, so the window moves on to it, as
    /// for a first flight ([`ServerSeqs::acked`]). A connection the table
    /// does not know stays unknown (trusted).
    pub(crate) fn later_ack(&self, flow: &FlowKey, ack: u32, now: Instant) {
        if let Some(w) = self.windows.lock().get_mut(flow) {
            w.ack(ack, now);
        }
    }

    /// Whether a sniffed segment of the server on `flow` (`len` payload
    /// bytes at `seq`, with `fin`; a reset has neither) is one the
    /// client's stack would take. Data or a FIN that is moves the window
    /// on. Unknown connections are trusted.
    pub(crate) fn admit(&self, flow: &FlowKey, seq: u32, len: u32, fin: bool, now: Instant) -> bool {
        let mut windows = self.windows.lock();
        let Some(w) = windows.get_mut(flow) else { return true };
        let used = len.saturating_add(u32::from(fin));
        if !w.admits(seq, used) {
            return false;
        }
        let end = seq.wrapping_add(used);
        if used > 0 && seq_after(end, w.high) {
            w.high = end;
            if w.high.wrapping_sub(w.acked) > MAX_LAG {
                w.acked = w.high.wrapping_sub(MAX_LAG);
            }
        }
        w.last_seen = now;
        true
    }

    /// Forgets connections quiet for longer than [`IDLE`] (maintenance).
    pub(crate) fn expire(&self, now: Instant) {
        self.windows.lock().retain(|_, w| now.saturating_duration_since(w.last_seen) < IDLE);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.windows.lock().len()
    }
}

/// `a` comes after `b` in sequence space.
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn make_room(windows: &mut HashMap<FlowKey, Window>, now: Instant) {
    windows.retain(|_, w| now.saturating_duration_since(w.last_seen) < IDLE);
    if windows.len() < CAPACITY {
        return;
    }
    crate::table::drop_oldest_eighth(windows, |w| w.last_seen);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            protocol: fastdpi_packet::PROTO_TCP,
            local: format!("10.0.0.2:{port}").parse().unwrap(),
            remote: "1.2.3.4:443".parse().unwrap(),
        }
    }

    #[test]
    fn resets_and_data_are_checked_against_the_window() {
        let seqs = ServerSeqs::default();
        let now = Instant::now();
        let f = flow(1);
        assert!(seqs.admit(&f, 12345, 0, false, now), "unknown connections are trusted");
        seqs.acked(f, u32::MAX - 10, now);
        assert!(seqs.admit(&f, u32::MAX - 10, 0, false, now), "the next byte");
        assert!(seqs.admit(&f, 5, 0, false, now), "across the wrap");
        assert!(seqs.admit(&f, (u32::MAX - 10).wrapping_add(MAX_WINDOW - 1), 0, false, now));
        assert!(!seqs.admit(&f, (u32::MAX - 10).wrapping_add(MAX_WINDOW), 0, false, now));
        assert!(!seqs.admit(&f, u32::MAX - 11, 0, false, now), "one before");
        assert!(seqs.admit(&f, u32::MAX - 20, 11, false, now), "data reaching into the window");
        assert!(!seqs.admit(&f, u32::MAX - 20, 10, false, now), "data ending before it");
        // Data far in moves the window on; data outside it does not.
        assert!(seqs.admit(&f, 1_000_000, 100, true, now));
        assert!(seqs.admit(&f, 1_000_101u32.wrapping_add(MAX_WINDOW - 1), 0, false, now));
        assert!(!seqs.admit(&f, 1_000_101u32.wrapping_add(MAX_WINDOW), 0, false, now));
        assert!(!seqs.admit(&f, 0x8000_0000, 1000, false, now));
    }

    #[test]
    fn a_new_connection_on_the_same_ports_starts_afresh() {
        let seqs = ServerSeqs::default();
        let now = Instant::now();
        let f = flow(2);
        seqs.acked(f, 1000, now);
        seqs.acked(f, 5000, now);
        assert!(!seqs.admit(&f, 4999, 0, false, now), "the client acknowledged more");
        seqs.acked(f, 4000, now);
        assert!(!seqs.admit(&f, 4999, 0, false, now), "an older segment changes nothing");
        seqs.acked(f, 0x9000_0000, now);
        assert!(seqs.admit(&f, 0x9000_0000, 0, false, now));
        assert!(!seqs.admit(&f, 5000, 0, false, now));
    }

    /// A long download with no new client flight moves `high` far past
    /// `acked`: past 2^31 and around the whole sequence space, its next
    /// segments and resets must still be the server's.
    #[test]
    fn a_long_download_stays_in_the_window() {
        let seqs = ServerSeqs::default();
        let now = Instant::now();
        let f = flow(5);
        let start = 0x7000_0000u32;
        seqs.acked(f, start, now);
        let step = MAX_WINDOW / 2;
        let mut next = start;
        let mut moved = 0u64;
        while moved < 3 * (1u64 << 32) {
            assert!(seqs.admit(&f, next, step, false, now), "data at +{moved}");
            next = next.wrapping_add(step);
            moved += u64::from(step);
            assert!(seqs.admit(&f, next, 0, false, now), "a reset at the next byte, +{moved}");
            assert!(seqs.admit(&f, next.wrapping_add(MAX_WINDOW - 1), 0, false, now));
            assert!(!seqs.admit(&f, next.wrapping_add(MAX_WINDOW), 0, false, now), "beyond the window, +{moved}");
            assert!(!seqs.admit(&f, next.wrapping_add(0x8000_0000), 0, false, now), "half the space away");
        }
        // The client is never further behind than the largest TCP window.
        assert!(seqs.admit(&f, next.wrapping_sub(MAX_LAG), 0, false, now));
        assert!(!seqs.admit(&f, next.wrapping_sub(MAX_LAG + 1), 0, false, now));
        // A new flight inside the window still counts as one.
        seqs.acked(f, next.wrapping_sub(1000), now);
        assert!(!seqs.admit(&f, next.wrapping_sub(1001), 0, false, now));
        assert!(seqs.admit(&f, next.wrapping_sub(1000), 0, false, now));
    }

    /// The client's later ACKs move the window on when the server's data is
    /// not sniffed, but never back, and leave unknown connections unknown.
    #[test]
    fn the_clients_later_acks_move_the_window() {
        let seqs = ServerSeqs::default();
        let now = Instant::now();
        let f = flow(6);
        seqs.later_ack(&f, 1000, now);
        assert_eq!(seqs.len(), 0, "an unknown connection stays unknown");
        seqs.acked(f, 1000, now);
        let far = 1000 + 3 * MAX_WINDOW;
        assert!(!seqs.admit(&f, far, 0, false, now), "far past the first flight's window");
        // Acknowledged step by step (one per window), then all at once.
        for ack in (1..=3).map(|k| 1000 + k * MAX_WINDOW) {
            seqs.later_ack(&f, ack, now);
        }
        assert!(seqs.admit(&f, far, 0, false, now), "the client acknowledged it");
        assert!(!seqs.admit(&f, far - 1, 0, false, now), "before what the client acknowledged");
        seqs.later_ack(&f, far - 1000, now);
        assert!(!seqs.admit(&f, far - 1, 0, false, now), "a reordered older ACK changes nothing");
        let jump = far.wrapping_add(0x9000_0000);
        seqs.later_ack(&f, jump, now);
        assert!(seqs.admit(&f, jump, 0, false, now), "more than a window the engine saw nothing of");
    }

    /// Connections seen within one tick tie on their time: a full table
    /// still forgets exactly an eighth of them. A forgotten connection is
    /// trusted, so forgetting every one at the cut-off would let any reset
    /// through.
    #[test]
    fn a_full_table_of_connections_seen_at_once_forgets_an_eighth() {
        let seqs = ServerSeqs::default();
        let now = Instant::now();
        let key = |i: usize| FlowKey {
            protocol: fastdpi_packet::PROTO_TCP,
            local: SocketAddr::new([10, 0, (i >> 16) as u8, (i >> 8) as u8].into(), 1024 + (i & 0xff) as u16),
            remote: "1.2.3.4:443".parse().unwrap(),
        };
        for i in 0..CAPACITY {
            seqs.acked(key(i), 1000, now);
        }
        seqs.acked(key(CAPACITY), 1000, now);
        assert_eq!(seqs.len(), CAPACITY - CAPACITY / 8 + 1);
        let checked = (0..=CAPACITY).filter(|&i| !seqs.admit(&key(i), 0x8000_0000, 0, false, now)).count();
        assert_eq!(checked, CAPACITY - CAPACITY / 8 + 1, "the others still have their resets checked");
    }

    #[test]
    fn quiet_connections_expire() {
        let seqs = ServerSeqs::default();
        let now = Instant::now();
        seqs.acked(flow(3), 1, now);
        seqs.acked(flow(4), 1, now + IDLE);
        seqs.expire(now + IDLE);
        assert_eq!(seqs.len(), 1);
        assert!(seqs.admit(&flow(3), 0x8000_0000, 0, false, now), "forgotten, so trusted");
    }
}
