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
//! diverted original, never a fake the engine built) acknowledged, and
//! `high`, the furthest the server's sniffed data in the window got. A
//! segment is the server's if it lies in `[acked, high + MAX_WINDOW)`.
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
    /// when none was).
    high: u32,
    last_seen: Instant,
}

impl Window {
    /// Whether a segment of `len` sequence numbers at `seq` overlaps
    /// `[acked, high + MAX_WINDOW)`; an empty one (a reset) must start in it.
    fn admits(&self, seq: u32, len: u32) -> bool {
        let span = i64::from(self.high.wrapping_sub(self.acked)) + i64::from(MAX_WINDOW);
        let start = i64::from(seq.wrapping_sub(self.acked) as i32);
        if len == 0 { (0..span).contains(&start) } else { start + i64::from(len) > 0 && start < span }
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
            let behind = -i64::from(ack.wrapping_sub(w.acked) as i32);
            if w.admits(ack, 0) {
                w.acked = ack;
                if seq_after(ack, w.high) {
                    w.high = ack;
                }
            } else if (1..i64::from(MAX_WINDOW)).contains(&behind) {
                // A reordered older segment: the client's stack has moved
                // on since.
            } else {
                *w = Window { acked: ack, high: ack, last_seen: now };
            }
            w.last_seen = now;
            return;
        }
        if windows.len() >= CAPACITY {
            make_room(&mut windows, now);
        }
        windows.insert(flow, Window { acked: ack, high: ack, last_seen: now });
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
    let mut seen: Vec<Instant> = windows.values().map(|w| w.last_seen).collect();
    let cut = (seen.len() / 8).max(1);
    let (_, &mut threshold, _) = seen.select_nth_unstable(cut - 1);
    windows.retain(|_, w| w.last_seen > threshold);
}

#[cfg(test)]
mod tests {
    use super::*;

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
