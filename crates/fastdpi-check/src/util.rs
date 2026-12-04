//! Small shared helpers: time arithmetic, address selection and a bounded,
//! panic-isolating parallel map.

use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Smallest timeout we ever hand to the OS (zero durations are rejected by
/// `connect_timeout` / `set_read_timeout`).
pub(crate) const MIN_TIMEOUT: Duration = Duration::from_millis(1);

/// Duration in whole milliseconds, saturating.
pub(crate) fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Clamps a user supplied timeout to something the OS accepts.
pub(crate) fn clamp_timeout(timeout: Duration) -> Duration {
    timeout.max(MIN_TIMEOUT)
}

/// Time left until `deadline`, or `None` when it has passed (or less than
/// [`MIN_TIMEOUT`] is left).
pub(crate) fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (left >= MIN_TIMEOUT).then_some(left)
}

/// `start + d` without panicking on overflow (huge user timeouts).
pub(crate) fn deadline_after(start: Instant, d: Duration) -> Instant {
    start
        .checked_add(d)
        .unwrap_or_else(|| start + Duration::from_secs(86_400 * 365))
}

/// Picks the probe address: the first IPv4 address when `prefer_ipv4` (IPv6
/// only if there is no IPv4), otherwise the first address in resolver order.
pub(crate) fn pick_addr(addrs: &[IpAddr], prefer_ipv4: bool) -> Option<IpAddr> {
    if prefer_ipv4 {
        addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .copied()
    } else {
        addrs.first().copied()
    }
}

/// Removes duplicates while keeping the first occurrence order. Address
/// lists are tiny, so the quadratic scan beats hashing.
pub(crate) fn dedup_addrs(addrs: &mut Vec<IpAddr>) {
    let mut i = 0;
    while i < addrs.len() {
        if addrs[..i].contains(&addrs[i]) {
            addrs.remove(i);
        } else {
            i += 1;
        }
    }
}

/// Maps `f` over `items` on at most `max_workers` threads, returning results
/// in input order. A panic while processing one item is caught and yields
/// `None` for that item only; the remaining items are still processed.
pub(crate) fn bounded_map<T, R, F>(items: &[T], max_workers: usize, f: F) -> Vec<Option<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let run = |item: &T| catch_unwind(AssertUnwindSafe(|| f(item))).ok();
    let workers = max_workers.max(1).min(items.len());
    if workers <= 1 {
        return items.iter().map(run).collect();
    }

    let slots: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let result = run(item);
                    if let Some(slot) = slots.get(i) {
                        *slot.lock().unwrap_or_else(|p| p.into_inner()) = result;
                    }
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| m.into_inner().unwrap_or_else(|p| p.into_inner()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn pick_prefers_ipv4() {
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(pick_addr(&[v6, v4], true), Some(v4));
        assert_eq!(pick_addr(&[v6, v4], false), Some(v6));
        assert_eq!(pick_addr(&[v6], true), Some(v6));
        assert_eq!(pick_addr(&[], true), None);
    }

    #[test]
    fn dedup_keeps_order() {
        let a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let b = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
        let mut v = vec![a, b, a, b, a];
        dedup_addrs(&mut v);
        assert_eq!(v, vec![a, b]);
    }

    #[test]
    fn bounded_map_preserves_order_and_isolates_panics() {
        let items: Vec<u32> = (0..50).collect();
        let out = bounded_map(&items, 7, |&x| {
            if x == 13 {
                panic!("boom");
            }
            x * 2
        });
        assert_eq!(out.len(), 50);
        for (i, r) in out.iter().enumerate() {
            if i == 13 {
                assert_eq!(*r, None);
            } else {
                assert_eq!(*r, Some(i as u32 * 2));
            }
        }
    }

    #[test]
    fn bounded_map_inline_paths() {
        let empty: Vec<u8> = Vec::new();
        assert!(bounded_map(&empty, 4, |&x| x).is_empty());
        assert_eq!(bounded_map(&[5u8], 4, |&x| x + 1), vec![Some(6)]);
        assert_eq!(bounded_map(&[1u8, 2], 1, |&x| x), vec![Some(1), Some(2)]);
    }

    #[test]
    fn time_helpers() {
        assert_eq!(ms(Duration::from_millis(1234)), 1234);
        assert_eq!(clamp_timeout(Duration::ZERO), MIN_TIMEOUT);
        assert!(remaining(Instant::now()).is_none());
        assert!(remaining(Instant::now() + Duration::from_secs(5)).is_some());
        let now = Instant::now();
        assert!(deadline_after(now, Duration::MAX) > now);
    }
}
