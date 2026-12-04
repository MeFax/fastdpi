//! `HostList::matches` runs for every intercepted connection and must not
//! allocate for hosts up to 253 bytes. A counting global allocator proves it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use fastdpi_hostlist::{HostFilter, HostList};

thread_local! {
    // Per thread, so allocations made by the test harness on other threads
    // are not counted. Const-initialized, so touching it never allocates.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct CountingAllocator;

// SAFETY: every call is forwarded unchanged to the system allocator; the
// only addition is bumping a thread-local counter, which does not allocate.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|n| n.set(n.get() + 1));
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn allocations_during(f: impl FnOnce()) -> usize {
    let before = ALLOCATIONS.with(Cell::get);
    f();
    ALLOCATIONS.with(Cell::get) - before
}

fn hosts() -> Vec<String> {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(longest.len(), 253);
    vec![
        "discord.com".into(),
        "cdn.discordapp.com".into(),
        "RR4---SN-4G5E6NZZ.GoogleVideo.com.".into(),
        "unrelated.example.org".into(),
        "www.example.com".into(),
        "example.com".into(),
        "deep.sub.domain.of.a.site.example.net".into(),
        "xn--bcher-kva.de".into(),
        "shop.bücher.de".into(),
        "日本語。jp".into(),
        "a".into(),
        "".into(),
        "bad..host".into(),
        "has space.com".into(),
        longest.clone(),
        format!("{longest}."),
        format!("x{longest}"),
        "x".repeat(4096),
        "ü".repeat(600),
    ]
}

#[test]
fn matching_never_allocates() {
    let mut list = HostList::new();
    for name in ["common", "tr-blocked", "ru-blocked"] {
        list.load_builtin(name).expect("built-in list");
    }
    for pattern in ["*.example.com", "=example.com", "bücher.de", "example.net"] {
        list.insert(pattern);
    }
    let filter = HostFilter { all: false, include: list.clone(), exclude: ["=www.example.com"].into_iter().collect() };
    let empty = HostList::new();
    let hosts = hosts();

    let mut hits = 0;
    let allocations = allocations_during(|| {
        for host in &hosts {
            hits += usize::from(list.matches(host));
            hits += usize::from(filter.matches(host));
            hits += usize::from(empty.matches(host));
        }
    });

    assert_eq!(allocations, 0, "HostList::matches allocated");
    // Make sure the loop exercised real matches, not just early exits.
    assert!(hits >= 8, "only {hits} matches");
}

#[test]
fn the_counter_sees_allocations() {
    let n = allocations_during(|| drop(std::hint::black_box(vec![1u8; 32])));
    assert!(n >= 1);
}
