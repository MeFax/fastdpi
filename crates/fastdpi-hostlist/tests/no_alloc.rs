//! Verifies the contract that `HostList::matches` never allocates.
//!
//! Uses a counting global allocator; counts are per thread so the test
//! harness's own allocations on other threads do not interfere.

use fastdpi_hostlist::{HostFilter, HostList};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

fn bump() {
    // `try_with` because the allocator may run during thread teardown.
    let _ = ALLOCATIONS.try_with(|c| c.set(c.get() + 1));
}

// SAFETY: forwards every call to the system allocator unchanged; the only
// extra work is a const-initialised thread-local counter increment, which
// does not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump();
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        bump();
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        bump();
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations() -> usize {
    ALLOCATIONS.with(Cell::get)
}

#[test]
fn matches_does_not_allocate() {
    let mut list = HostList::new();
    list.load_builtin("common").unwrap();
    list.extend_from_str("*.wild.example\n=exact.example\n1.2.3.4\n2001:db8::1\n");
    let filter = HostFilter {
        all: false,
        include: list.clone(),
        exclude: ["=status.discord.com"].into_iter().collect(),
    };
    let long_253 = format!("{}.discord.com", "a".repeat(241));
    assert_eq!(long_253.len(), 253);
    let too_long = "b".repeat(300);
    let hosts: Vec<&str> = vec![
        "gateway.discord.gg",
        "RR1---SN-ABC.GOOGLEVIDEO.COM.",
        "x.wild.example",
        "wild.example",
        "exact.example",
        "unlisted.invalid",
        "1.2.3.4",
        "[2001:DB8::1]",
        "2001:db8:0::1",
        "",
        ".",
        long_253.as_str(),
        too_long.as_str(),
        "\u{fc}.discord.com",
    ];

    let before = allocations();
    let mut hits = 0;
    for _ in 0..1_000 {
        for h in &hosts {
            hits += usize::from(list.matches(std::hint::black_box(h)));
            hits += usize::from(filter.matches(std::hint::black_box(h)));
        }
    }
    let after = allocations();
    assert!(hits > 0);
    assert_eq!(after - before, 0, "HostList::matches allocated");
}
