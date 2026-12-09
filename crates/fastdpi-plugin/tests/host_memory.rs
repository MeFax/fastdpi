//! What the host copies out of the sandbox stays small, however large the
//! plugin's values are. Lua's own allocations count towards the memory
//! limit; copies on the Rust heap do not, so a plugin that could make the
//! host copy its strings could exhaust memory past the limit and abort the
//! process.
//!
//! The allocator below counts the bytes live on each thread. The plugins
//! build their large strings before the measured call, so all the call
//! itself may add is a little bookkeeping. Without the bounds the same calls
//! would copy tens of megabytes (not gigabytes: the attack is scaled down).

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use common::{event, host, load};
use fastdpi_plugin::Decision;

struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn grow(n: usize) {
    let _ = LIVE.try_with(|live| {
        let now = live.get().wrapping_add_unsigned(n);
        live.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

fn shrink(n: usize) {
    let _ = LIVE.try_with(|live| live.set(live.get().wrapping_sub_unsigned(n)));
}

// SAFETY: every call is forwarded to the system allocator unchanged; the
// counters only observe sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grow(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grow(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        shrink(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if !moved.is_null() {
            shrink(layout.size());
            grow(new_size);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Room for the event table, the call's own bookkeeping and short strings;
/// far below the 2 MiB a single copy of the plugins' strings would take.
const SLACK: usize = 512 * 1024;

/// Runs `f` and returns its value with the most it allocated at once on
/// this thread, beyond what was live before.
fn peak_growth<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(base));
    let value = f();
    let peak = PEAK.with(Cell::get);
    (value, usize::try_from(peak - base).unwrap_or(0))
}

#[test]
fn huge_tostring_results_are_not_copied_to_the_host() {
    let mut host = host();
    load(
        &mut host,
        "local big = string.rep('x', 2 * 1024 * 1024)
         local loud = setmetatable({}, { __tostring = function() return big end })
         return { name = 'loud', on_connection = function()
           print(loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud,
                 loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud, loud)
           print(table.unpack(setmetatable({}, { __index = function() return loud end }), 1, 200))
           fastdpi.log('info', loud)
           fastdpi.log('warn', big)
           return 'pass'
         end }",
    );
    let (decision, growth) = peak_growth(|| host.try_on_connection(&event(Some("example.com"))));
    assert_eq!(decision, Ok(Decision::Pass), "logging is not an error");
    assert!(growth < SLACK, "logging grew the heap by {growth} bytes");
}

#[test]
fn oversized_decisions_are_refused_without_a_copy() {
    let mut host = host();
    load(
        &mut host,
        "local big = string.rep('x', 2 * 1024 * 1024)
         local padded = string.rep(' ', 2 * 1024 * 1024) .. 'split(1)'
         local answers = { big, { strategy = big }, { strategy = padded } }
         local n = 0
         return { name = 'big', on_connection = function() n = n + 1 return answers[n] end }",
    );
    let mut call = || peak_growth(|| host.try_on_connection(&event(Some("example.com"))));

    let (unknown, growth) = call();
    let message = unknown.expect_err("not a decision");
    assert!(message.contains("unknown decision") && message.len() < 200, "{message}");
    assert!(growth < SLACK, "an unknown decision grew the heap by {growth} bytes");

    let (long, growth) = call();
    let message = long.expect_err("too long");
    assert!(message.contains("strategy over 4096 bytes"), "{message}");
    assert!(growth < SLACK, "a long strategy grew the heap by {growth} bytes");

    // Surrounding whitespace is still trimmed first, as before.
    let (padded, growth) = call();
    assert_eq!(padded, Ok(Decision::Strategy("split(1)".into())));
    assert!(growth < SLACK, "a padded strategy grew the heap by {growth} bytes");
}

#[test]
fn host_patterns_are_not_copied_whole() {
    let mut host = host();
    load(
        &mut host,
        "local big = string.rep('x', 2 * 1024 * 1024)
         local padded = string.rep(' ', 1024 * 1024) .. '*.example.com' .. string.rep(' ', 1024 * 1024)
         return { name = 'patterns', on_connection = function(ev)
           local ok, err = pcall(fastdpi.match_host, ev.host, big)
           return { strategy = tostring(ok) .. '|' .. err .. '|' .. tostring(fastdpi.match_host(ev.host, padded)) }
         end }",
    );
    let (decision, growth) = peak_growth(|| host.try_on_connection(&event(Some("www.example.com"))));
    let Ok(Decision::Strategy(text)) = decision else { panic!("{decision:?}") };
    let parts: Vec<_> = text.split('|').collect();
    assert_eq!(parts.len(), 3, "{text}");
    assert_eq!(parts[0], "false");
    assert!(parts[1].contains(&format!("invalid host pattern '{}...'", "x".repeat(100))), "{}", parts[1]);
    assert_eq!(parts[2], "true", "a padded pattern still matches");
    assert!(growth < SLACK, "match_host grew the heap by {growth} bytes");
}

#[test]
fn plugin_metadata_is_cut() {
    let mut host = host();
    let info = load(
        &mut host,
        "return { name = 'chatty', version = string.rep('1', 5000), description = string.rep('d', 1024 * 1024),
                  author = 'someone' }",
    );
    for field in [&info.version, &info.description] {
        assert_eq!(field.len(), 1024 + 3);
        assert!(field.ends_with("..."));
    }
    assert_eq!(info.author, "someone");
    assert_eq!(host.plugins()[0].description, info.description);
}
