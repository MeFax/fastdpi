//! Per-call execution budget shared by the VM hook, the pattern matcher
//! and the `pcall` wrappers.
//!
//! The host is single-threaded, but everything installed into the Lua state
//! must be `Send`, hence atomics (all `Relaxed`: there is no cross-thread
//! ordering to establish).

use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// The VM hook fires every this many instructions. Lua C functions and
/// operators cannot be interrupted, so this also bounds how many expensive
/// ones (comparing or joining strings near the memory cap, say) can run
/// between two deadline checks: a loop around one spends a few instructions
/// per round, so a dozen rounds at most. The library functions whose cost
/// an argument chooses pay for it, and check the deadline, before they run
/// (see `prelude.lua`).
///
/// A small step is cheap: an installed count hook already routes every
/// instruction through `luaG_traceexec` (about 2x on tight loops, whatever
/// the step), and each firing adds well under 0.1 µs on top.
pub(crate) const HOOK_STEP: u32 = 64;

/// Wall-clock allowance per budgeted instruction. Lua executes tens to
/// hundreds of instructions per microsecond, so honest code never gets
/// close; the deadline only catches time spent inside C library calls,
/// which the instruction count does not see.
const TIME_PER_INSTRUCTION: Duration = Duration::from_micros(1);
const MIN_CALL_TIME: Duration = Duration::from_millis(50);

/// Log lines a plugin may emit per hook call before the rest are dropped.
pub(crate) const LOG_LINES_PER_CALL: u32 = 64;

/// Nesting limit for host functions that call back into Lua (`gsub` with a
/// function, `tostring` on log arguments). Lua bounds its own recursion;
/// this bounds the Rust frames interleaved with it.
const MAX_NESTING: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exhaustion {
    Instructions,
    Time,
}

pub(crate) struct Budget {
    remaining: AtomicI64,
    /// 0 = running, 1 = out of instructions, 2 = out of time. Sticky until
    /// the next [`Budget::arm`]: once set, every check fails, so no amount of
    /// `pcall` nesting lets a plugin keep going.
    exhausted: AtomicU8,
    /// Nanoseconds since `epoch`; `u64::MAX` disables the deadline.
    deadline: AtomicU64,
    epoch: Instant,
    log_lines: AtomicU32,
    nesting: AtomicU32,
    /// Bytes host functions hold on the Rust heap for results they are
    /// building (see [`Budget::reserve`]).
    host_bytes: AtomicUsize,
}

/// A call in progress (see [`Budget::armed`]).
pub(crate) struct Armed<'a>(&'a Budget);

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        self.0.disarm();
    }
}

/// What [`Budget::log_line`] allows.
pub(crate) enum LogPermit {
    Emit,
    /// Emit, then note that further lines are suppressed.
    Last,
    Suppressed,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Budget {
            remaining: AtomicI64::new(i64::MAX),
            exhausted: AtomicU8::new(0),
            deadline: AtomicU64::new(u64::MAX),
            epoch: Instant::now(),
            log_lines: AtomicU32::new(0),
            nesting: AtomicU32::new(0),
            host_bytes: AtomicUsize::new(0),
        }
    }

    /// Starts a new call with `instructions` to spend; 0 means unlimited.
    pub(crate) fn arm(&self, instructions: u32) {
        if instructions == 0 {
            self.remaining.store(i64::MAX, Relaxed);
            self.deadline.store(u64::MAX, Relaxed);
        } else {
            let allowance = TIME_PER_INSTRUCTION.saturating_mul(instructions).max(MIN_CALL_TIME);
            let deadline = self.elapsed_nanos().saturating_add(nanos(allowance));
            self.remaining.store(i64::from(instructions), Relaxed);
            self.deadline.store(deadline, Relaxed);
        }
        self.exhausted.store(0, Relaxed);
        self.log_lines.store(0, Relaxed);
        self.nesting.store(0, Relaxed);
    }

    /// [`arm`](Self::arm) for one call that ends, with a
    /// [`disarm`](Self::disarm), when the guard is dropped: also when the
    /// call unwinds.
    pub(crate) fn armed(&self, instructions: u32) -> Armed<'_> {
        self.arm(instructions);
        Armed(self)
    }

    /// Ends a call: any Lua code that runs before the next `arm` fails.
    pub(crate) fn disarm(&self) {
        self.remaining.store(0, Relaxed);
        self.exhausted.store(1, Relaxed);
    }

    /// Called by the VM hook every `step` instructions.
    pub(crate) fn on_hook(&self, step: u32) -> mlua::Result<()> {
        self.charge(u64::from(step))
    }

    /// Spends `units` of instruction budget on work done outside the VM,
    /// then checks the deadline. Host functions and the library wrappers
    /// call this before (or while) doing work the VM hook cannot see, so
    /// the time limit holds inside them too, not only between instructions.
    pub(crate) fn charge(&self, units: u64) -> mlua::Result<()> {
        self.check()?;
        let units = i64::try_from(units).unwrap_or(i64::MAX);
        let before = self.remaining.fetch_sub(units, Relaxed);
        if before <= units {
            self.exhausted.store(1, Relaxed);
            return Err(self.error());
        }
        if self.elapsed_nanos() > self.deadline.load(Relaxed) {
            self.exhausted.store(2, Relaxed);
            return Err(self.error());
        }
        Ok(())
    }

    /// [`Budget::charge`] for an amount computed in Lua: fractions are
    /// dropped, and anything that is not a positive number costs nothing.
    pub(crate) fn charge_lua(&self, units: f64) -> mlua::Result<()> {
        // `as` saturates: infinity and amounts past u64::MAX become u64::MAX.
        let units = if units > 0.0 { units as u64 } else { 0 };
        self.charge(units)
    }

    /// Fails if the budget has run out.
    pub(crate) fn check(&self) -> mlua::Result<()> {
        match self.exhaustion() {
            Some(_) => Err(self.error()),
            None => Ok(()),
        }
    }

    pub(crate) fn exhaustion(&self) -> Option<Exhaustion> {
        match self.exhausted.load(Relaxed) {
            0 => None,
            1 => Some(Exhaustion::Instructions),
            _ => Some(Exhaustion::Time),
        }
    }

    fn error(&self) -> mlua::Error {
        mlua::Error::runtime(self.message())
    }

    /// The text of the error raised when the budget has run out.
    pub(crate) fn message(&self) -> &'static str {
        match self.exhaustion() {
            Some(Exhaustion::Time) => "plugin exceeded its time budget",
            _ => "plugin exceeded its instruction budget",
        }
    }

    pub(crate) fn log_line(&self) -> LogPermit {
        let n = self.log_lines.fetch_add(1, Relaxed).saturating_add(1);
        match n.cmp(&LOG_LINES_PER_CALL) {
            std::cmp::Ordering::Less => LogPermit::Emit,
            std::cmp::Ordering::Equal => LogPermit::Last,
            std::cmp::Ordering::Greater => LogPermit::Suppressed,
        }
    }

    /// Enters a host function that calls back into Lua.
    pub(crate) fn enter(&self) -> mlua::Result<NestingGuard<'_>> {
        if self.nesting.fetch_add(1, Relaxed) >= MAX_NESTING {
            self.nesting.fetch_sub(1, Relaxed);
            return Err(mlua::Error::runtime("too many nested calls into the plugin host"));
        }
        Ok(NestingGuard(self))
    }

    /// Takes `n` bytes from the allowance for results host functions build
    /// on the Rust heap, which Lua's allocator does not see; `limit` is for
    /// all of them together. Nested calls (a `gsub` callback that calls
    /// `gsub`) share it, so their results cannot add up to more than one
    /// limit. Every reservation is given back with [`Budget::release`].
    pub(crate) fn reserve(&self, n: usize, limit: usize) -> mlua::Result<()> {
        // A compare-exchange loop rather than `fetch_update`, which newer
        // toolchains deprecate in favour of `try_update` (not in the MSRV).
        let mut held = self.host_bytes.load(Relaxed);
        loop {
            let total = held
                .checked_add(n)
                .filter(|&total| total <= limit)
                .ok_or_else(|| mlua::Error::MemoryError("not enough memory".into()))?;
            match self.host_bytes.compare_exchange_weak(held, total, Relaxed, Relaxed) {
                Ok(_) => return Ok(()),
                Err(now) => held = now,
            }
        }
    }

    pub(crate) fn release(&self, n: usize) {
        let mut held = self.host_bytes.load(Relaxed);
        while let Err(now) = self.host_bytes.compare_exchange_weak(held, held.saturating_sub(n), Relaxed, Relaxed) {
            held = now;
        }
    }

    fn elapsed_nanos(&self) -> u64 {
        nanos(self.epoch.elapsed())
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

pub(crate) struct NestingGuard<'a>(&'a Budget);

impl Drop for NestingGuard<'_> {
    fn drop(&mut self) {
        self.0.nesting.fetch_sub(1, Relaxed);
    }
}

/// Batches pattern-matching work into budget charges, so the hot loop only
/// touches a local counter.
pub(crate) struct Meter<'a> {
    budget: &'a Budget,
    pending: u64,
    /// Bytes not yet worth a unit; they add up across calls of
    /// [`Meter::bytes`], so many short copies are paid for too.
    bytes: u64,
}

const METER_FLUSH: u64 = 256;
/// Bytes copied or scanned per unit: memcpy-speed work is cheap per byte.
const BYTES_PER_UNIT: u64 = 64;

impl<'a> Meter<'a> {
    pub(crate) fn new(budget: &'a Budget) -> Self {
        Meter { budget, pending: 0, bytes: 0 }
    }

    /// One unit of matching work (about as costly as a VM instruction).
    #[inline]
    pub(crate) fn tick(&mut self) -> mlua::Result<()> {
        self.pending += 1;
        if self.pending >= METER_FLUSH { self.flush() } else { Ok(()) }
    }

    /// Copying or scanning `n` bytes.
    pub(crate) fn bytes(&mut self, n: usize) -> mlua::Result<()> {
        self.bytes = self.bytes.saturating_add(n as u64);
        self.pending += self.bytes / BYTES_PER_UNIT;
        self.bytes %= BYTES_PER_UNIT;
        if self.pending >= METER_FLUSH { self.flush() } else { Ok(()) }
    }

    pub(crate) fn flush(&mut self) -> mlua::Result<()> {
        let units = std::mem::take(&mut self.pending);
        if units == 0 { Ok(()) } else { self.budget.charge(units) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charging_past_the_budget_is_sticky_until_rearmed() {
        let budget = Budget::new();
        budget.arm(1000);
        assert!(budget.charge(999).is_ok());
        assert!(budget.charge(1).is_err());
        assert_eq!(budget.exhaustion(), Some(Exhaustion::Instructions));
        assert!(budget.check().is_err());
        assert!(budget.charge(0).is_err());
        budget.arm(1000);
        assert!(budget.check().is_ok());
    }

    #[test]
    fn zero_means_unlimited() {
        let budget = Budget::new();
        budget.arm(0);
        for _ in 0..1000 {
            budget.on_hook(HOOK_STEP).expect("unlimited");
        }
    }

    #[test]
    fn deadline_trips_the_hook() {
        let budget = Budget::new();
        budget.arm(u32::MAX);
        budget.deadline.store(0, Relaxed);
        assert!(budget.on_hook(HOOK_STEP).is_err());
        assert_eq!(budget.exhaustion(), Some(Exhaustion::Time));
    }

    #[test]
    fn deadline_trips_charges_from_host_functions() {
        let budget = Budget::new();
        budget.arm(u32::MAX);
        budget.deadline.store(0, Relaxed);
        assert!(budget.charge(0).is_err());
        assert_eq!(budget.exhaustion(), Some(Exhaustion::Time));
    }

    #[test]
    fn lua_amounts_are_clamped() {
        let budget = Budget::new();
        budget.arm(1000);
        for free in [0.0, -5.0, f64::NAN, 0.9] {
            budget.charge_lua(free).expect("costs nothing");
        }
        budget.charge_lua(998.5).expect("998 units");
        assert!(budget.charge_lua(f64::INFINITY).is_err());
    }

    #[test]
    fn short_copies_add_up() {
        let budget = Budget::new();
        budget.arm(1000);
        let mut meter = Meter::new(&budget);
        // 64 000 one-byte copies are 1000 units, however they are cut.
        let result = (0..64_000).try_for_each(|_| meter.bytes(1)).and_then(|()| meter.flush());
        assert!(result.is_err());
        assert_eq!(budget.exhaustion(), Some(Exhaustion::Instructions));
    }

    #[test]
    fn disarm_fails_stray_code() {
        let budget = Budget::new();
        budget.arm(1000);
        budget.disarm();
        assert!(budget.on_hook(HOOK_STEP).is_err());
    }

    #[test]
    fn an_unwinding_call_is_disarmed() {
        let budget = Budget::new();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _armed = budget.armed(1000);
            panic!("inside the call");
        }));
        assert!(unwound.is_err());
        assert!(budget.on_hook(HOOK_STEP).is_err());
    }

    #[test]
    fn log_quota() {
        let budget = Budget::new();
        budget.arm(10);
        let permits: Vec<_> = (0..LOG_LINES_PER_CALL + 2).map(|_| budget.log_line()).collect();
        assert!(matches!(permits[0], LogPermit::Emit));
        assert!(matches!(permits[LOG_LINES_PER_CALL as usize - 1], LogPermit::Last));
        assert!(matches!(permits[LOG_LINES_PER_CALL as usize], LogPermit::Suppressed));
    }

    #[test]
    fn host_heap_reservations_are_shared_and_released() {
        let budget = Budget::new();
        budget.reserve(600, 1000).expect("within limit");
        assert!(matches!(budget.reserve(500, 1000), Err(mlua::Error::MemoryError(_))));
        assert!(budget.reserve(usize::MAX, usize::MAX).is_err(), "no overflow");
        budget.reserve(400, 1000).expect("exactly the limit");
        budget.release(1000);
        budget.reserve(1000, 1000).expect("all given back");
    }

    #[test]
    fn nesting_is_bounded_and_released() {
        let budget = Budget::new();
        let mut guards = Vec::new();
        for _ in 0..MAX_NESTING {
            guards.push(budget.enter().expect("within limit"));
        }
        assert!(budget.enter().is_err());
        guards.pop();
        assert!(budget.enter().is_ok());
    }
}
