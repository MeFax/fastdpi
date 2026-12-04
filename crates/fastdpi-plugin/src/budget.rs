//! Per-call execution budget shared by the VM hook, the pattern matcher
//! and the `pcall` wrappers.
//!
//! The host is single-threaded, but everything installed into the Lua state
//! must be `Send`, hence atomics (all `Relaxed`: there is no cross-thread
//! ordering to establish).

use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// The VM hook fires every this many instructions. Lua C functions cannot
/// be interrupted, so this also bounds how many expensive C calls (copying
/// strings near the memory cap, say) can run between two deadline checks.
///
/// A small step is cheap: an installed count hook already routes every
/// instruction through `luaG_traceexec` (about 2x on tight loops, whatever
/// the step), and each firing adds well under 0.1 µs on top.
pub(crate) const HOOK_STEP: u32 = 256;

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

    /// Ends a call: any Lua code that runs before the next `arm` fails.
    pub(crate) fn disarm(&self) {
        self.remaining.store(0, Relaxed);
        self.exhausted.store(1, Relaxed);
    }

    /// Called by the VM hook every `step` instructions.
    pub(crate) fn on_hook(&self, step: u32) -> mlua::Result<()> {
        self.charge(u64::from(step))?;
        if self.elapsed_nanos() > self.deadline.load(Relaxed) {
            self.exhausted.store(2, Relaxed);
            return Err(self.error());
        }
        Ok(())
    }

    /// Spends `units` of instruction budget on work done outside the VM.
    pub(crate) fn charge(&self, units: u64) -> mlua::Result<()> {
        self.check()?;
        let units = i64::try_from(units).unwrap_or(i64::MAX);
        let before = self.remaining.fetch_sub(units, Relaxed);
        if before <= units {
            self.exhausted.store(1, Relaxed);
            return Err(self.error());
        }
        Ok(())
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
        let what = match self.exhaustion() {
            Some(Exhaustion::Time) => "time",
            _ => "instruction",
        };
        mlua::Error::runtime(format!("plugin exceeded its {what} budget"))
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
}

const METER_FLUSH: u64 = 256;

impl<'a> Meter<'a> {
    pub(crate) fn new(budget: &'a Budget) -> Self {
        Meter { budget, pending: 0 }
    }

    /// One unit of matching work (about as costly as a VM instruction).
    #[inline]
    pub(crate) fn tick(&mut self) -> mlua::Result<()> {
        self.pending += 1;
        if self.pending >= METER_FLUSH { self.flush() } else { Ok(()) }
    }

    /// Copying or scanning `n` bytes; memcpy-speed work is cheap per byte.
    pub(crate) fn bytes(&mut self, n: usize) -> mlua::Result<()> {
        self.pending += (n / 64) as u64;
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
    fn disarm_fails_stray_code() {
        let budget = Budget::new();
        budget.arm(1000);
        budget.disarm();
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
