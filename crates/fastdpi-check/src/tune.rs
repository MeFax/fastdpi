//! Strategy auto-tuner ("blockcheck").
//!
//! The tuner is engine-agnostic: the caller provides a [`BypassController`]
//! that makes the given strategy active for the *tuner's own* connections
//! (the CLI restricts the engine scope to its own PID, so the rest of the
//! system is unaffected while tuning).

use crate::{CheckOptions, ProbeOutcome};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

/// Applies strategies for the duration of a tuning run.
pub trait BypassController {
    /// Activate `strategy` (DSL text) for TLS (or HTTP when tuning HTTP).
    fn apply(&mut self, strategy: &str) -> anyhow::Result<()>;
    /// Disable any bypass (baseline measurement).
    fn clear(&mut self) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TuneProtocol {
    Tls,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneOptions {
    /// Domains that must become reachable.
    pub domains: Vec<String>,
    /// Candidate strategies (DSL), tried in order.
    pub candidates: Vec<String>,
    pub protocol: TuneProtocol,
    /// Probes per domain per candidate (all must succeed).
    pub attempts: u32,
    pub timeout: Duration,
    /// Stop at the first candidate that passes every domain.
    pub stop_at_first: bool,
    /// Check options used for the baseline / address resolution.
    pub check: CheckOptions,
}

/// Progress callbacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuneProgress {
    Resolving { domain: String },
    Baseline { domain: String, outcome: ProbeOutcome },
    Candidate { index: usize, total: usize, strategy: String },
    Probe { strategy: String, domain: String, outcome: ProbeOutcome },
    CandidateDone { strategy: String, successes: u32, total: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateResult {
    pub strategy: String,
    pub successes: u32,
    pub total: u32,
    pub avg_latency_ms: Option<u64>,
}

impl CandidateResult {
    pub fn passed(&self) -> bool {
        self.total > 0 && self.successes == self.total
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuneReport {
    /// Trusted address used per domain.
    pub targets: Vec<(String, Option<IpAddr>)>,
    /// Domains that were already reachable without bypass.
    pub already_ok: Vec<String>,
    pub results: Vec<CandidateResult>,
    /// Best candidate: passes everything, then lowest latency, then earliest.
    pub best: Option<String>,
    /// Up to 3 runners-up that also passed (for fallback chains).
    pub alternatives: Vec<String>,
}

/// Runs the tuner. Resolves each domain once via DoH (fallback alt DNS,
/// then system), measures a baseline with `ctrl.clear()`, then for each
/// candidate calls `ctrl.apply()` and probes every still-blocked domain.
/// Always calls `ctrl.clear()` before returning. Errors from the controller
/// for one candidate mark that candidate as failed and continue.
pub fn tune(ctrl: &mut dyn BypassController, opts: &TuneOptions, progress: &mut dyn FnMut(TuneProgress)) -> TuneReport {
    let _ = (ctrl, opts, progress);
    todo!("fastdpi-check: tune::tune")
}
