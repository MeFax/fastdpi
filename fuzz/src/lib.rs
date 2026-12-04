//! Fuzz targets for fastdpi, in the cargo-fuzz layout.
//!
//! The target bodies are plain functions in [`targets`], so they also build
//! on the stable toolchain: `crates/fastdpi-policy/tests/fuzz_targets.rs`
//! includes these files and replays every target over its seed corpus
//! (`fuzz/corpus/<target>/`) and deterministic mutations of it ([`mutate`])
//! on every `cargo test`. Coverage-guided runs need nightly and cargo-fuzz:
//!
//! ```text
//! cargo +nightly fuzz run <target> -- -max_total_time=60
//! ```

pub mod mutate;
pub mod replay;
pub mod targets;
