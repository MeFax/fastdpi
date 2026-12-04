//! The control-pipe protocol of the `fastdpi` command, as a library so the
//! fuzz targets in `fuzz/` and the tests can reach it. Not an API: the
//! program is `main.rs`, and this changes with it.

#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod ipc;
