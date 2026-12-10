//! The control-pipe protocol of the `fastdpi` command and its release
//! format, as a library so the fuzz targets in `fuzz/`, the release tool
//! (`examples/release-sign.rs`) and the tests can reach them. Not an API: the
//! program is `main.rs`, and this changes with it.

#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod ipc;
#[doc(hidden)]
pub mod release;
