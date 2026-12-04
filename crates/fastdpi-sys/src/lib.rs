//! Windows system integration used by the engine and the CLI.
//!
//! Every module compiles on non-Windows targets; there the functions return
//! `None` / `false` / `io::ErrorKind::Unsupported` as appropriate so the
//! portable crates and tests keep working.

pub mod admin;
pub mod console;
pub mod datadir;
pub mod fsacl;
pub mod hotkey;
pub mod install;
pub mod localtime;
pub mod netif;
pub mod netstat;
pub mod pipe;
pub mod process;
pub mod service;

#[cfg(windows)]
mod cmdline;
#[cfg(windows)]
mod win;

/// The error every fallible function returns on non-Windows targets.
#[cfg(not(windows))]
pub(crate) fn unsupported() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, "only available on Windows")
}
