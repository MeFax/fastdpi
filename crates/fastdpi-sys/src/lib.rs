//! Windows system integration used by the engine and the CLI.
//!
//! Every module compiles on non-Windows targets; there the functions return
//! `None` / `false` / `io::ErrorKind::Unsupported` as appropriate so the
//! portable crates and tests keep working.

pub mod admin;
pub mod console;
pub mod fsacl;
pub mod hotkey;
pub mod netstat;
pub mod pipe;
pub mod process;
pub mod service;
