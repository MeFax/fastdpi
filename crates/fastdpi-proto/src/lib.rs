//! First-flight protocol parsers used by the fastdpi engine.
//!
//! Every parser here works on the *payload* of a single transport segment or
//! datagram as captured on the wire. Parsers must be panic free, must not
//! allocate on the rejection path, and must tolerate truncation (a TLS
//! ClientHello is frequently split across two TCP segments; whatever is
//! available is reported and `complete` says whether the message was whole).
//!
//! Offsets reported by parsers are always relative to the start of the given
//! payload slice.

// Parsers see attacker-controlled bytes, so every slice access goes through
// `get` and friends; a panic here would take a packet worker down.
#![deny(clippy::indexing_slicing)]
#![forbid(unsafe_code)]

pub mod dns;
pub mod http;
pub mod l7;
pub mod quic;
pub mod tls;

mod rng;
mod wire;

pub use l7::{L7, Protocol, inspect};

/// Errors shared by all parsers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    #[error("payload is not {0}")]
    NotMatching(&'static str),
    #[error("payload is truncated")]
    Truncated,
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("decryption failed")]
    Decrypt,
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
}
