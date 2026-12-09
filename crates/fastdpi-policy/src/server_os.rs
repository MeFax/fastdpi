//! What a server's SYN-ACK says about its operating system, and keeping
//! MD5-only fakes away from Windows servers.
//!
//! A fake whose only protection is the TCP MD5 option
//! (`fake(fooling=md5sig)`, see [`fastdpi_desync::FakeOpts::md5_only`])
//! opens sites in Turkey that no TTL-limited fake does, because Linux and
//! BSD stacks drop it. Windows does not implement RFC 2385 and takes it as
//! stream data: the fake hello breaks the connection (a fifth of the
//! unblocked sites in the field test, all of them on Windows).
//!
//! The initial TTL of the server's SYN-ACK tells the stacks apart: Windows
//! starts at 128, Linux, BSD, macOS and the CDN front ends at 64, network
//! gear at 255. A SYN-ACK TTL of 65..=128 is taken for Windows, 1..=64 for
//! Unix, anything above 128 for unknown. The guess is per address, from
//! the last SYN-ACK the client confirmed (see `hops`), like the hop
//! estimate. A load balancer or proxy in front of the server answers with
//! its own stack, which is right: it is the endpoint a fake would reach.
//!
//! When the policy picks a level for a connection to an address that looks
//! like Windows, it skips the levels whose strategy sends MD5-only fakes:
//! it takes the next level up without one, else the nearest one below,
//! else none, and the connection passes untouched (a site left blocked is
//! better than one broken). Unknown addresses keep their level. The skip
//! changes nothing that is learned and is no failure; a failure of a
//! connection that used the level skipped to counts as a failure of that
//! level, so the host escalates from there rather than onto the next
//! MD5-only level, which would be skipped to the same place again.

use fastdpi_desync::Strategy;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// The operating system a server's SYN-ACK TTL points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServerOs {
    /// Initial TTL 128: a SYN-ACK TTL of 65..=128.
    Windows,
    /// Initial TTL 64 (Linux, BSD, macOS, CDN front ends): 1..=64.
    Unix,
}

impl ServerOs {
    /// The guess for a SYN-ACK received with `ttl`. None for 0 and above
    /// 128, where the initial TTL was 255 (network gear, some appliances).
    pub fn from_synack_ttl(ttl: u8) -> Option<ServerOs> {
        match ttl {
            1..=64 => Some(ServerOs::Unix),
            65..=128 => Some(ServerOs::Windows),
            _ => None,
        }
    }
}

/// The level of `chain` a Windows server gets instead of `level`: `level`
/// itself or the next one up whose strategy sends no MD5-only fake, else
/// the nearest such level below. None when every level sends one.
pub(crate) fn level_for_windows(chain: &[Arc<Strategy>], level: usize) -> Option<usize> {
    let safe = |l: &usize| !chain[*l].md5_only_fakes();
    (level..chain.len()).find(safe).or_else(|| (0..level.min(chain.len())).rev().find(safe))
}
