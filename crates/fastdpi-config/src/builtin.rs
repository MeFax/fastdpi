//! Built-in profiles and constants.
//!
//! Profiles are embedded from `crates/fastdpi-config/profiles/<name>.toml`.
//! Required built-ins:
//!
//! * `default`    – balanced: global scope, curated lists + auto-hostlist,
//!   TLS `fake(ttl=auto) disorder(2)` with a fallback chain, QUIC block for
//!   targets, DNS off, auto on, anti-cheat pause on.
//! * `turkey`     – tuned for Turkish ISPs: DNS redirect to 77.88.8.8:1253,
//!   `tr-blocked` + `discord` + `roblox` lists, Turkish-proven chain
//!   (GoodbyeDPI `-5`/`-9` equivalents first), and `[[rules]]` that give
//!   Discord and Roblox chains of their own.
//! * `discord`    – apps scope (Discord*.exe + browsers), discord list,
//!   voice enabled.
//! * `browsers`   – apps scope limited to common browsers, all targets with
//!   auto-hostlist.
//! * `minimal`    – least invasive: `split(1)` only, no fakes, no QUIC
//!   blocking.
//! * `aggressive` – all hosts, multi-fake + disorder, QUIC block.
//! * `game-safe`  – apps scope (browsers + Discord only), strict anti-cheat
//!   pause with driver unload, never global.
//! * `universal`  – every host, GoodbyeDPI-style (measured in Turkey only):
//!   a low-TTL MD5-signed fake first (meant to spare servers that are not
//!   blocked; in the field it partly broke two of them, see
//!   `docs/field-tests.md`), the other kinds behind it for auto mode, DNS
//!   redirect to OpenDNS:5353.

/// What a built-in anti-cheat entry names, which decides how the engine's
/// anti-cheat guard matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AntiCheatKind {
    /// An anti-cheat service. It runs as SYSTEM (or elevated) from a folder
    /// only administrators can change, so the guard only counts a process by
    /// that name that does too: a copy renamed by a standard user does not
    /// pause the engine.
    Service,
    /// A protected game's own executable. Game clients run unelevated from
    /// folders standard users can change (`C:\Riot Games` inherits Modify
    /// for Authenticated Users from `C:\`), so these match by name alone:
    /// a false pause only stops the bypass for a while, a missed one can get
    /// an account flagged.
    Game,
}

/// Executables that trigger the anti-cheat pause by default, and their
/// kind (see [`AntiCheatKind`]).
///
/// Only processes that run *while a protected game is running* belong here
/// (anti-cheat game services and game executables), never always-on
/// services, otherwise fastdpi would be paused permanently on machines that
/// merely have an anti-cheat installed.
pub const ANTICHEAT_ENTRIES: &[(&str, AntiCheatKind)] = &[
    // Easy Anti-Cheat (Fortnite, Apex Legends, Rust, Elden Ring, ...)
    ("EasyAntiCheat.exe", AntiCheatKind::Service),
    ("EasyAntiCheat_EOS.exe", AntiCheatKind::Service),
    // BattlEye (PUBG, Rainbow Six Siege, DayZ, Arma, ...)
    ("BEService.exe", AntiCheatKind::Service),
    ("BEService_x64.exe", AntiCheatKind::Service),
    // EA Javelin anti-cheat (Battlefield, EA FC, ...)
    ("EAAntiCheat.GameService.exe", AntiCheatKind::Service),
    // Riot Vanguard protected games (vgc itself may run permanently)
    ("VALORANT-Win64-Shipping.exe", AntiCheatKind::Game),
    ("League of Legends.exe", AntiCheatKind::Game),
    // FACEIT anti-cheat client
    ("FACEIT.exe", AntiCheatKind::Game),
    // nProtect GameGuard / XIGNCODE3 / Tencent ACE
    ("GameMon.des", AntiCheatKind::Service),
    ("GameMon64.des", AntiCheatKind::Service),
    ("xxd-0.xem", AntiCheatKind::Service),
    ("SGuard64.exe", AntiCheatKind::Service),
];

/// The names of [`ANTICHEAT_ENTRIES`], in order: the default `processes`.
pub fn anticheat_processes() -> impl Iterator<Item = &'static str> {
    ANTICHEAT_ENTRIES.iter().map(|(name, _)| *name)
}

/// The kind of the built-in entry `name` is exactly (case-insensitive),
/// if any. Patterns and other names are not built-in entries.
pub fn anticheat_kind(name: &str) -> Option<AntiCheatKind> {
    ANTICHEAT_ENTRIES.iter().find(|(entry, _)| entry.eq_ignore_ascii_case(name.trim())).map(|(_, kind)| *kind)
}

/// `(name, toml source)` of every built-in profile, sorted by name.
pub fn profiles() -> &'static [(&'static str, &'static str)] {
    const PROFILES: &[(&str, &str)] = &[
        ("aggressive", include_str!("../profiles/aggressive.toml")),
        ("browsers", include_str!("../profiles/browsers.toml")),
        ("default", include_str!("../profiles/default.toml")),
        ("discord", include_str!("../profiles/discord.toml")),
        ("game-safe", include_str!("../profiles/game-safe.toml")),
        ("minimal", include_str!("../profiles/minimal.toml")),
        ("turkey", include_str!("../profiles/turkey.toml")),
        ("universal", include_str!("../profiles/universal.toml")),
    ];
    PROFILES
}

/// Built-in profile source by name.
pub fn get(name: &str) -> Option<&'static str> {
    profiles().iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anticheat_kinds() {
        assert_eq!(anticheat_kind("easyanticheat.EXE"), Some(AntiCheatKind::Service));
        assert_eq!(anticheat_kind("SGuard64.exe"), Some(AntiCheatKind::Service));
        assert_eq!(anticheat_kind("VALORANT-Win64-Shipping.exe"), Some(AntiCheatKind::Game));
        assert_eq!(anticheat_kind("League of Legends.exe"), Some(AntiCheatKind::Game));
        assert_eq!(anticheat_kind("FACEIT.exe"), Some(AntiCheatKind::Game));
        assert_eq!(anticheat_kind("EasyAntiCheat*"), None, "patterns are not entries");
        assert_eq!(anticheat_kind("chrome.exe"), None);
        assert_eq!(anticheat_processes().count(), ANTICHEAT_ENTRIES.len());
    }
}
