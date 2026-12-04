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
//!   (GoodbyeDPI `-5`/`-9` equivalents first).
//! * `discord`    – apps scope (Discord*.exe + browsers), discord list,
//!   voice enabled.
//! * `browsers`   – apps scope limited to common browsers, all targets with
//!   auto-hostlist.
//! * `minimal`    – least invasive: `split(1)` only, no fakes, no QUIC
//!   blocking.
//! * `aggressive` – all hosts, multi-fake + disorder, QUIC block.
//! * `game-safe`  – apps scope (browsers + Discord only), strict anti-cheat
//!   pause with driver unload, never global.

/// Executable names that trigger the anti-cheat pause by default.
///
/// Only processes that run *while a protected game is running* belong here
/// (anti-cheat game services and game executables), never always-on
/// services, otherwise fastdpi would be paused permanently on machines that
/// merely have an anti-cheat installed.
pub const ANTICHEAT_PROCESSES: &[&str] = &[
    // Easy Anti-Cheat (Fortnite, Apex Legends, Rust, Elden Ring, ...)
    "EasyAntiCheat.exe",
    "EasyAntiCheat_EOS.exe",
    // BattlEye (PUBG, Rainbow Six Siege, DayZ, Arma, ...)
    "BEService.exe",
    "BEService_x64.exe",
    // EA Javelin anti-cheat (Battlefield, EA FC, ...)
    "EAAntiCheat.GameService.exe",
    // Riot Vanguard protected games (vgc itself may run permanently)
    "VALORANT-Win64-Shipping.exe",
    "League of Legends.exe",
    // FACEIT anti-cheat client
    "FACEIT.exe",
    // nProtect GameGuard / XIGNCODE3 / Tencent ACE
    "GameMon.des",
    "GameMon64.des",
    "xxd-0.xem",
    "SGuard64.exe",
];

/// Embedded built-in profile sources, sorted by name.
static PROFILES: &[(&str, &str)] = &[
    ("aggressive", include_str!("../profiles/aggressive.toml")),
    ("browsers", include_str!("../profiles/browsers.toml")),
    ("default", include_str!("../profiles/default.toml")),
    ("discord", include_str!("../profiles/discord.toml")),
    ("game-safe", include_str!("../profiles/game-safe.toml")),
    ("minimal", include_str!("../profiles/minimal.toml")),
    ("turkey", include_str!("../profiles/turkey.toml")),
];

/// `(name, toml source)` of every built-in profile, sorted by name.
pub fn profiles() -> &'static [(&'static str, &'static str)] {
    PROFILES
}

/// Names of every built-in profile, sorted.
pub fn names() -> impl Iterator<Item = &'static str> {
    PROFILES.iter().map(|(n, _)| *n)
}

/// Executable names of the common web browsers (as used by the `browsers`,
/// `discord` and `game-safe` profiles).
pub const BROWSER_PROCESSES: &[&str] = &[
    "chrome.exe",
    "chromium.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "yandex.exe",
    "browser.exe",
    "zen.exe",
    "librewolf.exe",
    "waterfox.exe",
    "floorp.exe",
    "thorium.exe",
    "arc.exe",
];

/// Executable names of the Discord desktop clients. Squirrel's generic
/// `Update.exe` is deliberately not included.
pub const DISCORD_PROCESSES: &[&str] = &[
    "Discord.exe",
    "DiscordPTB.exe",
    "DiscordCanary.exe",
    "DiscordDevelopment.exe",
];

/// Built-in profile source by name.
pub fn get(name: &str) -> Option<&'static str> {
    profiles().iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}
