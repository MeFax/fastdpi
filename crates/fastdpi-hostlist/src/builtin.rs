//! Built-in, curated host lists embedded in the binary.
//!
//! Each list lives in `crates/fastdpi-hostlist/lists/<name>.txt` and is
//! embedded with `include_str!`. Lists should cover the service's web,
//! API, CDN, media and voice domains.
//!
//! `common`, `tr-blocked` and `ru-blocked` are compositions: their file
//! holds a header (and, for the regional lists, region-specific entries),
//! and the member service lists are appended at compile time.

/// A built-in list.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinList {
    /// Short identifier used in profiles (`lists = ["discord"]`).
    pub name: &'static str,
    pub description: &'static str,
    /// List-file syntax content.
    pub content: &'static str,
}

/// Embeds `lists/<name>.txt`.
macro_rules! list {
    ($name:literal) => {
        include_str!(concat!("../lists/", $name, ".txt"))
    };
}

/// Embeds `lists/<name>.txt` followed by the named member lists. The
/// newlines keep a file without a final newline from merging into the next.
macro_rules! composite {
    ($name:literal: $($member:literal),+ $(,)?) => {
        concat!(list!($name), $("\n", list!($member)),+)
    };
}

static ALL: &[BuiltinList] = &[
    BuiltinList {
        name: "cloudflare-ech",
        description: "Cloudflare Encrypted Client Hello outer name (cloudflare-ech.com)",
        content: list!("cloudflare-ech"),
    },
    BuiltinList {
        name: "common",
        description: "Popular services: discord, youtube, twitter, telegram and roblox",
        content: composite!("common": "discord", "youtube", "twitter", "telegram", "roblox"),
    },
    BuiltinList { name: "discord", description: "Discord web, API, CDN, media and voice", content: list!("discord") },
    BuiltinList { name: "roblox", description: "Roblox site, APIs and CDN", content: list!("roblox") },
    BuiltinList {
        name: "ru-blocked",
        description: "Services commonly blocked or throttled in Russia",
        content: composite!(
            "ru-blocked": "youtube", "discord", "twitter", "telegram", "roblox", "cloudflare-ech"
        ),
    },
    BuiltinList { name: "telegram", description: "Telegram web, links, Telegraph and CDN", content: list!("telegram") },
    BuiltinList {
        name: "tr-blocked",
        description: "Services commonly blocked in Turkey",
        content: composite!("tr-blocked": "discord", "roblox", "wattpad"),
    },
    BuiltinList {
        name: "twitter",
        description: "Twitter / X site, short links, media and live video",
        content: list!("twitter"),
    },
    BuiltinList { name: "wattpad", description: "Wattpad site and short links", content: list!("wattpad") },
    BuiltinList {
        name: "youtube",
        description: "YouTube site, embeds, images, video CDN and app API",
        content: list!("youtube"),
    },
];

/// All built-in lists, sorted by name. Expected at minimum:
/// `discord`, `youtube`, `roblox`, `twitter`, `telegram`, `wattpad`,
/// `cloudflare-ech`, `tr-blocked` (services commonly blocked in Turkey),
/// `ru-blocked` (common in Russia) and `common` (union of the popular ones).
pub fn all() -> &'static [BuiltinList] {
    ALL
}

/// Looks up a built-in list by name (case-insensitive).
pub fn get(name: &str) -> Option<&'static BuiltinList> {
    all().iter().find(|l| l.name.eq_ignore_ascii_case(name))
}
