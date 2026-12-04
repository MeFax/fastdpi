//! Built-in, curated host lists embedded in the binary.
//!
//! Each list lives in `crates/fastdpi-hostlist/lists/<name>.txt` and is
//! embedded with `include_str!`. Lists should cover the service's web,
//! API, CDN, media and voice domains.
//!
//! Composite lists (`common`, `tr-blocked`, `ru-blocked`) are built at
//! compile time by appending the per-service lists to the composite's own
//! file, so every domain is written down exactly once.

/// A built-in list.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinList {
    /// Short identifier used in profiles (`lists = ["discord"]`).
    pub name: &'static str,
    /// One-line human-readable summary.
    pub description: &'static str,
    /// List-file syntax content.
    pub content: &'static str,
}

/// Embeds `lists/<name>.txt`.
macro_rules! list_file {
    ($name:literal) => {
        include_str!(concat!("../lists/", $name, ".txt"))
    };
}

/// Embeds `lists/<first>.txt` followed by every other named list, each
/// separated by a newline so a file without a final newline cannot glue
/// two entries together.
macro_rules! composite {
    ($first:literal $(, $part:literal)+ $(,)?) => {
        concat!(
            include_str!(concat!("../lists/", $first, ".txt")),
            $("\n", include_str!(concat!("../lists/", $part, ".txt")),)+
        )
    };
}

static ALL: [BuiltinList; 10] = [
    BuiltinList {
        name: "cloudflare-ech",
        description: "Cloudflare Encrypted Client Hello outer server name",
        content: list_file!("cloudflare-ech"),
    },
    BuiltinList {
        name: "common",
        description: "Popular services: Discord, YouTube, Roblox, Twitter/X, Telegram, Wattpad",
        content: composite!(
            "common", "discord", "youtube", "roblox", "twitter", "telegram", "wattpad"
        ),
    },
    BuiltinList {
        name: "discord",
        description: "Discord website, API, gateway, CDN, media proxy and voice signalling",
        content: list_file!("discord"),
    },
    BuiltinList {
        name: "roblox",
        description: "Roblox website, APIs and CDN",
        content: list_file!("roblox"),
    },
    BuiltinList {
        name: "ru-blocked",
        description: "Services commonly reported blocked or throttled in Russia",
        content: composite!(
            "ru-blocked",
            "youtube",
            "discord",
            "twitter",
            "cloudflare-ech"
        ),
    },
    BuiltinList {
        name: "telegram",
        description: "Telegram Web, public links, Telegraph and desktop updates",
        content: list_file!("telegram"),
    },
    BuiltinList {
        name: "tr-blocked",
        description: "Services commonly reported blocked in Turkey",
        content: composite!("tr-blocked", "discord", "roblox", "wattpad"),
    },
    BuiltinList {
        name: "twitter",
        description: "Twitter / X website, API, media and t.co links",
        content: list_file!("twitter"),
    },
    BuiltinList {
        name: "wattpad",
        description: "Wattpad website, API, images and short links",
        content: list_file!("wattpad"),
    },
    BuiltinList {
        name: "youtube",
        description: "YouTube website, players, API, video streams and thumbnails",
        content: list_file!("youtube"),
    },
];

/// All built-in lists, sorted by name. Expected at minimum:
/// `discord`, `youtube`, `roblox`, `twitter`, `telegram`, `wattpad`,
/// `cloudflare-ech`, `tr-blocked` (services commonly blocked in Turkey),
/// `ru-blocked` (common in Russia) and `common` (union of the popular ones).
pub fn all() -> &'static [BuiltinList] {
    &ALL
}

/// Looks up a built-in list by name (case-insensitive).
pub fn get(name: &str) -> Option<&'static BuiltinList> {
    all().iter().find(|l| l.name.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostList;

    #[test]
    fn sorted_and_unique() {
        let names: Vec<&str> = all().iter().map(|l| l.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
    }

    #[test]
    fn lookup_is_case_insensitive() {
        assert_eq!(get("Discord").map(|l| l.name), Some("discord"));
        assert_eq!(get("TR-BLOCKED").map(|l| l.name), Some("tr-blocked"));
        assert!(get("nope").is_none());
        assert!(get("").is_none());
    }

    #[test]
    fn composites_contain_their_parts() {
        let parts: &[(&str, &[&str])] = &[
            (
                "common",
                &[
                    "discord", "youtube", "roblox", "twitter", "telegram", "wattpad",
                ],
            ),
            ("tr-blocked", &["discord", "roblox", "wattpad"]),
            (
                "ru-blocked",
                &["youtube", "discord", "twitter", "cloudflare-ech"],
            ),
        ];
        for (composite, members) in parts {
            let mut whole = HostList::new();
            whole.load_builtin(composite).unwrap();
            for member in *members {
                let mut part = HostList::new();
                part.load_builtin(member).unwrap();
                for p in part.patterns() {
                    assert!(whole.contains(&p), "{composite} lacks {p} from {member}");
                }
            }
        }
    }
}
