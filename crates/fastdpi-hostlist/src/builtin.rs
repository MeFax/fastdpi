//! Built-in, curated host lists embedded in the binary.
//!
//! Each list lives in `crates/fastdpi-hostlist/lists/<name>.txt` and is
//! embedded with `include_str!`. Lists should cover the service's web,
//! API, CDN, media and voice domains.

/// A built-in list.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinList {
    /// Short identifier used in profiles (`lists = ["discord"]`).
    pub name: &'static str,
    pub description: &'static str,
    /// List-file syntax content.
    pub content: &'static str,
}

/// All built-in lists, sorted by name. Expected at minimum:
/// `discord`, `youtube`, `roblox`, `twitter`, `telegram`, `wattpad`,
/// `cloudflare-ech`, `tr-blocked` (services commonly blocked in Turkey),
/// `ru-blocked` (common in Russia) and `common` (union of the popular ones).
pub fn all() -> &'static [BuiltinList] {
    todo!("fastdpi-hostlist: builtin::all")
}

/// Looks up a built-in list by name (case-insensitive).
pub fn get(name: &str) -> Option<&'static BuiltinList> {
    all().iter().find(|l| l.name.eq_ignore_ascii_case(name))
}
