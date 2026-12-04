//! Text of a new user profile created by `fastdpi profile new`.

/// A profile that only `extends` its base, followed by the most common
/// overrides as comments so users can uncomment what they need.
pub(crate) fn new_profile(name: &str, base: &str, description: &str) -> String {
    // toml::Value's Display produces a correctly quoted and escaped string.
    let quote = |s: &str| toml::Value::String(s.to_string()).to_string();
    format!(
        r#"# fastdpi profile "{name}"
#
# Only the keys set here override the base profile; everything else is
# inherited from "{base}". Show the full result with:
#   fastdpi profile show {name}

extends = {base_q}
description = {description_q}

# Which programs are affected: "global" (all) or "apps" (only `apps`).
# [scope]
# mode = "apps"
# apps = ["chrome.exe", "msedge.exe", "Discord*"]
# exclude-apps = ["steam.exe"]

# Which sites are affected. Lists: discord, youtube, twitter, telegram,
# roblox, tr-blocked, ... or a file name in the lists folder.
# [targets]
# all = false
# lists = ["discord", "youtube"]
# domains = ["example.com", "*.example.net"]
# exclude = ["bank.example"]
# ips = ["203.0.113.0/24"]   # destinations without a usable host name
# ip-lists = ["my-ips"]      # lists/my-ips.txt, one address or CIDR per line
# auto-hostlist = true

# HTTPS. Find a strategy that works on your network with: fastdpi auto <site>
# [tls]
# strategy = "fake(ttl=auto) disorder(2)"
# fallback = ["fake(fooling=badseq) disorder(1, midsni)"]

# QUIC (HTTP/3): "pass", "block" or "desync".
# [quic]
# action = "block"

# Other strategies for some hosts: the first rule that matches a host wins,
# the sections above handle the rest. Repeat [[rules]] for more groups.
# [[rules]]
# name = "discord"
# lists = ["discord"]
# tls.strategy = "fake(fooling=badseq) disorder(1, midsld)"
# tls.fallback = ["fakeddisorder(sni+1, fooling=badseq)"]

# Send plain DNS to a resolver on a non-standard port.
# [dns]
# mode = "redirect"
# upstream = "77.88.8.8:1253"
"#,
        base_q = quote(base),
        description_q = quote(description),
    )
}
