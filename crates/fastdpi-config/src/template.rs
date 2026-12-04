//! Commented template written by [`crate::ProfileStore::create`].

/// Quotes `s` as a TOML basic string.
fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

/// Commented examples of every section. Each example line is `# ` followed
/// by valid TOML, so uncommenting a section yields a working override.
const EXAMPLES: &str = r#"# --- Which processes are affected -----------------------------------------
# [scope]
# mode = "apps"                        # "global" (every process) or "apps"
# apps = ["chrome.exe", "Discord*"]    # file names; a trailing * is a prefix
# exclude-apps = ["steam.exe"]         # never touched, in both modes

# --- Which destinations are affected --------------------------------------
# [targets]
# all = false                          # true = every hostname
# lists = ["discord", "youtube"]       # built-in lists or files in lists/
# domains = ["example.com"]            # inline patterns (subdomains included)
# exclude = ["bank.example"]           # never touched
# auto-hostlist = true                 # learn blocked hosts automatically

# --- HTTPS: strategy chain for the TLS ClientHello ------------------------
# [tls]
# enabled = true
# ports = "443"
# strategy = "fake(ttl=auto) disorder(2)"
# fallback = ["fake(fooling=badseq|badsum) disorder(2)", "fakedsplit(midsni, fooling=md5sig)"]

# --- Plain HTTP ------------------------------------------------------------
# [http]
# enabled = true
# ports = "80"
# strategy = "hostcase split(host+1)"
# fallback = ["hostmixcase hostspace split(method+2)"]

# --- QUIC / HTTP3 ----------------------------------------------------------
# [quic]
# enabled = true
# action = "block"                     # "pass", "block" or "desync"
# strategy = "fake(repeat=6)"          # used when action = "desync"

# --- Voice (Discord, WebRTC) -----------------------------------------------
# [voice]
# enabled = true
# discord = true
# stun = true
# ports = "19294-19344, 50000-65535"

# --- DNS -------------------------------------------------------------------
# [dns]
# mode = "redirect"                    # "off" or "redirect"
# upstream = "77.88.8.8:1253"
# upstream-v6 = "[2a02:6b8::feed:0ff]:1253"
# only-targets = true

# --- Smart (auto) mode -----------------------------------------------------
# [auto]
# enabled = true
# learn = true
# fail-threshold = 2                   # failures before escalating a host
# window = 120                         # seconds

# --- Anti-cheat safety -----------------------------------------------------
# [anticheat]
# mode = "pause"                       # "off" or "pause"
# unload-driver = true
# resume-delay = 10                    # seconds after the game exits
# processes = ["EasyAntiCheat.exe", "BEService.exe"]

# --- Plugins (<root>/plugins/<name>.lua) -----------------------------------
# [plugins]
# enabled = ["my-plugin"]
#
# [plugins.settings.my-plugin]
# greeting = "hello"

# --- Engine tuning ---------------------------------------------------------
# [advanced]
# workers = 2                          # 1-16
# fallback-ttl = 5                     # 1-64
"#;

/// Template for a new profile `name` extending `base`.
pub(crate) fn render(name: &str, base: &str, description: &str) -> String {
    let description = description.replace(['\r', '\n'], " ");
    format!(
        "# fastdpi profile \"{name}\"\n\
         #\n\
         # Only the keys set here override the base profile; everything else is\n\
         # inherited from \"{base}\" (see `fastdpi profile show {base}`). Tables merge\n\
         # key by key, lists and single values replace the inherited ones.\n\
         # Uncomment and edit the examples below as needed.\n\
         \n\
         extends = {base_q}\n\
         description = {description_q}\n\
         \n\
         {EXAMPLES}",
        base_q = toml_string(base),
        description_q = toml_string(description.trim()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScopeMode, parse_profile};

    /// Uncomments every example line (`# key = ...` / `# [table]`).
    fn uncomment_examples(text: &str) -> String {
        text.lines()
            .map(|line| match line.strip_prefix("# ") {
                Some(rest)
                    if rest.starts_with('[')
                        || rest
                            .split_once(" = ")
                            .is_some_and(|(k, _)| !k.contains(' ')) =>
                {
                    rest.to_owned()
                }
                _ => line.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn template_parses_as_is() {
        let text = render("mine", "turkey", "My \"quoted\" profile\nsecond line");
        let p = parse_profile(&text, "template").unwrap();
        assert_eq!(p.extends.as_deref(), Some("turkey"));
        assert_eq!(p.description, "My \"quoted\" profile second line");
    }

    #[test]
    fn every_example_is_valid_toml_for_the_profile_schema() {
        let text = uncomment_examples(&render("mine", "default", "x"));
        let p =
            parse_profile(&text, "uncommented template").unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(p.scope.mode, ScopeMode::Apps);
        assert_eq!(p.targets.domains, vec!["example.com".to_owned()]);
        assert_eq!(p.plugins.enabled, vec!["my-plugin".to_owned()]);
        assert!(p.plugins.settings.contains_key("my-plugin"));
        assert!(p.dns.upstream_v6.is_some());
        assert!(
            p.validate_structure().is_ok(),
            "{:?}",
            p.validate_structure()
        );
        // Every section appears in the examples.
        for section in [
            "scope",
            "targets",
            "tls",
            "http",
            "quic",
            "voice",
            "dns",
            "auto",
            "anticheat",
            "plugins",
            "advanced",
        ] {
            assert!(
                text.contains(&format!("\n[{section}]\n")),
                "missing [{section}] example"
            );
        }
    }
}
