//! `fastdpi learned`: what auto mode has learned per host.

use crate::cli::LearnedArgs;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::elevate;
use crate::ipc::Request;
use crate::timefmt;
use crate::ui::{self, Glyph, TableBuilder, Tone};
use anyhow::Context as _;
use fastdpi_config::Profile;
use fastdpi_policy::{LearnedEntry, LearnedStore};
use std::path::Path;

/// Reads the entries of `profile` from `learned.json` without side effects
/// (unlike [`LearnedStore::load`], a corrupt file is left alone). Malformed
/// entries are skipped.
pub fn read_entries(path: &Path, profile: &str) -> anyhow::Result<Vec<LearnedEntry>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("cannot read {}", path.display())));
        }
    };
    let doc: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("{} is not valid JSON", path.display()))?;
    let Some(hosts) = doc
        .get("profiles")
        .and_then(|p| p.get(profile))
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(Vec::new());
    };
    let mut entries: Vec<LearnedEntry> = hosts
        .iter()
        .filter_map(|(host, value)| {
            let mut value = value.clone();
            if let Some(obj) = value.as_object_mut() {
                obj.insert("host".into(), serde_json::Value::String(host.clone()));
                for key in ["level", "successes", "failures", "updated"] {
                    obj.entry(key).or_insert(serde_json::Value::from(0));
                }
                obj.entry("auto_listed")
                    .or_insert(serde_json::Value::Bool(false));
                for key in ["last_success", "last_failure"] {
                    obj.entry(key).or_insert(serde_json::Value::Null);
                }
            }
            serde_json::from_value::<LearnedEntry>(value).ok()
        })
        .collect();
    entries.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(entries)
}

/// Source text of the strategy at `level` of the TLS chain (clamped).
pub fn strategy_at(profile: &Profile, level: usize) -> String {
    let chain: Vec<&str> = profile.tls.chain().map(|s| s.as_str()).collect();
    chain
        .get(level)
        .or(chain.last())
        .map(|s| (*s).to_owned())
        .unwrap_or_default()
}

fn last_seen(e: &LearnedEntry) -> u64 {
    e.last_success
        .into_iter()
        .chain(e.last_failure)
        .chain(std::iter::once(e.updated))
        .max()
        .unwrap_or(0)
}

pub fn run(ctx: &Ctx, args: &LearnedArgs) -> anyhow::Result<()> {
    let mut client = Client::connect()?;
    let daemon_profile = match client.as_mut() {
        Some(c) => Some(c.status()?.profile),
        None => None,
    };
    let profile_name = args
        .profile
        .clone()
        .or_else(|| daemon_profile.clone())
        .unwrap_or_else(|| ctx.default_profile_name());
    // The running engine owns the live state of its own profile.
    let live = client
        .as_mut()
        .filter(|_| daemon_profile.as_deref() == Some(profile_name.as_str()));

    if args.forget.is_some() || args.all {
        let host = args.forget.as_deref().map(|h| {
            fastdpi_hostlist::normalize_host_input(h)
                .unwrap_or_else(|| h.trim().to_ascii_lowercase())
        });
        let message = match live {
            Some(c) => c
                .ok_request(&Request::Forget { host: host.clone() })?
                .unwrap_or_default(),
            None => {
                elevate::ensure_writable(ctx, &ctx.paths.state_dir(), "changing learned state")?;
                let mut store = LearnedStore::load(&ctx.paths.learned_file(), &profile_name)?;
                let removed = match &host {
                    Some(h) => usize::from(store.remove(h)),
                    None => store.clear(),
                };
                store.save()?;
                match (&host, removed) {
                    (Some(h), 0) => format!("{h} was not learned"),
                    (Some(h), _) => format!("forgot {h}"),
                    (None, n) => format!("forgot {}", ui::plural(n, "host", "hosts")),
                }
            }
        };
        println!("{} {message} (profile {profile_name})", ui::mark(Glyph::Ok));
        return Ok(());
    }

    let entries = match live {
        Some(c) => c.learned()?,
        None => read_entries(&ctx.paths.learned_file(), &profile_name)?,
    };
    if ctx.json() {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!(
            "Nothing learned yet for profile {}.",
            ui::bold(&profile_name)
        );
        ui::say(ui::dim(
            "Auto mode records hosts here when their connections fail and it escalates or auto-lists them.",
        ));
        return Ok(());
    }
    let profile = ctx.load_profile(&profile_name).ok();
    let now = timefmt::now_secs();
    let mut table = TableBuilder::new(&[
        "host",
        "level",
        "strategy",
        "ok",
        "fail",
        "auto",
        "last seen",
    ]);
    for e in &entries {
        let strategy = profile
            .as_ref()
            .map(|p| strategy_at(p, e.level))
            .unwrap_or_default();
        table.row(vec![
            table.cell(&e.host, Tone::Bold),
            table.cell(
                e.level.to_string(),
                if e.level > 0 { Tone::Warn } else { Tone::Plain },
            ),
            table.cell(strategy, Tone::Plain),
            table.cell(e.successes.to_string(), Tone::Ok),
            table.cell(
                e.failures.to_string(),
                if e.failures > 0 { Tone::Bad } else { Tone::Dim },
            ),
            table.cell(
                if e.auto_listed { ui::g(Glyph::Ok) } else { "" },
                Tone::Info,
            ),
            table.cell(ui::ago(last_seen(e), now), Tone::Dim),
        ]);
    }
    table.print();
    ui::say(ui::note(&format!(
        "\n{} in profile {profile_name} {} reset with `fastdpi learned --forget <host>` or `--all`",
        ui::plural(entries.len(), "host", "hosts"),
        ui::g(Glyph::Sep)
    )));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_documented_format_leniently() {
        let dir = std::env::temp_dir().join(format!("fastdpi-learned-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("learned.json");
        assert!(read_entries(&path, "turkey").unwrap().is_empty());
        std::fs::write(
            &path,
            r#"{ "version": 1, "profiles": {
                "turkey": {
                  "discord.com": { "level": 1, "auto_listed": false, "successes": 12,
                                   "failures": 0, "last_success": 1764300000,
                                   "last_failure": null, "updated": 1764300000 },
                  "a.com": { "level": 0, "unknown_key": true },
                  "bad.com": { "level": "high" }
                },
                "other": { "x.com": { "level": 3 } } } }"#,
        )
        .unwrap();
        let entries = read_entries(&path, "turkey").unwrap();
        let hosts: Vec<&str> = entries.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(hosts, ["a.com", "discord.com"]);
        assert_eq!(entries[1].level, 1);
        assert_eq!(entries[1].successes, 12);
        assert_eq!(entries[1].last_success, Some(1_764_300_000));
        assert!(read_entries(&path, "missing").unwrap().is_empty());

        std::fs::write(&path, "{ corrupt").unwrap();
        assert!(read_entries(&path, "turkey").is_err());
        // The corrupt file is left in place.
        assert!(path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn strategy_levels_clamp() {
        let p = Profile::default();
        assert_eq!(strategy_at(&p, 0), "fake(ttl=auto) disorder(2)");
        assert_eq!(
            strategy_at(&p, 1),
            "fake(fooling=badseq|badsum) disorder(2)"
        );
        assert_eq!(strategy_at(&p, 99), "fake(ttl=auto, repeat=3) ipfrag(24)");
    }

    #[test]
    fn last_seen_is_the_latest_timestamp() {
        let mut e = LearnedEntry::new("x", 10);
        assert_eq!(last_seen(&e), 10);
        e.last_failure = Some(30);
        e.last_success = Some(20);
        assert_eq!(last_seen(&e), 30);
    }
}
