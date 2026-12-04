//! `fastdpi learned`: what auto mode has learned, and forgetting it.

use crate::cli::LearnedArgs;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ipc::{Request, Response};
use crate::ui::{self, Tone};
use fastdpi_policy::{LearnedEntry, LearnedStore};

pub fn learned(ctx: &Ctx, args: LearnedArgs) -> anyhow::Result<u8> {
    let forget_host = match &args.forget {
        Some(input) => Some(
            fastdpi_hostlist::normalize_host_input(input)
                .ok_or_else(|| Failure::usage(format!("'{input}' is not a host name")))?,
        ),
        None => None,
    };
    let forgetting = forget_host.is_some() || args.all;
    if let Some(name) = &args.profile {
        super::require_profile(&ctx.store(), name)?;
    }

    // A running engine owns the state of its active profile.
    if let Some(mut client) = Client::connect(&ctx.pipe)? {
        let active = client.status()?.profile;
        if args.profile.as_ref().is_none_or(|p| *p == active) {
            if forgetting {
                match client.request(&Request::Forget { host: forget_host.clone() })? {
                    Response::Ok { message } => {
                        ui::success(message.unwrap_or_else(|| "forgotten".into()));
                    }
                    Response::Error { message } => return Err(crate::client::refusal(message)),
                    other => return Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
                }
                return Ok(0);
            }
            let entries = match client.request(&Request::Learned)? {
                Response::Learned { entries } => entries,
                Response::Error { message } => return Err(crate::client::refusal(message)),
                other => return Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
            };
            return print_entries(ctx, &active, &entries, true);
        }
        if forgetting {
            return Err(Failure::new(format!(
                "the running engine uses profile '{active}' and would overwrite changes to '{}'",
                args.profile.as_deref().unwrap_or_default()
            ))
            .hint("stop it first (`fastdpi stop`), or switch to that profile with `fastdpi use`")
            .into());
        }
    }

    // No engine (or another profile): the state file.
    let profile = ctx.profile_or_default(args.profile.as_deref())?;
    let path = ctx.paths.learned_file();
    if fastdpi_sys::admin::is_elevated() {
        // Read and maybe rewritten with administrator rights: only once
        // the data directory is secured and the file checked.
        ctx.prepare_data_dir()?;
        crate::datadir::EngineFiles::open(ctx)?.check_state()?;
    }
    let mut store = LearnedStore::load(&path, &profile).map_err(|e| {
        let private = std::fs::File::open(&path).is_err_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied);
        let failure = Failure::new(e.to_string());
        if private {
            // It names the hosts every user of this computer connects to.
            failure.hint("the learned state is readable by administrators only: run this from an elevated terminal")
        } else {
            failure
        }
    })?;
    if forgetting {
        let removed = match &forget_host {
            Some(host) => usize::from(store.remove(host)),
            None => store.clear(),
        };
        if removed > 0 {
            store.save()?;
        }
        if let (Some(host), 0) = (&forget_host, removed) {
            ui::note(format!("nothing learned about {host} in profile {profile}"));
        } else {
            let what = if removed == 1 { "entry" } else { "entries" };
            ui::success(format!("forgot {removed} learned {what} of profile {profile}"));
        }
        return Ok(0);
    }
    print_entries(ctx, &profile, &store.entries(), false)
}

fn print_entries(ctx: &Ctx, profile: &str, entries: &[LearnedEntry], live: bool) -> anyhow::Result<u8> {
    if ctx.json() {
        ui::print_json(entries)?;
        return Ok(0);
    }
    let source = if live { "running engine" } else { "state file" };
    if entries.is_empty() {
        ui::note(format!("nothing learned yet for profile {profile} ({source})"));
        return Ok(0);
    }
    let mut table =
        ui::table(["Host", "Level", "Auto-listed", "Successes", "Failures", "Last success", "Last failure"]);
    for e in entries {
        table.add_row(vec![
            ui::cell(&e.host, Tone::Plain),
            ui::cell(e.level, if e.level > 0 { Tone::Warn } else { Tone::Plain }),
            ui::cell(if e.auto_listed { "yes" } else { "no" }, if e.auto_listed { Tone::Info } else { Tone::Dim }),
            ui::cell(e.successes, Tone::Ok),
            ui::cell(e.failures, if e.failures > 0 { Tone::Bad } else { Tone::Plain }),
            ui::cell(ui::ago(e.last_success), Tone::Plain),
            ui::cell(ui::ago(e.last_failure), Tone::Plain),
        ]);
    }
    println!("{table}");
    ui::tip(format!(
        "profile {profile} ({source}) · level = position in the strategy chain · forget with `fastdpi learned --forget HOST`"
    ));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::{FakeBackend, temp_home, test_ctx, unique_pipe};
    use crate::server::{Backend, ControlServer};

    fn args(forget: Option<&str>, all: bool, profile: Option<&str>) -> LearnedArgs {
        LearnedArgs { forget: forget.map(str::to_string), all, profile: profile.map(str::to_string) }
    }

    #[test]
    fn state_file_without_a_daemon() {
        let home = temp_home("learned");
        let ctx = test_ctx(&home, &unique_pipe());
        let path = ctx.paths.learned_file();
        let mut store = LearnedStore::load(&path, "default").unwrap();
        for host in ["a.example", "b.example"] {
            store.upsert(LearnedEntry {
                host: host.into(),
                level: 1,
                auto_listed: false,
                successes: 1,
                failures: 0,
                last_success: Some(1),
                last_failure: None,
                updated: 1,
            });
        }
        store.save().unwrap();

        assert_eq!(learned(&ctx, args(None, false, None)).unwrap(), 0);
        assert_eq!(learned(&ctx, args(Some("https://A.example/"), false, None)).unwrap(), 0);
        assert_eq!(LearnedStore::load(&path, "default").unwrap().len(), 1);
        assert_eq!(learned(&ctx, args(None, true, None)).unwrap(), 0);
        assert!(LearnedStore::load(&path, "default").unwrap().is_empty());
        assert!(learned(&ctx, args(None, false, Some("no-such-profile"))).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn running_daemon_owns_its_profile() {
        let pipe = unique_pipe();
        let home = temp_home("learned-ipc");
        let ctx = test_ctx(&home, &pipe);
        let fake = FakeBackend::new();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let _server = ControlServer::bind(&pipe, fake.clone(), stop_tx).unwrap();

        assert_eq!(learned(&ctx, args(None, false, None)).unwrap(), 0);
        assert_eq!(learned(&ctx, args(Some("a.example"), false, Some("default"))).unwrap(), 0);
        assert_eq!(fake.learned().len(), 1);
        // Another profile while the daemon runs: reading is fine, editing not.
        assert_eq!(learned(&ctx, args(None, false, Some("turkey"))).unwrap(), 0);
        assert!(learned(&ctx, args(None, true, Some("turkey"))).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }
}
