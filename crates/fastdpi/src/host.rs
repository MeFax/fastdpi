//! An engine together with its control server and hotkey: what `daemon`,
//! `run` and `service-run` have in common.

use crate::ctx::Ctx;
use crate::datadir::EngineFiles;
use crate::error::Failure;
use crate::server::{AccessPolicy, Backend, ControlServer, ServerOptions, StopReason};
use anyhow::Context as _;
use crossbeam_channel::{Receiver, Sender};
use fastdpi_config::{DnsMode, Profile, ProfileStore};
use fastdpi_engine::{Engine, EngineEvent, EngineOptions, EngineStatus};
use fastdpi_policy::LearnedEntry;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// Where the active profile comes from (what `reload` re-reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileOrigin {
    Name(String),
    File(PathBuf),
}

impl ProfileOrigin {
    pub fn load(&self, store: &ProfileStore) -> anyhow::Result<Profile> {
        match self {
            ProfileOrigin::Name(name) => store.load(name).map_err(Into::into),
            ProfileOrigin::File(path) => {
                store.load_file(path).with_context(|| format!("cannot load {}", path.display()))
            }
        }
    }

    /// Loads the profile for the engine: a profile file is checked before
    /// it is read ([`EngineFiles::check_profile_file`]: an elevated engine
    /// refuses one that other accounts could change), bases come from the
    /// checked store, and what the profile names is checked afterwards.
    pub fn load_checked(&self, files: &EngineFiles) -> anyhow::Result<Profile> {
        if let ProfileOrigin::File(path) = self {
            files.check_profile_file(path)?;
        }
        let profile = self.load(&files.store()?)?;
        files.check_profile(&profile)?;
        Ok(profile)
    }
}

/// `profile` as it runs with `--doh` (`doh`): its DNS queries answered
/// over DNS-over-HTTPS by its `doh` servers, whatever its `[dns] mode`.
pub fn with_doh(mut profile: Profile, doh: bool) -> Profile {
    if doh {
        profile.dns.mode = DnsMode::Doh;
    }
    profile
}

/// The real engine behind the control protocol.
pub struct EngineBackend {
    engine: Engine,
    files: EngineFiles,
    origin: Mutex<ProfileOrigin>,
    /// Record the profile switched to ([`HostOptions::remember_profile`]).
    remember: bool,
    /// Every profile runs in doh mode ([`HostOptions::doh`]).
    doh: bool,
}

impl EngineBackend {
    pub fn new(engine: Engine, files: EngineFiles, origin: ProfileOrigin, remember: bool, doh: bool) -> Self {
        Self { engine, files, origin: Mutex::new(origin), remember, doh }
    }

    fn origin(&self) -> ProfileOrigin {
        self.origin.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Loads a profile from checked files, and checks what it will load
    /// (and, with `--doh`, that it can run in doh mode).
    fn checked_profile(&self, origin: &ProfileOrigin) -> anyhow::Result<Profile> {
        let profile = with_doh(origin.load_checked(&self.files)?, self.doh);
        if self.doh {
            profile.validate()?;
        }
        Ok(profile)
    }
}

impl Backend for EngineBackend {
    fn status(&self) -> EngineStatus {
        // The background engine is the one that records its profile.
        EngineStatus { background: self.remember, ..self.engine.status() }
    }
    fn is_enabled(&self) -> bool {
        self.engine.is_enabled()
    }
    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()> {
        Ok(self.engine.set_enabled(enabled)?)
    }
    fn unload_driver(&self) -> anyhow::Result<bool> {
        Ok(self.engine.unload_driver()?)
    }
    fn use_profile(&self, name: &str) -> anyhow::Result<()> {
        let origin = ProfileOrigin::Name(name.to_string());
        let profile = self.checked_profile(&origin)?;
        self.engine.reload(profile)?;
        *self.origin.lock().unwrap_or_else(PoisonError::into_inner) = origin;
        tracing::info!("switched to profile {name}");
        if self.remember {
            remember_profile(&self.files, &ProfileOrigin::Name(name.to_string()));
        }
        Ok(())
    }
    fn reload(&self) -> anyhow::Result<()> {
        let profile = self.checked_profile(&self.origin())?;
        self.engine.reload(profile)?;
        tracing::info!("profile reloaded");
        Ok(())
    }
    fn learned(&self) -> Vec<LearnedEntry> {
        self.engine.learned()
    }
    fn forget(&self, host: Option<&str>) -> usize {
        self.engine.forget(host)
    }
    fn subscribe(&self) -> Receiver<EngineEvent> {
        self.engine.subscribe()
    }
}

/// A backend whose engine arrives later (see [`EngineHost::start`]).
#[derive(Default)]
pub struct LateBackend {
    inner: std::sync::OnceLock<Arc<dyn Backend>>,
}

impl LateBackend {
    pub fn set(&self, backend: Arc<dyn Backend>) {
        let _ = self.inner.set(backend);
    }

    fn get(&self) -> anyhow::Result<&Arc<dyn Backend>> {
        self.inner.get().ok_or_else(|| anyhow::anyhow!("the engine is still starting"))
    }
}

impl Backend for LateBackend {
    fn ready(&self) -> bool {
        self.inner.get().is_some()
    }
    fn status(&self) -> EngineStatus {
        match self.inner.get() {
            Some(backend) => backend.status(),
            // Not reached: the server checks `ready` first.
            None => EngineStatus {
                state: fastdpi_engine::EngineState::Stopped,
                profile: String::new(),
                uptime_secs: 0,
                stats: Default::default(),
                windivert: None,
                plugins: Vec::new(),
                workers: 0,
                controllers: Vec::new(),
                background: false,
            },
        }
    }
    fn is_enabled(&self) -> bool {
        self.inner.get().is_some_and(|b| b.is_enabled())
    }
    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()> {
        self.get()?.set_enabled(enabled)
    }
    fn unload_driver(&self) -> anyhow::Result<bool> {
        self.get()?.unload_driver()
    }
    fn use_profile(&self, name: &str) -> anyhow::Result<()> {
        self.get()?.use_profile(name)
    }
    fn reload(&self) -> anyhow::Result<()> {
        self.get()?.reload()
    }
    fn learned(&self) -> Vec<LearnedEntry> {
        self.inner.get().map(|b| b.learned()).unwrap_or_default()
    }
    fn forget(&self, host: Option<&str>) -> usize {
        self.inner.get().map_or(0, |b| b.forget(host))
    }
    fn subscribe(&self) -> Receiver<EngineEvent> {
        match self.inner.get() {
            Some(backend) => backend.subscribe(),
            None => crossbeam_channel::never(),
        }
    }
}

/// How to bring up an engine host.
pub struct HostOptions {
    pub origin: ProfileOrigin,
    pub profile: Profile,
    pub plugins: bool,
    pub strategy_override: Option<String>,
    /// Start with bypass on (or off: [`crate::cli::OnArgs::disabled`]).
    pub enabled: bool,
    /// Register the configured toggle hotkey (interactive sessions only).
    pub hotkey: Option<String>,
    /// Fail when the control pipe is taken (daemon / service); otherwise
    /// run without serving it (foreground `run`).
    pub require_pipe: bool,
    /// SID of the user who asked for this engine (`fastdpi on`, `service
    /// install`): besides this process's own account and elevated clients,
    /// the only one allowed to change it through the pipe.
    pub controller: Option<String>,
    /// The checked data directory (`profile` came from it); reloads go
    /// through the same checks.
    pub files: EngineFiles,
    /// Record the profile in `config.toml` as `last-profile` once the
    /// engine runs, and whenever it switches to another one, so that the
    /// next start without a named profile resumes it
    /// ([`remember_profile`]). For the background engine (daemon and
    /// service), not for a foreground `run`.
    pub remember_profile: bool,
    /// `--doh`: `profile` is in doh mode already ([`with_doh`]), and so is
    /// every profile switched to or reloaded. Not remembered for the next
    /// start.
    pub doh: bool,
}

pub struct EngineHost {
    pub engine: Engine,
    server: Option<ControlServer>,
    _hotkey: Option<fastdpi_sys::hotkey::HotkeyGuard>,
    pub hotkey: Option<String>,
    stop_tx: Sender<StopReason>,
    stop_rx: Receiver<StopReason>,
}

impl EngineHost {
    /// Binds the pipe (first, so two engines never run at once), starts the
    /// engine, serves the pipe and registers the hotkey.
    pub fn start(ctx: &Ctx, opts: HostOptions) -> anyhow::Result<EngineHost> {
        let (stop_tx, stop_rx) = crossbeam_channel::bounded(8);

        // Serve the pipe before the engine starts: the name is the lock
        // that keeps a second engine from starting, and clients polling for
        // this one get "still starting" until it is ready.
        let late = Arc::new(LateBackend::default());
        let options = ServerOptions::new(AccessPolicy::for_this_process(opts.controller.as_deref()));
        let mut server = match ControlServer::bind_with(&ctx.pipe, late.clone(), stop_tx.clone(), options) {
            Ok(server) => Some(server),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                if opts.require_pipe {
                    // A holder that is not an elevated fastdpi is reported
                    // as such (only possible outside the protected prefix).
                    crate::client::Client::connect(&ctx.pipe)?;
                    return Err(Failure::new("another fastdpi engine is already running")
                        .hint("control it with `fastdpi status` / `fastdpi stop`")
                        .into());
                }
                crate::ui::warning("the control pipe is in use; `fastdpi status/off` will not reach this engine");
                None
            }
            Err(e) if opts.require_pipe => return Err(anyhow::Error::from(e).context("cannot create the control pipe")),
            Err(e) => {
                crate::ui::warning(format!("cannot create the control pipe: {e}"));
                None
            }
        };

        // Lists are read through checked handles, at start and on reloads.
        let mut options = EngineOptions::new(opts.profile, opts.files.engine_paths());
        options.plugins = opts.plugins;
        options.strategy_override = opts.strategy_override;
        options.enabled = opts.enabled;
        let engine = match Engine::start(options) {
            Ok(engine) => engine,
            Err(e) => {
                if let Some(server) = server.as_mut() {
                    server.close();
                }
                return Err(anyhow::Error::from(e).context("cannot start the engine"));
            }
        };
        if opts.remember_profile {
            remember_profile(&opts.files, &opts.origin);
        }
        late.set(Arc::new(EngineBackend::new(
            engine.clone(),
            opts.files,
            opts.origin,
            opts.remember_profile,
            opts.doh,
        )));

        let mut hotkey_guard = None;
        let mut hotkey_text = None;
        if let Some(spec) = opts.hotkey.filter(|s| !s.trim().is_empty()) {
            match fastdpi_sys::hotkey::parse(&spec) {
                Ok(hotkey) => {
                    // Through the pipe's backend when there is one, so that
                    // the hotkey ends a pause of `fastdpi auto` as `fastdpi
                    // toggle` does (see "Pauses" in `ipc`).
                    let toggler: Arc<dyn Backend> = match &server {
                        Some(server) => server.backend(),
                        None => late.clone(),
                    };
                    let on_press = Box::new(move || {
                        let target = !toggler.is_enabled();
                        if let Err(e) = toggler.set_enabled(target) {
                            tracing::warn!("hotkey toggle failed: {e}");
                        }
                    });
                    match fastdpi_sys::hotkey::listen(hotkey, on_press) {
                        Ok(guard) => {
                            hotkey_guard = Some(guard);
                            hotkey_text = Some(spec);
                        }
                        Err(e) => tracing::warn!("cannot register the hotkey {spec}: {e}"),
                    }
                }
                Err(e) => tracing::warn!("ignoring the hotkey in config.toml: {e}"),
            }
        }

        Ok(EngineHost { engine, server, _hotkey: hotkey_guard, hotkey: hotkey_text, stop_tx, stop_rx })
    }

    /// True when `fastdpi status/off/...` reach this engine.
    pub fn serving(&self) -> bool {
        self.server.is_some()
    }

    /// Sender for Ctrl+C handlers and service control.
    pub fn stop_sender(&self) -> Sender<StopReason> {
        self.stop_tx.clone()
    }

    pub fn stop_receiver(&self) -> &Receiver<StopReason> {
        &self.stop_rx
    }

    /// Blocks until something asks the host to stop.
    pub fn wait(&self) -> StopReason {
        self.stop_rx.recv().unwrap_or(StopReason::Ipc)
    }

    /// Stops serving, shuts the engine down (saving learned state) and
    /// returns the final counters.
    pub fn shutdown(mut self) -> anyhow::Result<EngineStatus> {
        if let Some(mut server) = self.server.take() {
            server.close();
        }
        let status = self.engine.status();
        self.engine.shutdown().context("engine shutdown")?;
        Ok(status)
    }
}

/// Records the profile of `origin` as the last one the engine ran
/// ([`EngineFiles::record_last_profile`]). A profile file is never recorded:
/// only a name is resumed. The engine runs on whatever happens here: a
/// failure is logged as a warning.
pub fn remember_profile(files: &EngineFiles, origin: &ProfileOrigin) {
    let ProfileOrigin::Name(name) = origin else { return };
    match files.record_last_profile(name) {
        Ok(true) => tracing::debug!("recorded {name} as the last profile in config.toml"),
        Ok(false) => {}
        Err(e) => {
            let report = crate::error::report(&e);
            tracing::warn!(
                "cannot record {name} as the last profile in config.toml ({}); the next start without a profile \
                 may use another one",
                report.message
            );
        }
    }
}

/// Records why a background engine failed to start, for the `fastdpi on`
/// that is waiting for it (the daemon has no console): `daemon-error.json`
/// in the data directory's root.
///
/// The message may name paths and hosts, and the root lets every user read
/// what it holds, so the record is created with permissions of its own
/// ([`fastdpi_sys::datadir::DataRoot::write_restricted`]): SYSTEM and
/// administrators, and `controller`, the account that ran `fastdpi on`
/// (`daemon --controller`, the same account the engine lets control it),
/// may read it; nobody else. An elevated `on` reads it as an administrator,
/// an unelevated one as that account. Locking the data directory down
/// deletes it first ([`clear_start_failure`]), so it never takes the
/// permissions of the rest of the root.
///
/// This may run elevated right after the data directory was refused, so the
/// record is only written into a root that is no link and reached through
/// none, and never through a link, whenever one appears.
pub fn record_start_failure(root: &Path, message: &str, controller: Option<&str>) {
    let Ok(data) = fastdpi_sys::datadir::DataRoot::open(root, &[], false) else { return };
    let record = serde_json::json!({
        "ts_ms": now_ms(),
        "pid": std::process::id(),
        "error": message,
    });
    let path = root.join(START_ERROR_FILE);
    let mut written = data.write_restricted(&path, record.to_string().as_bytes(), controller);
    if controller.is_some() && written.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::InvalidInput) {
        // Not a SID: administrators only.
        written = data.write_restricted(&path, record.to_string().as_bytes(), None);
    }
    if let Err(e) = written {
        tracing::debug!("cannot record the start failure in {}: {e}", root.display());
    }
}

/// The start failure recorded at or after `since_ms` by the engine `pid`
/// (when `on` knows which process it started), if any, and if this account
/// may read it (see [`record_start_failure`]); its control characters
/// escaped ([`printable`]), so the message cannot drive the terminal.
///
/// Read without following links, from a handle whose owner is checked
/// ([`fastdpi_sys::datadir::DataRoot::read_owned`]): only a record that
/// SYSTEM, Administrators or this account owns is believed. Any user may
/// have created the data directory before it was locked down and put a
/// record there, and no standard user can give a file to an administrator
/// or to another account. (Windows gives the daemon's files to
/// Administrators, or, with UAC turned off, to its own account, which then
/// is the account of the `on` that started it; this account's own
/// programs could print anything to its console anyway.)
pub fn read_start_failure(root: &Path, since_ms: u64, pid: Option<u32>) -> Option<String> {
    let data = fastdpi_sys::datadir::DataRoot::open(root, &[], false).ok()?;
    let me = fastdpi_sys::admin::current_user_sid().ok();
    let bytes = data.read_owned(&root.join(START_ERROR_FILE), me.as_deref()).ok()??;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let ts = value.get("ts_ms")?.as_u64()?;
    if let Some(pid) = pid
        && value.get("pid")?.as_u64()? != u64::from(pid)
    {
        return None;
    }
    (ts >= since_ms).then(|| value.get("error")?.as_str().map(printable)).flatten()
}

/// `text` with its control characters (escape sequences, line breaks)
/// written out as Rust escapes (`\u{1b}`, `\n`): a message from a file is
/// shown as text, and cannot move the cursor, recolor or rewrite the
/// terminal.
pub fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    shown
}

/// Deletes the record of an earlier failed start, if there is one, never
/// through a link ([`fastdpi_sys::datadir::DataRoot::remove`]); before the
/// data directory is locked down, which would give it the permissions of
/// the rest of the root (every user reads those).
pub fn clear_start_failure(root: &Path) {
    let Ok(data) = fastdpi_sys::datadir::DataRoot::open(root, &[], false) else { return };
    if let Err(e) = data.remove(&root.join(START_ERROR_FILE)) {
        tracing::debug!("cannot delete the old start failure in {}: {e}", root.display());
    }
}

pub const START_ERROR_FILE: &str = "daemon-error.json";

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_failures_are_time_filtered() {
        let dir = std::env::temp_dir().join(format!("fastdpi-host-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let before = now_ms();
        let me = fastdpi_sys::admin::current_user_sid().ok();
        record_start_failure(&dir, "no data directory yet", me.as_deref());
        assert_eq!(read_start_failure(&dir, before, None), None, "nothing is created");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_start_failure(&dir, before, None), None);
        record_start_failure(&dir, "driver missing", me.as_deref());
        assert_eq!(read_start_failure(&dir, before, None).as_deref(), Some("driver missing"));
        assert_eq!(read_start_failure(&dir, now_ms() + 60_000, None), None, "older than the spawn");
        // Only the engine `on` started, when it knows which.
        let pid = std::process::id();
        assert_eq!(read_start_failure(&dir, before, Some(pid)).as_deref(), Some("driver missing"));
        assert_eq!(read_start_failure(&dir, before, Some(pid.wrapping_add(1))), None, "another process");
        // Shown as text, never as terminal controls.
        record_start_failure(&dir, "bad\u{1b}[2J\u{1b}]0;title\u{7}\r\nnext", me.as_deref());
        let shown = read_start_failure(&dir, before, Some(pid)).unwrap();
        assert_eq!(shown, r"bad\u{1b}[2J\u{1b}]0;title\u{7}\r\nnext");
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        clear_start_failure(&dir);
        assert!(!dir.join(START_ERROR_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record may name paths and hosts: only SYSTEM, administrators and
    /// the account that ran `fastdpi on` (the controller) may read it,
    /// although the root it is in lets every user read. Without the
    /// controller even the account that wrote it does not (the tests run
    /// unelevated: an elevated one reads it as an administrator).
    #[cfg(windows)]
    #[test]
    fn start_failures_are_readable_by_the_controller_only() {
        if fastdpi_sys::admin::is_elevated() {
            eprintln!("skipped: an administrator reads every record");
            return;
        }
        let dir = crate::server::tests::temp_home("start-failure-acl");
        let before = now_ms();
        record_start_failure(&dir, r"cannot load C:\Users\someone\secret.toml", None);
        assert!(dir.join(START_ERROR_FILE).exists());
        assert_eq!(read_start_failure(&dir, before, None), None, "administrators only");
        let err = std::fs::read(dir.join(START_ERROR_FILE)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        let me = fastdpi_sys::admin::current_user_sid().unwrap();
        record_start_failure(&dir, "driver missing", Some(&me));
        assert_eq!(read_start_failure(&dir, before, None).as_deref(), Some("driver missing"));
        // Anything but a SID: administrators only, never entries of its own.
        record_start_failure(&dir, "not a sid", Some("S-1-1-0)(A;;FA;;;WD"));
        assert_eq!(read_start_failure(&dir, before, None), None);
        // Deleted (by the elevated lockdown; here with access to it again).
        record_start_failure(&dir, "driver missing", Some(&me));
        clear_start_failure(&dir);
        assert!(!dir.join(START_ERROR_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn start_failures_are_never_written_through_links() {
        let dir = std::env::temp_dir().join(format!("fastdpi-host-link-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let target = dir.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let root = dir.join("fastdpi");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&root)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        record_start_failure(&root, "planted", None);
        assert!(!target.join(START_ERROR_FILE).exists(), "written through the junction");
        let _ = std::fs::remove_dir(&root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn origins_load_from_the_store() {
        let dir = std::env::temp_dir().join(format!("fastdpi-origin-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = ProfileStore::new(fastdpi_config::Paths::with_root(&dir));
        assert_eq!(ProfileOrigin::Name("minimal".into()).load(&store).unwrap().name, "minimal");
        let file = dir.join("mine.toml");
        std::fs::write(&file, "extends = \"turkey\"\n").unwrap();
        assert_eq!(ProfileOrigin::File(file).load(&store).unwrap().name, "mine");
        assert!(ProfileOrigin::Name("nope".into()).load(&store).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_profile_names_are_remembered() {
        let home = crate::server::tests::temp_home("remember");
        let paths = fastdpi_config::Paths::with_root(home.join("data"));
        paths.ensure().unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let last = || files.config().unwrap().last_profile;
        // A profile file is never recorded: `on` could not resume it.
        let file = home.join("mine.toml");
        std::fs::write(&file, "extends = \"minimal\"\n").unwrap();
        remember_profile(&files, &ProfileOrigin::File(file));
        assert!(!paths.config_file().exists());
        remember_profile(&files, &ProfileOrigin::Name("turkey".into()));
        assert_eq!(last().as_deref(), Some("turkey"));
        remember_profile(&files, &ProfileOrigin::Name("minimal".into()));
        assert_eq!(last().as_deref(), Some("minimal"));
        // A config.toml that cannot be updated is only a warning.
        std::fs::write(paths.config_file(), "not toml").unwrap();
        remember_profile(&files, &ProfileOrigin::Name("turkey".into()));
        assert_eq!(std::fs::read_to_string(paths.config_file()).unwrap(), "not toml");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn checked_origins_load_unprotected_profile_files() {
        let home = crate::server::tests::temp_home("origin-checked");
        let paths = fastdpi_config::Paths::with_root(home.join("data"));
        paths.ensure().unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let file = home.join("mine.toml");
        std::fs::write(&file, "extends = \"minimal\"\n").unwrap();
        assert_eq!(ProfileOrigin::File(file).load_checked(&files).unwrap().name, "mine");
        let missing = ProfileOrigin::File(home.join("missing.toml"));
        assert!(missing.load_checked(&files).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }
}
