//! The long-running side shared by `fastdpi daemon`, `fastdpi run` and the
//! Windows service: the engine, the control pipe and the global hotkey.

use crate::error::hinted;
use crate::server::{Control, Server};
use crossbeam_channel::{Receiver, Sender};
use fastdpi_config::{Paths, Profile, ProfileStore};
use fastdpi_engine::{Engine, EngineEvent, EngineOptions, EngineStatus};
use fastdpi_policy::LearnedEntry;
use fastdpi_sys::hotkey::{Hotkey, HotkeyGuard};
use fastdpi_sys::pipe::{PIPE_NAME, PipeListener};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// A one-shot, clonable "please stop" signal.
#[derive(Clone)]
pub struct ShutdownSignal {
    flag: Arc<AtomicBool>,
    tx: Sender<()>,
    rx: Receiver<()>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        let (tx, rx) = crossbeam_channel::bounded(1);
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            tx,
            rx,
        }
    }
}

impl ShutdownSignal {
    pub fn trigger(&self) {
        if !self.flag.swap(true, Ordering::SeqCst) {
            let _ = self.tx.try_send(());
        }
    }

    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Blocks until triggered.
    pub fn wait(&self) {
        while !self.is_set() {
            let _ = self.rx.recv_timeout(Duration::from_millis(500));
        }
    }
}

/// Where the active profile comes from (for `reload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileOrigin {
    Named(String),
    /// `fastdpi run --profile-file`.
    File(PathBuf),
}

/// [`Control`] on top of the real engine.
pub struct EngineControl {
    pub engine: Engine,
    store: ProfileStore,
    origin: Mutex<ProfileOrigin>,
    /// TLS strategy forced by `run --strategy`, re-applied on reload.
    strategy: Option<String>,
    shutdown: ShutdownSignal,
}

impl EngineControl {
    fn load(&self, origin: &ProfileOrigin) -> Result<Profile, String> {
        let mut profile = match origin {
            ProfileOrigin::Named(name) => self.store.load(name),
            ProfileOrigin::File(path) => self.store.load_file(path),
        }
        .map_err(|e| e.to_string())?;
        if let Some(strategy) = &self.strategy {
            profile.tls.strategy = strategy.as_str().into();
        }
        Ok(profile)
    }

    pub fn origin(&self) -> ProfileOrigin {
        self.origin
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Control for EngineControl {
    fn status(&self) -> EngineStatus {
        self.engine.status()
    }
    fn is_enabled(&self) -> bool {
        self.engine.is_enabled()
    }
    fn set_enabled(&self, enabled: bool) -> Result<(), String> {
        self.engine.set_enabled(enabled).map_err(|e| e.to_string())
    }
    fn unload_driver(&self) -> Result<bool, String> {
        self.engine.unload_driver().map_err(|e| e.to_string())
    }
    fn use_profile(&self, name: &str) -> Result<(), String> {
        let origin = ProfileOrigin::Named(name.to_owned());
        let profile = self.load(&origin)?;
        self.engine.reload(profile).map_err(|e| e.to_string())?;
        tracing::info!(profile = name, "switched profile");
        *self.origin.lock().unwrap_or_else(PoisonError::into_inner) = origin;
        Ok(())
    }
    fn reload(&self) -> Result<(), String> {
        let origin = self.origin();
        let profile = self.load(&origin)?;
        self.engine.reload(profile).map_err(|e| e.to_string())?;
        tracing::info!("reloaded profile");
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
    fn request_shutdown(&self) {
        self.shutdown.trigger();
    }
    fn shutting_down(&self) -> bool {
        self.shutdown.is_set()
    }
}

/// What to start.
pub struct RuntimeOptions {
    pub paths: Paths,
    pub profile: Profile,
    pub origin: ProfileOrigin,
    pub strategy: Option<String>,
    pub plugins: bool,
    /// Global toggle hotkey (interactive sessions only).
    pub hotkey: Option<Hotkey>,
    pub shutdown: ShutdownSignal,
    pub pipe_name: String,
}

impl RuntimeOptions {
    pub fn new(paths: Paths, profile: Profile, origin: ProfileOrigin) -> Self {
        Self {
            paths,
            profile,
            origin,
            strategy: None,
            plugins: true,
            hotkey: None,
            shutdown: ShutdownSignal::default(),
            pipe_name: PIPE_NAME.to_owned(),
        }
    }
}

/// Why the runtime could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("a background engine is already running; use `fastdpi off` or `fastdpi stop` first")]
    AlreadyRunning,
    #[error("cannot open the control pipe: {0}")]
    Pipe(io::Error),
    #[error(transparent)]
    Engine(#[from] fastdpi_engine::EngineError),
}

/// A running engine with its control pipe.
pub struct Runtime {
    pub control: Arc<EngineControl>,
    pub shutdown: ShutdownSignal,
    pub hotkey: Option<Hotkey>,
    /// Why the hotkey could not be registered, if it was configured.
    pub hotkey_error: Option<String>,
    server: Option<Server>,
    _hotkey_guard: Option<HotkeyGuard>,
}

impl Runtime {
    /// Claims the pipe, starts the engine, serves IPC and registers the
    /// hotkey.
    pub fn start(opts: RuntimeOptions) -> Result<Runtime, StartError> {
        let listener = match PipeListener::bind(&opts.pipe_name) {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                return Err(StartError::AlreadyRunning);
            }
            Err(e) => return Err(StartError::Pipe(e)),
        };
        let store = ProfileStore::new(opts.paths.clone());
        let mut engine_opts = EngineOptions::new(opts.profile, opts.paths);
        engine_opts.plugins = opts.plugins;
        let engine = Engine::start(engine_opts)?;
        let control = Arc::new(EngineControl {
            engine,
            store,
            origin: Mutex::new(opts.origin),
            strategy: opts.strategy,
            shutdown: opts.shutdown.clone(),
        });
        let server = match Server::start(listener, Arc::clone(&control) as Arc<dyn Control>) {
            Ok(s) => Some(s),
            Err(e) => {
                let _ = control.engine.shutdown();
                return Err(StartError::Pipe(e));
            }
        };
        let (guard, hotkey_error) = match opts.hotkey {
            Some(hotkey) => {
                let engine = control.engine.clone();
                let on_press = Box::new(move || {
                    let enable = !engine.is_enabled();
                    match engine.set_enabled(enable) {
                        Ok(()) => tracing::info!(
                            "hotkey: bypass {}",
                            if enable { "enabled" } else { "disabled" }
                        ),
                        Err(e) => tracing::warn!("hotkey: cannot toggle: {e}"),
                    }
                });
                match fastdpi_sys::hotkey::listen(hotkey, on_press) {
                    Ok(guard) => (Some(guard), None),
                    Err(e) => {
                        let message = if e.kind() == io::ErrorKind::AddrInUse {
                            format!("{hotkey} is already used by another application")
                        } else {
                            e.to_string()
                        };
                        tracing::warn!("cannot register hotkey {hotkey}: {message}");
                        (None, Some(message))
                    }
                }
            }
            None => (None, None),
        };
        Ok(Runtime {
            control,
            shutdown: opts.shutdown,
            hotkey: if guard.is_some() { opts.hotkey } else { None },
            hotkey_error,
            server,
            _hotkey_guard: guard,
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.control.engine
    }

    /// Stops serving and shuts the engine down (saves learned state).
    pub fn stop(mut self) -> anyhow::Result<EngineStatus> {
        self.shutdown.trigger();
        self._hotkey_guard = None;
        if let Some(mut server) = self.server.take() {
            server.stop();
        }
        let status = self.control.engine.status();
        self.control
            .engine
            .shutdown()
            .map_err(|e| anyhow::anyhow!("engine shutdown failed: {e}"))?;
        Ok(status)
    }
}

/// Parses the configured hotkey (warns and ignores invalid ones).
pub fn configured_hotkey(spec: Option<&str>) -> Option<Hotkey> {
    let spec = spec?.trim();
    if spec.is_empty() {
        return None;
    }
    match fastdpi_sys::hotkey::parse(spec) {
        Ok(h) => Some(h),
        Err(e) => {
            tracing::warn!("ignoring invalid hotkey '{spec}' in config.toml: {e}");
            None
        }
    }
}

/// Turns a start failure into a user-facing error with hints.
pub fn start_error(err: StartError) -> anyhow::Error {
    use fastdpi_engine::EngineError;
    let hint = match &err {
        StartError::AlreadyRunning => {
            return hinted(err, "`fastdpi status` shows the running engine");
        }
        StartError::Pipe(_) => "another program may be using the fastdpi control pipe",
        StartError::Engine(EngineError::NotElevated) => {
            "run from an elevated terminal (fastdpi asks for UAC automatically)"
        }
        StartError::Engine(EngineError::WinDivert(fastdpi_windivert::Error::LibraryNotFound {
            ..
        })) => "install the driver files with `fastdpi driver install`",
        StartError::Engine(EngineError::WinDivert(fastdpi_windivert::Error::Open { .. })) => {
            "`fastdpi doctor` checks the driver, BFE service and conflicting tools"
        }
        StartError::Engine(EngineError::Config(_) | EngineError::Policy(_)) => {
            "check the profile with `fastdpi profile validate <name>`"
        }
        StartError::Engine(EngineError::Plugin(_)) => {
            "test the plugin with `fastdpi plugin test <name>`, or start with `fastdpi run --no-plugins`"
        }
        StartError::Engine(_) => "`fastdpi doctor` checks for common problems",
    };
    hinted(
        anyhow::Error::new(err).context("cannot start the engine"),
        hint,
    )
}

/// File where a background daemon records why it failed to start, so
/// `fastdpi on` can show the reason.
pub fn startup_error_file(paths: &Paths) -> PathBuf {
    paths.state_dir().join("daemon-error.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_signal_is_one_shot_and_shared() {
        let a = ShutdownSignal::default();
        let b = a.clone();
        assert!(!a.is_set());
        let waiter = {
            let a = a.clone();
            std::thread::spawn(move || a.wait())
        };
        b.trigger();
        b.trigger();
        assert!(a.is_set());
        waiter.join().unwrap();
        a.wait();
    }

    #[test]
    fn hotkey_parsing() {
        assert!(configured_hotkey(None).is_none());
        assert!(configured_hotkey(Some("  ")).is_none());
        assert!(configured_hotkey(Some("nonsense+++")).is_none());
        let h = configured_hotkey(Some("ctrl+alt+f12")).unwrap();
        assert_eq!(h.to_string(), "ctrl+alt+f12");
    }

    #[test]
    fn start_errors_have_hints() {
        let report = crate::error::Report::from_error(&start_error(StartError::AlreadyRunning));
        assert!(report.message.unwrap().contains("already running"));
        assert!(report.hint.is_some());
        let report = crate::error::Report::from_error(&start_error(StartError::Engine(
            fastdpi_engine::EngineError::NotElevated,
        )));
        assert!(
            report
                .message
                .unwrap()
                .starts_with("cannot start the engine")
        );
        assert!(report.hint.unwrap().contains("elevated"));
    }
}
