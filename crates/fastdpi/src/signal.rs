//! Ctrl+C handling shared by every long-running command.
//!
//! The `ctrlc` handler can only be installed once per process, so it is
//! installed lazily here and fans out to a channel plus an optional hook.

use crossbeam_channel::{Receiver, Sender};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

type Hook = Box<dyn Fn() + Send + 'static>;

struct State {
    tx: Sender<()>,
    rx: Receiver<()>,
    hook: Mutex<Option<Hook>>,
}

static STATE: OnceLock<State> = OnceLock::new();
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn state() -> &'static State {
    STATE.get_or_init(|| {
        let (tx, rx) = crossbeam_channel::bounded(8);
        let installed = ctrlc::set_handler(|| {
            INTERRUPTED.store(true, Ordering::SeqCst);
            if let Some(state) = STATE.get() {
                let _ = state.tx.try_send(());
                if let Some(hook) = state
                    .hook
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                {
                    hook();
                }
            }
        })
        .is_ok();
        if !installed {
            tracing::debug!("no console: Ctrl+C handler not installed");
        }
        State {
            tx,
            rx,
            hook: Mutex::new(None),
        }
    })
}

/// Receiver that gets one message per Ctrl+C (installs the handler).
pub fn interrupts() -> Receiver<()> {
    state().rx.clone()
}

/// Runs `hook` on the handler thread on every Ctrl+C until cleared.
pub fn set_hook(hook: impl Fn() + Send + 'static) {
    *state().hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
}

pub fn clear_hook() {
    if let Some(state) = STATE.get() {
        *state.hook.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// True once Ctrl+C was pressed.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}
