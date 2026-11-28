//! Global hotkey listener (RegisterHotKey on a dedicated thread with its own
//! message loop). Only works in an interactive session (not as a service).

use std::io;

/// Parsed hotkey: modifier mask (MOD_ALT=1, MOD_CONTROL=2, MOD_SHIFT=4,
/// MOD_WIN=8) and virtual-key code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hotkey {
    pub modifiers: u32,
    pub vk: u32,
}

/// Parses `ctrl+alt+f12`, `ctrl+shift+d`, `win+alt+0` (case-insensitive,
/// `+` separated; keys: a-z, 0-9, f1-f24, space, insert, delete, home, end,
/// pageup, pagedown, pause, scrolllock). At least one modifier required.
pub fn parse(spec: &str) -> Result<Hotkey, String> {
    let _ = spec;
    todo!("fastdpi-sys: hotkey::parse")
}

/// Unregisters the hotkey and stops the thread when dropped.
pub struct HotkeyGuard {
    // implementation-defined: thread id + join handle
    _private: (),
}

/// Registers `hotkey` and invokes `on_press` (on the listener thread) each
/// time it is pressed. Fails if the combination is already taken.
pub fn listen(hotkey: Hotkey, on_press: Box<dyn Fn() + Send + 'static>) -> io::Result<HotkeyGuard> {
    let _ = (hotkey, on_press);
    todo!("fastdpi-sys: hotkey::listen")
}
