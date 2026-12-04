//! Global hotkey listener (RegisterHotKey on a dedicated thread with its own
//! message loop). Only works in an interactive session (not as a service).

use std::io;
use std::thread::JoinHandle;

const MOD_ALT: u32 = 0x1;
const MOD_CONTROL: u32 = 0x2;
const MOD_SHIFT: u32 = 0x4;
const MOD_WIN: u32 = 0x8;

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
    let mut modifiers = 0;
    let mut vk = None;
    for part in spec.split('+') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            return Err(format!("hotkey `{spec}` has an empty key name"));
        }
        if let Some(modifier) = modifier_mask(&token) {
            modifiers |= modifier;
            continue;
        }
        let code = virtual_key(&token).ok_or_else(|| format!("unknown key `{}` in hotkey `{spec}`", part.trim()))?;
        if vk.replace(code).is_some() {
            return Err(format!("hotkey `{spec}` has more than one non-modifier key"));
        }
    }
    let vk = vk.ok_or_else(|| format!("hotkey `{spec}` has no key besides modifiers"))?;
    if modifiers == 0 {
        return Err(format!("hotkey `{spec}` needs at least one modifier (ctrl, alt, shift, win)"));
    }
    Ok(Hotkey { modifiers, vk })
}

fn modifier_mask(token: &str) -> Option<u32> {
    Some(match token {
        "ctrl" | "control" => MOD_CONTROL,
        "alt" => MOD_ALT,
        "shift" => MOD_SHIFT,
        "win" => MOD_WIN,
        _ => return None,
    })
}

fn virtual_key(token: &str) -> Option<u32> {
    if let [c] = token.as_bytes() {
        // Letter and digit virtual-key codes equal their uppercase ASCII.
        return (c.is_ascii_lowercase() || c.is_ascii_digit()).then(|| u32::from(c.to_ascii_uppercase()));
    }
    if let Some(n) = token.strip_prefix('f').and_then(|n| n.parse::<u32>().ok())
        && (1..=24).contains(&n)
    {
        return Some(0x70 + n - 1); // VK_F1..VK_F24
    }
    Some(match token {
        "space" => 0x20,
        "pageup" => 0x21,
        "pagedown" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "insert" => 0x2d,
        "delete" => 0x2e,
        "pause" => 0x13,
        "scrolllock" => 0x91,
        _ => return None,
    })
}

/// Unregisters the hotkey and stops the thread when dropped.
pub struct HotkeyGuard {
    thread_id: u32,
    thread: Option<JoinHandle<()>>,
}

impl Drop for HotkeyGuard {
    fn drop(&mut self) {
        imp::stop(self.thread_id);
        if let Some(thread) = self.thread.take()
            // Dropping the guard from inside the callback must not join the
            // listener thread on itself; it exits once the callback returns.
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

/// Registers `hotkey` and invokes `on_press` (on the listener thread) each
/// time it is pressed. Fails if the combination is already taken.
pub fn listen(hotkey: Hotkey, on_press: Box<dyn Fn() + Send + 'static>) -> io::Result<HotkeyGuard> {
    let (thread_id, thread) = imp::listen(hotkey, on_press)?;
    Ok(HotkeyGuard { thread_id, thread: Some(thread) })
}

#[cfg(windows)]
mod imp {
    use super::Hotkey;
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr;
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, WM_HOTKEY, WM_QUIT, WM_USER,
    };

    const HOTKEY_ID: i32 = 1;

    pub(super) fn listen(
        hotkey: Hotkey,
        on_press: Box<dyn Fn() + Send + 'static>,
    ) -> io::Result<(u32, JoinHandle<()>)> {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread =
            thread::Builder::new().name("fastdpi-hotkey".into()).spawn(move || run(hotkey, on_press, ready_tx))?;
        match ready_rx.recv() {
            Ok(Ok(thread_id)) => Ok((thread_id, thread)),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other("hotkey listener thread exited during setup"))
            }
        }
    }

    /// Body of the listener thread. Hotkeys registered without a window are
    /// bound to the registering thread and arrive in its message queue.
    fn run(hotkey: Hotkey, on_press: Box<dyn Fn() + Send>, ready: mpsc::SyncSender<io::Result<u32>>) {
        let mut msg = MSG::default();
        // Creates this thread's message queue now, so the guard's WM_QUIT
        // cannot be posted before the queue exists.
        // SAFETY: valid MSG out-pointer; PM_NOREMOVE leaves the queue as is.
        unsafe { PeekMessageW(&mut msg, ptr::null_mut(), WM_USER, WM_USER, PM_NOREMOVE) };
        // SAFETY: plain call.
        let thread_id = unsafe { GetCurrentThreadId() };
        // SAFETY: no window; the id is unique within this thread.
        if unsafe { RegisterHotKey(ptr::null_mut(), HOTKEY_ID, hotkey.modifiers | MOD_NOREPEAT, hotkey.vk) } == 0 {
            let _ = ready.send(Err(io::Error::last_os_error()));
            return;
        }
        let _ = ready.send(Ok(thread_id));
        loop {
            // SAFETY: valid MSG out-pointer; all messages of this thread.
            let got = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
            if got == 0 || got == -1 {
                break; // WM_QUIT, or the queue is unusable
            }
            if msg.message != WM_HOTKEY || msg.wParam != HOTKEY_ID as usize {
                continue;
            }
            // A panicking callback must not kill the listener.
            if catch_unwind(AssertUnwindSafe(&on_press)).is_err() {
                tracing::error!("hotkey callback panicked");
            }
        }
        // SAFETY: unregisters the hotkey this thread registered above.
        unsafe { UnregisterHotKey(ptr::null_mut(), HOTKEY_ID) };
    }

    pub(super) fn stop(thread_id: u32) {
        // SAFETY: posting to a thread id is harmless even if it has exited.
        unsafe { PostThreadMessageW(thread_id, WM_QUIT, 0, 0) };
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        // An unlikely combination, so the test does not collide with the
        // user's own hotkeys.
        const TEST_KEY: Hotkey = Hotkey { modifiers: 0x1 | 0x2 | 0x4 | 0x8, vk: 0x87 }; // ctrl+alt+shift+win+f24

        #[test]
        #[ignore = "needs an interactive desktop session; registers a global hotkey"]
        fn registers_dispatches_and_unregisters() {
            let presses = Arc::new(AtomicUsize::new(0));
            let counter = presses.clone();
            let guard = crate::hotkey::listen(
                TEST_KEY,
                Box::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();

            // The same combination cannot be registered twice.
            assert!(crate::hotkey::listen(TEST_KEY, Box::new(|| {})).is_err());

            // Simulate a press without synthesizing real input.
            // SAFETY: posts to the listener thread's queue.
            let posted = unsafe { PostThreadMessageW(guard.thread_id, WM_HOTKEY, HOTKEY_ID as usize, 0) };
            assert_ne!(posted, 0);
            let deadline = Instant::now() + Duration::from_secs(5);
            while presses.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(presses.load(Ordering::SeqCst), 1);

            // Dropping the guard frees the combination again.
            drop(guard);
            drop(crate::hotkey::listen(TEST_KEY, Box::new(|| {})).unwrap());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Hotkey;
    use std::io;
    use std::thread::JoinHandle;

    pub(super) fn listen(_: Hotkey, _: Box<dyn Fn() + Send + 'static>) -> io::Result<(u32, JoinHandle<()>)> {
        Err(crate::unsupported())
    }

    pub(super) fn stop(_: u32) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_documented_examples() {
        assert_eq!(parse("ctrl+alt+f12"), Ok(Hotkey { modifiers: MOD_CONTROL | MOD_ALT, vk: 0x7b }));
        assert_eq!(parse("ctrl+shift+d"), Ok(Hotkey { modifiers: MOD_CONTROL | MOD_SHIFT, vk: b'D'.into() }));
        assert_eq!(parse("win+alt+0"), Ok(Hotkey { modifiers: MOD_WIN | MOD_ALT, vk: b'0'.into() }));
    }

    #[test]
    fn is_case_insensitive_and_tolerates_spaces() {
        assert_eq!(parse(" Ctrl + ALT + PageDown "), parse("ctrl+alt+pagedown"));
        assert_eq!(parse("CONTROL+Z"), Ok(Hotkey { modifiers: MOD_CONTROL, vk: b'Z'.into() }));
    }

    #[test]
    fn maps_named_keys() {
        let vk = |key: &str| parse(&format!("alt+{key}")).unwrap().vk;
        assert_eq!(vk("f1"), 0x70);
        assert_eq!(vk("f24"), 0x87);
        assert_eq!(vk("space"), 0x20);
        assert_eq!(vk("insert"), 0x2d);
        assert_eq!(vk("delete"), 0x2e);
        assert_eq!(vk("home"), 0x24);
        assert_eq!(vk("end"), 0x23);
        assert_eq!(vk("pageup"), 0x21);
        assert_eq!(vk("pagedown"), 0x22);
        assert_eq!(vk("pause"), 0x13);
        assert_eq!(vk("scrolllock"), 0x91);
        assert_eq!(vk("a"), 0x41);
        assert_eq!(vk("9"), 0x39);
    }

    #[test]
    fn rejects_invalid_specs() {
        for spec in ["f12", "ctrl+alt", "ctrl+f25", "ctrl+f0", "ctrl++a", "ctrl+a+b", "ctrl+enter", "", "ctrl+é"] {
            assert!(parse(spec).is_err(), "{spec:?} should be rejected");
        }
    }
}
