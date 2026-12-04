//! Global hotkey listener (RegisterHotKey on a dedicated thread with its own
//! message loop). Only works in an interactive session (not as a service).

use std::fmt;
use std::io;
use std::str::FromStr;

/// `MOD_ALT`.
pub const MOD_ALT: u32 = 0x1;
/// `MOD_CONTROL`.
pub const MOD_CONTROL: u32 = 0x2;
/// `MOD_SHIFT`.
pub const MOD_SHIFT: u32 = 0x4;
/// `MOD_WIN`.
pub const MOD_WIN: u32 = 0x8;

/// Parsed hotkey: modifier mask (MOD_ALT=1, MOD_CONTROL=2, MOD_SHIFT=4,
/// MOD_WIN=8) and virtual-key code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hotkey {
    pub modifiers: u32,
    pub vk: u32,
}

/// Modifier names (first entry per bit is canonical, used by `Display`).
const MODIFIERS: &[(&str, u32)] = &[
    ("ctrl", MOD_CONTROL),
    ("control", MOD_CONTROL),
    ("alt", MOD_ALT),
    ("shift", MOD_SHIFT),
    ("win", MOD_WIN),
    ("windows", MOD_WIN),
    ("super", MOD_WIN),
];

/// Display order of the modifiers.
const MODIFIER_ORDER: [(u32, &str); 4] = [
    (MOD_CONTROL, "ctrl"),
    (MOD_ALT, "alt"),
    (MOD_SHIFT, "shift"),
    (MOD_WIN, "win"),
];

/// Named keys (first entry per code is canonical).
const NAMED_KEYS: &[(&str, u32)] = &[
    ("space", 0x20),  // VK_SPACE
    ("pageup", 0x21), // VK_PRIOR
    ("pgup", 0x21),
    ("pagedown", 0x22), // VK_NEXT
    ("pgdn", 0x22),
    ("end", 0x23),    // VK_END
    ("home", 0x24),   // VK_HOME
    ("insert", 0x2D), // VK_INSERT
    ("ins", 0x2D),
    ("delete", 0x2E), // VK_DELETE
    ("del", 0x2E),
    ("pause", 0x13),      // VK_PAUSE
    ("scrolllock", 0x91), // VK_SCROLL
    ("scroll", 0x91),
];

/// `VK_F1`; F1..F24 are consecutive.
const VK_F1: u32 = 0x70;

fn modifier_bit(name: &str) -> Option<u32> {
    MODIFIERS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, bit)| bit)
}

fn key_code(name: &str) -> Option<u32> {
    let bytes = name.as_bytes();
    if let [c] = bytes {
        // VK codes for letters are the uppercase ASCII values, digits their
        // ASCII values.
        return c
            .is_ascii_alphanumeric()
            .then(|| u32::from(c.to_ascii_uppercase()));
    }
    if let Some(&(_, code)) = NAMED_KEYS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        return Some(code);
    }
    if let [b'f' | b'F', digits @ ..] = bytes {
        if digits.first().is_some_and(|d| *d != b'0')
            && digits.len() <= 2
            && digits.iter().all(u8::is_ascii_digit)
        {
            let n: u32 = digits
                .iter()
                .fold(0, |acc, d| acc * 10 + u32::from(d - b'0'));
            if (1..=24).contains(&n) {
                return Some(VK_F1 + n - 1);
            }
        }
    }
    None
}

fn key_name(vk: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match vk {
        0x30..=0x39 | 0x41..=0x5A => {
            // In range, so the value fits in a u8.
            let c = char::from(vk as u8).to_ascii_lowercase();
            write!(f, "{c}")
        }
        v if (VK_F1..VK_F1 + 24).contains(&v) => write!(f, "f{}", v - VK_F1 + 1),
        v => match NAMED_KEYS.iter().find(|&&(_, code)| code == v) {
            Some((name, _)) => f.write_str(name),
            None => write!(f, "vk{v:#04x}"),
        },
    }
}

/// Parses `ctrl+alt+f12`, `ctrl+shift+d`, `win+alt+0` (case-insensitive,
/// `+` separated; keys: a-z, 0-9, f1-f24, space, insert, delete, home, end,
/// pageup, pagedown, pause, scrolllock). At least one modifier required.
///
/// Also accepted: `control`, `windows`/`super` and the key aliases `ins`,
/// `del`, `pgup`, `pgdn`, `scroll`; whitespace around parts is ignored.
/// Exactly one non-modifier key is required and modifiers may not repeat.
pub fn parse(spec: &str) -> Result<Hotkey, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty hotkey; expected something like `ctrl+alt+f12`".into());
    }
    let mut modifiers = 0u32;
    let mut vk: Option<u32> = None;
    for raw in spec.split('+') {
        let part = raw.trim();
        if part.is_empty() {
            return Err(format!(
                "invalid hotkey `{spec}`: empty key name (stray `+`)"
            ));
        }
        if let Some(bit) = modifier_bit(part) {
            if modifiers & bit != 0 {
                return Err(format!(
                    "invalid hotkey `{spec}`: modifier `{part}` given twice"
                ));
            }
            modifiers |= bit;
            continue;
        }
        let Some(code) = key_code(part) else {
            return Err(format!(
                "invalid hotkey `{spec}`: unknown key `{part}` (expected a-z, 0-9, f1-f24, space, insert, \
                 delete, home, end, pageup, pagedown, pause or scrolllock)"
            ));
        };
        if vk.replace(code).is_some() {
            return Err(format!(
                "invalid hotkey `{spec}`: more than one key; use modifiers plus exactly one key"
            ));
        }
    }
    let Some(vk) = vk else {
        return Err(format!(
            "invalid hotkey `{spec}`: no key given (e.g. `{spec}+f12`)"
        ));
    };
    if modifiers == 0 {
        return Err(format!(
            "invalid hotkey `{spec}`: at least one modifier (ctrl, alt, shift, win) is required"
        ));
    }
    Ok(Hotkey { modifiers, vk })
}

impl FromStr for Hotkey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse(s)
    }
}

/// Canonical form accepted by [`parse`], e.g. `ctrl+alt+f12`.
impl fmt::Display for Hotkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (bit, name) in MODIFIER_ORDER {
            if self.modifiers & bit != 0 {
                write!(f, "{name}+")?;
            }
        }
        key_name(self.vk, f)
    }
}

/// Unregisters the hotkey and stops the thread when dropped.
pub struct HotkeyGuard {
    #[cfg(windows)]
    hotkey: Hotkey,
    #[cfg(windows)]
    id: i32,
    #[cfg(windows)]
    thread_id: u32,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(not(windows))]
    _never: std::convert::Infallible,
}

impl fmt::Debug for HotkeyGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("HotkeyGuard");
        #[cfg(windows)]
        d.field("hotkey", &self.hotkey)
            .field("id", &self.id)
            .field("thread_id", &self.thread_id);
        d.finish_non_exhaustive()
    }
}

/// Registers `hotkey` and invokes `on_press` (on the listener thread) each
/// time it is pressed. Fails if the combination is already taken.
///
/// Auto-repeat is suppressed (MOD_NOREPEAT): holding the keys fires once.
/// A panic inside `on_press` is caught and logged; the listener keeps
/// running. Fails with `AddrInUse` when another application owns the
/// combination, `Unsupported` on non-Windows targets.
pub fn listen(hotkey: Hotkey, on_press: Box<dyn Fn() + Send + 'static>) -> io::Result<HotkeyGuard> {
    imp::listen(hotkey, on_press)
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::thread;

    use windows_sys::Win32::Foundation::ERROR_HOTKEY_ALREADY_REGISTERED;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, WM_HOTKEY, WM_QUIT,
        WM_USER,
    };

    use super::{Hotkey, HotkeyGuard};
    use crate::win;

    /// Applications may use hotkey ids 0x0000..=0xBFFF.
    const MAX_ID: u32 = 0xBFFF;
    static NEXT_ID: AtomicU32 = AtomicU32::new(0);

    fn next_id() -> i32 {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed) % MAX_ID + 1;
        // n <= 0xBFFF, so it fits in an i32.
        n as i32
    }

    pub(super) fn listen(
        hotkey: Hotkey,
        on_press: Box<dyn Fn() + Send + 'static>,
    ) -> io::Result<HotkeyGuard> {
        let id = next_id();
        let (tx, rx) = mpsc::sync_channel::<io::Result<u32>>(1);
        let thread = thread::Builder::new()
            .name("fastdpi-hotkey".into())
            .spawn(move || run(hotkey, id, on_press, tx))?;
        match rx.recv() {
            Ok(Ok(thread_id)) => Ok(HotkeyGuard {
                hotkey,
                id,
                thread_id,
                thread: Some(thread),
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other(
                    "hotkey listener thread exited before registering the hotkey",
                ))
            }
        }
    }

    /// Listener thread body: register, report, pump messages, unregister.
    fn run(
        hotkey: Hotkey,
        id: i32,
        on_press: Box<dyn Fn() + Send>,
        ready: mpsc::SyncSender<io::Result<u32>>,
    ) {
        let mut msg = MSG::default();
        // Force creation of this thread's message queue so a WM_QUIT posted
        // by the guard can never be lost.
        // SAFETY: `msg` is a valid out pointer; NULL hwnd = thread messages.
        unsafe { PeekMessageW(&mut msg, ptr::null_mut(), WM_USER, WM_USER, PM_NOREMOVE) };
        // SAFETY: no preconditions.
        let thread_id = unsafe { GetCurrentThreadId() };

        // SAFETY: NULL hwnd associates the hotkey with this thread's queue.
        if unsafe {
            RegisterHotKey(
                ptr::null_mut(),
                id,
                hotkey.modifiers | MOD_NOREPEAT,
                hotkey.vk,
            )
        } == 0
        {
            let code = win::last_error();
            let err = if code == ERROR_HOTKEY_ALREADY_REGISTERED {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("hotkey {hotkey} is already registered by another application"),
                )
            } else {
                win::os_error(code)
            };
            let _ = ready.send(Err(err));
            return;
        }
        if ready.send(Ok(thread_id)).is_ok() {
            drop(ready);
            loop {
                // SAFETY: `msg` is a valid out pointer.
                let r = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
                // 0 = WM_QUIT, -1 = error (bail out instead of spinning).
                if r == 0 || r == -1 {
                    break;
                }
                let pressed = msg.message == WM_HOTKEY && msg.wParam == id as usize;
                if pressed && catch_unwind(AssertUnwindSafe(&on_press)).is_err() {
                    tracing::error!(%hotkey, "hotkey callback panicked");
                }
            }
        }
        // SAFETY: unregisters the hotkey registered above on this thread.
        unsafe { UnregisterHotKey(ptr::null_mut(), id) };
    }

    impl Drop for HotkeyGuard {
        fn drop(&mut self) {
            let Some(thread) = self.thread.take() else {
                return;
            };
            // SAFETY: posting to a thread id; harmless if the thread is gone.
            unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0) };
            // Dropped from inside the callback: the loop sees WM_QUIT as soon
            // as the callback returns; joining here would deadlock.
            if thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }

    #[cfg(test)]
    pub(super) fn simulate_press(guard: &HotkeyGuard) {
        // Exactly what the system posts when the combination is pressed.
        // SAFETY: posting a message to a live thread.
        unsafe { PostThreadMessageW(guard.thread_id, WM_HOTKEY, guard.id as usize, 0) };
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;

    use super::{Hotkey, HotkeyGuard};

    pub(super) fn listen(
        _hotkey: Hotkey,
        _on_press: Box<dyn Fn() + Send + 'static>,
    ) -> io::Result<HotkeyGuard> {
        Err(crate::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTRL: u32 = MOD_CONTROL;
    const ALT: u32 = MOD_ALT;
    const SHIFT: u32 = MOD_SHIFT;
    const WIN: u32 = MOD_WIN;

    #[test]
    fn parse_table() {
        let ok: &[(&str, u32, u32)] = &[
            ("ctrl+alt+f12", CTRL | ALT, 0x7B),
            ("ctrl+shift+d", CTRL | SHIFT, 0x44),
            ("win+alt+0", WIN | ALT, 0x30),
            ("CTRL+ALT+F12", CTRL | ALT, 0x7B),
            ("Ctrl + Alt + Delete", CTRL | ALT, 0x2E),
            ("alt+a", ALT, 0x41),
            ("alt+z", ALT, 0x5A),
            ("shift+9", SHIFT, 0x39),
            ("ctrl+f1", CTRL, 0x70),
            ("ctrl+f24", CTRL, 0x87),
            ("ctrl+space", CTRL, 0x20),
            ("ctrl+insert", CTRL, 0x2D),
            ("ctrl+ins", CTRL, 0x2D),
            ("ctrl+del", CTRL, 0x2E),
            ("ctrl+home", CTRL, 0x24),
            ("ctrl+end", CTRL, 0x23),
            ("ctrl+pageup", CTRL, 0x21),
            ("ctrl+pgdn", CTRL, 0x22),
            ("ctrl+pagedown", CTRL, 0x22),
            ("ctrl+pause", CTRL, 0x13),
            ("ctrl+scrolllock", CTRL, 0x91),
            ("control+windows+x", CTRL | WIN, 0x58),
            ("super+f", WIN, 0x46),
            ("f5+ctrl", CTRL, 0x74),
            ("  ctrl+alt+shift+win+f  ", CTRL | ALT | SHIFT | WIN, 0x46),
        ];
        for &(spec, modifiers, vk) in ok {
            assert_eq!(parse(spec), Ok(Hotkey { modifiers, vk }), "{spec}");
        }

        let bad = [
            "",
            "   ",
            "f12",
            "a",
            "ctrl",
            "ctrl+alt",
            "ctrl+",
            "+a",
            "ctrl++a",
            "ctrl+ctrl+a",
            "ctrl+a+b",
            "ctrl+f0",
            "ctrl+f25",
            "ctrl+f01",
            "ctrl+f100",
            "ctrl+enter",
            "ctrl+é",
            "ctrl+!",
            "hyper+a",
        ];
        for spec in bad {
            assert!(parse(spec).is_err(), "{spec:?} should be rejected");
        }
    }

    #[test]
    fn errors_are_descriptive() {
        assert!(
            parse("ctrl+enter")
                .unwrap_err()
                .contains("unknown key `enter`")
        );
        assert!(parse("f12").unwrap_err().contains("modifier"));
        assert!(parse("ctrl+alt").unwrap_err().contains("no key"));
    }

    #[test]
    fn display_is_canonical_and_round_trips() {
        let cases = [
            ("alt+ctrl+F12", "ctrl+alt+f12"),
            ("shift+control+D", "ctrl+shift+d"),
            ("win+alt+0", "alt+win+0"),
            ("ctrl+pgup", "ctrl+pageup"),
            ("ctrl+scroll", "ctrl+scrolllock"),
            ("ctrl+del", "ctrl+delete"),
        ];
        for (input, canonical) in cases {
            let hotkey = parse(input).unwrap();
            assert_eq!(hotkey.to_string(), canonical);
            assert_eq!(canonical.parse::<Hotkey>(), Ok(hotkey));
        }
        let odd = Hotkey {
            modifiers: CTRL,
            vk: 0xA0,
        };
        assert_eq!(odd.to_string(), "ctrl+vk0xa0");
    }

    #[test]
    fn every_function_key_round_trips() {
        for n in 1..=24 {
            let spec = format!("ctrl+f{n}");
            let hotkey = parse(&spec).unwrap();
            assert_eq!(hotkey.vk, 0x70 + n - 1);
            assert_eq!(hotkey.to_string(), spec);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn listen_is_unsupported_off_windows() {
        let err = listen(parse("ctrl+alt+f12").unwrap(), Box::new(|| {})).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "registers a global hotkey; needs an interactive desktop session"]
    fn listen_dispatches_and_stops_on_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        // An unusual combination nobody is likely to have bound.
        let hotkey = parse("ctrl+alt+shift+win+f23").unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let guard = listen(
            hotkey,
            Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .expect("register hotkey");

        // The same combination cannot be registered twice.
        let err = listen(hotkey, Box::new(|| {})).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");

        imp::simulate_press(&guard);
        let deadline = Instant::now() + Duration::from_secs(5);
        while hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let started = Instant::now();
        drop(guard);
        assert!(started.elapsed() < Duration::from_secs(5));

        // After the guard is gone the combination is free again.
        let again = listen(hotkey, Box::new(|| {})).expect("re-register after drop");
        drop(again);
    }
}
