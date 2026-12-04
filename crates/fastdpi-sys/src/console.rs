//! Console setup.

/// Enables UTF-8 output (SetConsoleOutputCP(65001)) and virtual terminal
/// processing (ANSI colors) on stdout/stderr. Returns true if ANSI is usable.
///
/// "Usable" refers to stdout: a console that accepted virtual terminal mode,
/// or a terminal that is not a Windows console (mintty / MSYS ptys). A
/// redirected stdout yields false.
pub fn init() -> bool {
    imp::init()
}

/// True when stdout is an interactive console/terminal.
pub fn stdout_is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal()
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE,
        STD_OUTPUT_HANDLE, SetConsoleMode, SetConsoleOutputCP,
    };

    const CP_UTF8: u32 = 65001;

    pub(super) fn init() -> bool {
        // SAFETY: plain call; it fails harmlessly when there is no console.
        unsafe { SetConsoleOutputCP(CP_UTF8) };
        let stdout = enable_vt(STD_OUTPUT_HANDLE);
        enable_vt(STD_ERROR_HANDLE);
        stdout.unwrap_or_else(super::stdout_is_terminal)
    }

    /// `None` when the stream is not a console (redirected, or a pty that
    /// handles ANSI itself); otherwise whether VT processing is now on.
    fn enable_vt(stream: STD_HANDLE) -> Option<bool> {
        // SAFETY: GetStdHandle returns a borrowed handle (or null/invalid),
        // which is never closed here.
        let handle = unsafe { GetStdHandle(stream) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut mode = 0;
        // SAFETY: valid handle and out-pointer; fails for non-console handles.
        if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return None;
        }
        if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
            return Some(true);
        }
        // SAFETY: same console handle; only adds one flag to its current mode.
        // Fails on consoles that predate VT support (before Windows 10 1511).
        Some(unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) } != 0)
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn init() -> bool {
        super::stdout_is_terminal()
    }
}
