//! Console setup.

/// Enables UTF-8 output (SetConsoleOutputCP(65001)) and virtual terminal
/// processing (ANSI colors) on stdout/stderr. Returns true if ANSI is usable.
///
/// "Usable" means at least one of stdout/stderr is a console that now
/// interprets escape sequences. Redirected streams (files, pipes) are left
/// untouched and do not count. Safe to call more than once. On non-Windows
/// targets nothing is changed and the result is whether stdout or stderr is
/// a terminal (and `TERM` is not `dumb`).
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
        CONSOLE_MODE, ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
        GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
        SetConsoleOutputCP,
    };

    /// The UTF-8 code page.
    const CP_UTF8: u32 = 65001;

    pub(super) fn init() -> bool {
        // SAFETY: no preconditions; fails harmlessly without a console.
        unsafe { SetConsoleOutputCP(CP_UTF8) };
        // Evaluate both: each handle must be configured independently.
        let stdout = enable_vt(STD_OUTPUT_HANDLE);
        let stderr = enable_vt(STD_ERROR_HANDLE);
        stdout || stderr
    }

    /// Turns on VT processing for one standard handle if it is a console.
    fn enable_vt(which: STD_HANDLE) -> bool {
        // SAFETY: no preconditions.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: CONSOLE_MODE = 0;
        // SAFETY: `handle` is a standard handle owned by the process (not
        // closed by us); `mode` is a valid out pointer. Fails for non-console
        // handles such as pipes and files.
        if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return false;
        }
        let wanted = mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        // SAFETY: as above.
        wanted == mode || unsafe { SetConsoleMode(handle, wanted) } != 0
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io::IsTerminal;

    pub(super) fn init() -> bool {
        let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
        !dumb && (std::io::stdout().is_terminal() || std::io::stderr().is_terminal())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent() {
        let first = init();
        assert_eq!(first, init());
    }

    #[test]
    fn stdout_is_terminal_does_not_panic() {
        let _ = stdout_is_terminal();
    }
}
