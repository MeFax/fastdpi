//! Console setup.

/// Enables UTF-8 output (SetConsoleOutputCP(65001)) and virtual terminal
/// processing (ANSI colors) on stdout/stderr. Returns true if ANSI is usable.
pub fn init() -> bool {
    todo!("fastdpi-sys: console::init")
}

/// True when stdout is an interactive console/terminal.
pub fn stdout_is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal()
}
