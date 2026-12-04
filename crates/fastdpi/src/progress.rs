//! Spinners and progress bars on stderr.
//!
//! Both only draw when stderr is a terminal and `-q` was not given; in every
//! other case they are silent no-ops, so scripted output stays clean.

use crate::ui::{self, Tone};
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

const UNICODE_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ASCII_FRAMES: &[&str] = &["|", "/", "-", "\\"];
const FRAME_INTERVAL: Duration = Duration::from_millis(80);

/// Clears the current stderr line.
fn clear_line(ansi: bool, width: usize) {
    let mut err = std::io::stderr().lock();
    if ansi {
        let _ = write!(err, "\r\x1b[2K");
    } else {
        let _ = write!(err, "\r{}\r", " ".repeat(width));
    }
    let _ = err.flush();
}

struct Shared {
    message: Mutex<String>,
    stop: AtomicBool,
    /// Serializes drawing with [`Spinner::println`].
    draw: Mutex<()>,
}

/// An animated `⠋ message…` line on stderr.
pub struct Spinner {
    shared: Option<Arc<Shared>>,
    thread: Option<JoinHandle<()>>,
    ansi: bool,
}

impl Spinner {
    /// Starts spinning (no-op when stderr is not a terminal or with `-q`).
    pub fn start(message: impl Into<String>) -> Spinner {
        let ui = ui::get();
        if !ui.stderr_tty || ui.quiet {
            return Spinner {
                shared: None,
                thread: None,
                ansi: ui.ansi,
            };
        }
        let shared = Arc::new(Shared {
            message: Mutex::new(message.into()),
            stop: AtomicBool::new(false),
            draw: Mutex::new(()),
        });
        // A VT console is UTF-8 after `console::init`.
        let frames = if ui.unicode || ui.ansi {
            UNICODE_FRAMES
        } else {
            ASCII_FRAMES
        };
        let worker = Arc::clone(&shared);
        let color = ui.color_err;
        let ansi = ui.ansi;
        let thread = std::thread::Builder::new()
            .name("spinner".into())
            .spawn(move || {
                let mut i = 0usize;
                let mut last_len = 0usize;
                while !worker.stop.load(Ordering::Acquire) {
                    {
                        let _draw = worker.draw.lock().unwrap_or_else(PoisonError::into_inner);
                        let message = worker
                            .message
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        let frame = frames[i % frames.len()];
                        let line =
                            format!("{} {message}", ui::paint_with(color, frame, Tone::Info));
                        let mut err = std::io::stderr().lock();
                        if ansi {
                            let _ = write!(err, "\r\x1b[2K{line}");
                        } else {
                            let len = message.chars().count() + 2;
                            let blank = last_len.saturating_sub(len);
                            let _ = write!(err, "\r{line}{}", " ".repeat(blank));
                            last_len = len;
                        }
                        let _ = err.flush();
                    }
                    i = i.wrapping_add(1);
                    std::thread::park_timeout(FRAME_INTERVAL);
                }
            })
            .ok();
        Spinner {
            shared: Some(shared),
            thread,
            ansi,
        }
    }

    /// Replaces the message.
    pub fn set_message(&self, message: impl Into<String>) {
        if let Some(shared) = &self.shared {
            *shared
                .message
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = message.into();
        }
    }

    /// Prints a line to stdout above the spinner.
    pub fn println(&self, line: impl std::fmt::Display) {
        match &self.shared {
            Some(shared) => {
                let _draw = shared.draw.lock().unwrap_or_else(PoisonError::into_inner);
                let width = shared
                    .message
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .chars()
                    .count()
                    + 2;
                clear_line(self.ansi, width);
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
            None => println!("{line}"),
        }
    }

    /// Stops and erases the spinner line.
    pub fn finish(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        shared.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
        let width = shared
            .message
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .chars()
            .count()
            + 2;
        clear_line(self.ansi, width);
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A `label  [██████░░░░]  210 KB / 405 KB` line on stderr.
pub struct ProgressBar {
    label: String,
    enabled: bool,
    ansi: bool,
    color: bool,
    unicode: bool,
    last_drawn: Option<u64>,
}

impl ProgressBar {
    const WIDTH: usize = 24;

    pub fn new(label: impl Into<String>) -> ProgressBar {
        let ui = ui::get();
        ProgressBar {
            label: label.into(),
            enabled: ui.stderr_tty && !ui.quiet,
            ansi: ui.ansi,
            color: ui.color_err,
            unicode: ui.unicode || ui.ansi,
            last_drawn: None,
        }
    }

    /// Redraws for `done` of `total` bytes (total unknown → byte counter).
    pub fn update(&mut self, done: u64, total: Option<u64>) {
        if !self.enabled {
            return;
        }
        // Redraw at most every 8 KiB to keep the console fast.
        if let Some(last) = self.last_drawn
            && done < last.saturating_add(8 * 1024)
            && total.is_none_or(|t| done < t)
        {
            return;
        }
        self.last_drawn = Some(done);
        let line = render_bar(
            &self.label,
            done,
            total,
            Self::WIDTH,
            self.unicode,
            self.color,
        );
        let mut err = std::io::stderr().lock();
        if self.ansi {
            let _ = write!(err, "\r\x1b[2K{line}");
        } else {
            let _ = write!(err, "\r{line}");
        }
        let _ = err.flush();
    }

    /// Erases the bar.
    pub fn finish(self) {
        if self.enabled && self.last_drawn.is_some() {
            clear_line(self.ansi, self.label.len() + Self::WIDTH + 30);
        }
    }
}

/// The bar text (no carriage return).
pub fn render_bar(
    label: &str,
    done: u64,
    total: Option<u64>,
    width: usize,
    unicode: bool,
    color: bool,
) -> String {
    let (full, empty) = if unicode { ("█", "░") } else { ("#", "-") };
    match total.filter(|&t| t > 0) {
        Some(total) => {
            let done = done.min(total);
            let filled = usize::try_from(done.saturating_mul(width as u64) / total)
                .unwrap_or(width)
                .min(width);
            let bar = format!(
                "{}{}",
                ui::paint_with(color, full.repeat(filled), Tone::Info),
                ui::paint_with(color, empty.repeat(width - filled), Tone::Dim)
            );
            format!("{label}  {bar}  {} / {}", ui::bytes(done), ui::bytes(total))
        }
        None => format!("{label}  {}", ui::bytes(done)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_fills_proportionally() {
        let half = render_bar("dl", 50, Some(100), 10, false, false);
        assert_eq!(half, "dl  #####-----  50 B / 100 B");
        let full = render_bar("dl", 200, Some(100), 10, false, false);
        assert_eq!(full, "dl  ##########  100 B / 100 B");
        let empty = render_bar("dl", 0, Some(100), 4, true, false);
        assert_eq!(empty, "dl  ░░░░  0 B / 100 B");
        assert_eq!(render_bar("dl", 2048, None, 10, false, false), "dl  2 KB");
        assert_eq!(render_bar("dl", 5, Some(0), 10, false, false), "dl  5 B");
    }

    #[test]
    fn silent_spinner_is_a_no_op() {
        // Tests never run with a terminal on stderr under `cargo test`
        // capture; either way start/finish must not panic.
        let s = Spinner::start("working");
        s.set_message("still working");
        s.println("line");
        s.finish();
    }
}
