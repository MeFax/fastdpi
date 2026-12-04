//! Windows command-line quoting (the MSVCRT / `CommandLineToArgvW` rules).
//!
//! Windows passes a process a single command-line string; the C runtime
//! splits it back into `argv`. To round-trip arbitrary arguments:
//!
//! * an argument without whitespace or `"` (and not empty) is written as is;
//! * otherwise it is wrapped in `"…"`, every `"` inside becomes `\"`, and
//!   backslashes are doubled only when they precede a `"` (including the
//!   closing one), because backslashes are literal everywhere else.

#![cfg_attr(not(windows), allow(dead_code))]

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;

/// True when `arg` must be wrapped in quotes to survive the round trip.
fn needs_quotes(arg: &[u16]) -> bool {
    arg.is_empty()
        || arg.iter().any(|&c| {
            matches!(
                c,
                0x20 /* ' ' */ | 0x09 /* \t */ | 0x0A /* \n */ | 0x0B /* \v */ | QUOTE
            )
        })
}

/// Appends one argument to `out`, quoted and escaped as needed.
pub(crate) fn append_arg(out: &mut Vec<u16>, arg: &[u16]) {
    if !needs_quotes(arg) {
        out.extend_from_slice(arg);
        return;
    }
    out.reserve(arg.len() + 2);
    out.push(QUOTE);
    let mut backslashes = 0usize;
    for &c in arg {
        if c == BACKSLASH {
            backslashes += 1;
        } else {
            if c == QUOTE {
                // `n` backslashes + `"` → `2n + 1` backslashes + `"`.
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
            }
            backslashes = 0;
        }
        out.push(c);
    }
    // Backslashes before the closing quote must be doubled too.
    out.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    out.push(QUOTE);
}

/// Joins UTF-16 arguments into one space-separated, quoted command line
/// (without a trailing NUL).
pub(crate) fn join<I, A>(args: I) -> Vec<u16>
where
    I: IntoIterator<Item = A>,
    A: AsRef<[u16]>,
{
    let mut out = Vec::new();
    for (i, arg) in args.into_iter().enumerate() {
        if i > 0 {
            out.push(SPACE);
        }
        append_arg(&mut out, arg.as_ref());
    }
    out
}

/// Joins OS-string arguments into a NUL-terminated command line. Fails with
/// `InvalidInput` when an argument contains a NUL character.
#[cfg(windows)]
pub(crate) fn join_os(args: &[std::ffi::OsString]) -> std::io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;

    let wide: Vec<Vec<u16>> = args.iter().map(|a| a.encode_wide().collect()).collect();
    if wide.iter().any(|a| a.contains(&0)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "command-line argument contains a NUL character",
        ));
    }
    let mut line = join(&wide);
    line.push(0);
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quote(arg: &str) -> String {
        let wide: Vec<u16> = arg.encode_utf16().collect();
        let mut out = Vec::new();
        append_arg(&mut out, &wide);
        String::from_utf16(&out).unwrap()
    }

    fn join_str(args: &[&str]) -> String {
        let wide: Vec<Vec<u16>> = args.iter().map(|a| a.encode_utf16().collect()).collect();
        String::from_utf16(&join(&wide)).unwrap()
    }

    /// Reference implementation of the post-2008 MSVCRT argv parser for
    /// arguments after the program name.
    fn parse(line: &str) -> Vec<String> {
        let chars: Vec<char> = line.chars().collect();
        let mut args = Vec::new();
        let mut i = 0;
        loop {
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            let mut arg = String::new();
            let mut in_quotes = false;
            while i < chars.len() {
                let c = chars[i];
                if !in_quotes && (c == ' ' || c == '\t') {
                    break;
                }
                if c == '\\' {
                    let start = i;
                    while i < chars.len() && chars[i] == '\\' {
                        i += 1;
                    }
                    let n = i - start;
                    if i < chars.len() && chars[i] == '"' {
                        arg.extend(std::iter::repeat_n('\\', n / 2));
                        if n % 2 == 1 {
                            arg.push('"');
                            i += 1;
                        }
                    } else {
                        arg.extend(std::iter::repeat_n('\\', n));
                    }
                    continue;
                }
                if c == '"' {
                    if in_quotes && chars.get(i + 1) == Some(&'"') {
                        arg.push('"');
                        i += 2;
                        continue;
                    }
                    in_quotes = !in_quotes;
                    i += 1;
                    continue;
                }
                arg.push(c);
                i += 1;
            }
            args.push(arg);
        }
        args
    }

    const CASES: &[(&str, &str)] = &[
        ("abc", "abc"),
        ("", "\"\""),
        ("a b", "\"a b\""),
        ("a\tb", "\"a\tb\""),
        ("a\nb", "\"a\nb\""),
        ("a\"b", "\"a\\\"b\""),
        ("a\\b", "a\\b"),
        ("a\\\\b", "a\\\\b"),
        ("a\\\\b c", "\"a\\\\b c\""),
        ("a b\\", "\"a b\\\\\""),
        ("a b\\\\", "\"a b\\\\\\\\\""),
        ("\\\"", "\"\\\\\\\"\""),
        (
            "C:\\Program Files\\fastdpi\\",
            "\"C:\\Program Files\\fastdpi\\\\\"",
        ),
        (
            "C:\\Program Files\\fastdpi.exe",
            "\"C:\\Program Files\\fastdpi.exe\"",
        ),
        ("--profile=default", "--profile=default"),
        ("\"", "\"\\\"\""),
        ("ünïcödé ✓", "\"ünïcödé ✓\""),
    ];

    #[test]
    fn quoting_table() {
        for (input, expected) in CASES {
            assert_eq!(quote(input), *expected, "quoting {input:?}");
        }
    }

    #[test]
    fn quoted_args_round_trip_through_reference_parser() {
        let args: Vec<&str> = CASES.iter().map(|(input, _)| *input).collect();
        let line = join_str(&args);
        assert_eq!(parse(&line), args);
    }

    #[test]
    fn join_separates_with_single_spaces() {
        assert_eq!(
            join_str(&["daemon", "--profile", "my profile"]),
            "daemon --profile \"my profile\""
        );
        assert_eq!(join_str(&[]), "");
    }

    /// Cross-check against the real Windows parser.
    #[cfg(windows)]
    #[test]
    fn quoted_args_round_trip_through_command_line_to_argv() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

        let args: Vec<&str> = CASES.iter().map(|(input, _)| *input).collect();
        // CommandLineToArgvW parses the first token as the program name.
        let mut line: Vec<u16> = "prog.exe ".encode_utf16().collect();
        let wide: Vec<Vec<u16>> = args.iter().map(|a| a.encode_utf16().collect()).collect();
        line.extend(join(&wide));
        line.push(0);

        let mut argc = 0i32;
        // SAFETY: `line` is NUL-terminated; `argc` is a valid out pointer.
        let argv = unsafe { CommandLineToArgvW(line.as_ptr(), &mut argc) };
        assert!(!argv.is_null());
        let mut parsed = Vec::new();
        for i in 0..argc as usize {
            // SAFETY: argv has `argc` valid NUL-terminated entries.
            let s = unsafe { *argv.add(i) };
            let mut len = 0;
            // SAFETY: walking a NUL-terminated string.
            while unsafe { *s.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: `len` code units are readable.
            parsed.push(String::from_utf16(unsafe { std::slice::from_raw_parts(s, len) }).unwrap());
        }
        // SAFETY: argv was allocated by CommandLineToArgvW.
        unsafe { LocalFree(argv.cast()) };

        assert_eq!(parsed.first().map(String::as_str), Some("prog.exe"));
        assert_eq!(&parsed[1..], args.as_slice());
    }

    #[cfg(windows)]
    #[test]
    fn join_os_rejects_nul_and_terminates() {
        use std::ffi::OsString;
        let line = join_os(&[OsString::from("a b"), OsString::from("c")]).unwrap();
        assert_eq!(line.last(), Some(&0));
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            "\"a b\" c"
        );
        let err = join_os(&[OsString::from("a\0b")]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
