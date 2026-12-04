//! Command-line quoting for Windows.
//!
//! Windows passes a process one command-line string; the child splits it
//! with the MSVC CRT / `CommandLineToArgvW` rules. These helpers build a
//! string that splits back into exactly the given arguments.

use std::iter::repeat_n;

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;

/// Appends `arg` (UTF-16, no NUL) to `line`, separated by a space and quoted
/// when needed.
pub(crate) fn push_arg(line: &mut Vec<u16>, arg: &[u16]) {
    if !line.is_empty() {
        line.push(SPACE);
    }
    let needs_quotes = arg.is_empty() || arg.iter().any(|&c| matches!(c, 0x20 | 0x09 | 0x0a | 0x0b) || c == QUOTE);
    if !needs_quotes {
        line.extend_from_slice(arg);
        return;
    }
    line.push(QUOTE);
    let mut backslashes = 0;
    for &c in arg {
        if c == BACKSLASH {
            backslashes += 1;
        } else {
            if c == QUOTE {
                // Backslashes are literal unless they precede a quote: then
                // each one is doubled and the quote itself escaped.
                line.extend(repeat_n(BACKSLASH, backslashes + 1));
            }
            backslashes = 0;
        }
        line.push(c);
    }
    // Trailing backslashes would otherwise escape the closing quote.
    line.extend(repeat_n(BACKSLASH, backslashes));
    line.push(QUOTE);
}

/// Appends a program path. The CRT does not process escapes in the first
/// token, and paths cannot contain `"`, so it is simply wrapped in quotes.
pub(crate) fn push_program(line: &mut Vec<u16>, program: &[u16]) {
    if !line.is_empty() {
        line.push(SPACE);
    }
    line.push(QUOTE);
    line.extend_from_slice(program);
    line.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join(args: &[&str]) -> String {
        let mut line = Vec::new();
        for arg in args {
            push_arg(&mut line, &arg.encode_utf16().collect::<Vec<_>>());
        }
        String::from_utf16(&line).unwrap()
    }

    #[test]
    fn plain_arguments_are_left_alone() {
        assert_eq!(join(&["daemon", "--profile", "default"]), "daemon --profile default");
    }

    #[test]
    fn spaces_and_empty_arguments_are_quoted() {
        assert_eq!(join(&["a b", ""]), r#""a b" """#);
    }

    #[test]
    fn quotes_and_backslashes_are_escaped() {
        assert_eq!(join(&[r#"say "hi""#]), r#""say \"hi\"""#);
        assert_eq!(join(&[r#"a\"b"#]), r#""a\\\"b""#);
        // Backslashes not followed by a quote stay literal...
        assert_eq!(join(&[r"C:\dir\file"]), r"C:\dir\file");
        // ...except before the closing quote.
        assert_eq!(join(&[r"C:\my dir\"]), r#""C:\my dir\\""#);
    }

    #[test]
    fn program_is_always_quoted() {
        let mut line = Vec::new();
        push_program(&mut line, &r"C:\Program Files\fastdpi\fastdpi.exe".encode_utf16().collect::<Vec<_>>());
        push_arg(&mut line, &"service".encode_utf16().collect::<Vec<_>>());
        assert_eq!(String::from_utf16(&line).unwrap(), r#""C:\Program Files\fastdpi\fastdpi.exe" service"#);
    }
}
