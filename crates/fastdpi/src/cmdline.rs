//! Command-line handling: splitting `$EDITOR`-style command strings and
//! building the argument list for an elevated relaunch.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// Splits a command string such as `"C:\Program Files\Code\code.exe" --wait`
/// into words, following the Windows (MSVCRT) rules: whitespace separates
/// words, `"` toggles quoting, `\"` is a literal quote, `2n` backslashes
/// before a quote become `n` backslashes and other backslashes are literal
/// (so paths need no escaping). On other platforms `'…'` quotes are
/// accepted too.
pub fn split_command_line(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                // Count the run of backslashes.
                let mut n = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                in_word = true;
                if chars.peek() == Some(&'"') && quote != Some('\'') {
                    current.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        current.push('"');
                    }
                } else {
                    current.extend(std::iter::repeat_n('\\', n));
                }
            }
            '"' if quote != Some('\'') => {
                in_word = true;
                if quote == Some('"') {
                    // `""` inside quotes is a literal quote (MSVCRT 2008+).
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        current.push('"');
                    } else {
                        quote = None;
                    }
                } else {
                    quote = Some('"');
                }
            }
            '\'' if !cfg!(windows) && quote != Some('"') => {
                in_word = true;
                quote = if quote == Some('\'') {
                    None
                } else {
                    Some('\'')
                };
            }
            c if c.is_whitespace() && quote.is_none() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                current.push(c);
            }
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

/// The editor command for `fastdpi profile edit`: `$VISUAL`, `$EDITOR`,
/// else `notepad.exe` on Windows and `vi` elsewhere.
pub fn editor_command(visual: Option<&OsStr>, editor: Option<&OsStr>) -> Vec<String> {
    for var in [visual, editor].into_iter().flatten() {
        let words = split_command_line(&var.to_string_lossy());
        if !words.is_empty() {
            return words;
        }
    }
    vec![if cfg!(windows) { "notepad.exe" } else { "vi" }.to_owned()]
}

/// Hidden flag marking an elevated relaunch (the child pauses before its
/// console window closes).
pub const RELAUNCHED_FLAG: &str = "--relaunched";

/// Arguments for relaunching this invocation elevated: the original
/// arguments, plus `--home <root>` when the data directory came from the
/// environment (an elevated process does not inherit the caller's
/// environment), plus [`RELAUNCHED_FLAG`].
pub fn relaunch_args(original: &[OsString], home: Option<&Path>) -> Vec<OsString> {
    let mut args: Vec<OsString> = original.to_vec();
    let has_home = original.iter().any(|a| {
        let a = a.to_string_lossy();
        a == "--home" || a.starts_with("--home=")
    });
    if let Some(home) = home
        && !has_home
    {
        args.push("--home".into());
        args.push(home.as_os_str().to_owned());
    }
    if !original.iter().any(|a| a == RELAUNCHED_FLAG) {
        args.push(RELAUNCHED_FLAG.into());
    }
    args
}

/// Arguments for a background daemon: `daemon [--profile P] [--home DIR]`.
pub fn daemon_args(profile: Option<&str>, home: Option<&Path>) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["daemon".into()];
    if let Some(p) = profile {
        args.push("--profile".into());
        args.push(p.into());
    }
    if let Some(home) = home {
        args.push("--home".into());
        args.push(home.as_os_str().to_owned());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(s: &str) -> Vec<String> {
        split_command_line(s)
    }

    #[test]
    fn splits_plain_words() {
        assert_eq!(split("code --wait"), ["code", "--wait"]);
        assert_eq!(split("  vim   -n  "), ["vim", "-n"]);
        assert!(split("").is_empty());
        assert!(split("   ").is_empty());
    }

    #[test]
    fn keeps_quoted_paths_with_spaces() {
        assert_eq!(
            split(r#""C:\Program Files\Notepad++\notepad++.exe" -multiInst"#),
            [r"C:\Program Files\Notepad++\notepad++.exe", "-multiInst"]
        );
        assert_eq!(split(r#"a"b c"d"#), ["ab cd"]);
        assert_eq!(split(r#""""#), [""]);
    }

    #[test]
    fn msvcrt_backslash_rules() {
        // Backslashes not before a quote are literal.
        assert_eq!(split(r"C:\tools\ed.exe"), [r"C:\tools\ed.exe"]);
        // \" is a literal quote.
        assert_eq!(split(r#"say \"hi\""#), ["say", r#""hi""#]);
        // 2n backslashes + quote -> n backslashes, quote toggles.
        assert_eq!(split(r#""C:\dir\\" x"#), [r"C:\dir\", "x"]);
        // 2n+1 backslashes + quote -> n backslashes + literal quote.
        assert_eq!(split(r#"a\\\"b"#), [r#"a\"b"#]);
        // "" inside quotes is a literal quote.
        assert_eq!(split(r#""a""b""#), [r#"a"b"#]);
    }

    #[test]
    fn editor_fallbacks() {
        let none = editor_command(None, None);
        assert_eq!(none.len(), 1);
        assert_eq!(
            editor_command(Some(OsStr::new("code --wait")), Some(OsStr::new("vim"))),
            ["code", "--wait"]
        );
        assert_eq!(
            editor_command(Some(OsStr::new("  ")), Some(OsStr::new("vim"))),
            ["vim"]
        );
    }

    #[test]
    fn relaunch_adds_home_and_marker_once() {
        let original: Vec<OsString> = vec!["run".into(), "-p".into(), "turkey".into()];
        let home = Path::new(r"D:\fastdpi data");
        let args = relaunch_args(&original, Some(home));
        assert_eq!(
            args,
            [
                "run",
                "-p",
                "turkey",
                "--home",
                r"D:\fastdpi data",
                RELAUNCHED_FLAG
            ]
            .map(OsString::from)
        );

        // Already given on the command line: not duplicated.
        let original: Vec<OsString> =
            vec!["--home=X".into(), "auto".into(), RELAUNCHED_FLAG.into()];
        assert_eq!(relaunch_args(&original, Some(home)), original);

        let original: Vec<OsString> = vec!["driver".into(), "install".into()];
        assert_eq!(
            relaunch_args(&original, None),
            ["driver", "install", RELAUNCHED_FLAG].map(OsString::from)
        );
    }

    #[test]
    fn daemon_arguments() {
        assert_eq!(daemon_args(None, None), [OsString::from("daemon")]);
        assert_eq!(
            daemon_args(Some("turkey"), Some(Path::new("D:\\h"))),
            ["daemon", "--profile", "turkey", "--home", "D:\\h"].map(OsString::from)
        );
    }
}
