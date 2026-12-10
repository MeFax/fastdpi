//! Reading files outside the data directory ([`read_outside`](crate::datadir::read_outside)).

use super::SHARE_ALL;
use super::handle::{
    final_path, handle_info, is_dir, is_link, is_reparse, link_error, open_no_follow, reparse_error, with_path,
};
use crate::fsacl::{Exposure, Role, Rules, Security, evaluate_with};
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL, SYNCHRONIZE};

pub(in crate::datadir) fn why_not_local(path: &Path) -> Option<&'static str> {
    match std::path::absolute(path) {
        Ok(absolute) => local_drive(&absolute).err(),
        Err(_) => Some("is not a full path on a drive"),
    }
}

/// The letter of the local drive `absolute` is on, or why it is not on
/// one (see [`why_not_local`]).
fn local_drive(absolute: &Path) -> Result<u8, &'static str> {
    use std::path::{Component, Prefix};
    let mut components = absolute.components();
    let (Some(Component::Prefix(prefix)), Some(Component::RootDir)) = (components.next(), components.next()) else {
        return Err("is not a full path on a drive");
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return Err("is a network or device path; only files on local drives are read");
    };
    if !is_local_drive(letter) {
        return Err("is not on a local drive (a network drive, or none); only files on local drives are read");
    }
    Ok(letter)
}

pub(in crate::datadir) fn read_outside(path: &Path) -> io::Result<Vec<u8>> {
    read_checked(path, true)
}

pub(in crate::datadir) fn read_local(path: &Path) -> io::Result<Vec<u8>> {
    read_checked(path, false)
}

/// [`read_outside`], judging who may change the file and the folders
/// above it only with `check_access` ([`read_local`] does not).
fn read_checked(path: &Path, check_access: bool) -> io::Result<Vec<u8>> {
    use std::path::Component;
    let refuse = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("{} {why}", path.display()));
    let absolute = std::path::absolute(path)?;
    let letter = local_drive(&absolute).map_err(refuse)?;
    let mut names = Vec::new();
    // After the drive and its root.
    for component in absolute.components().skip(2) {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(refuse("is not a plain full path")),
        }
    }
    if names.is_empty() {
        return Err(refuse("is not a file"));
    }
    // From the volume root down, every folder is opened without
    // following it (a link is never followed, least of all to another
    // computer) and judged by its handle: nobody but the trusted
    // accounts may rename it, or, for the file's own folder, add to it.
    let mut current = PathBuf::from(format!("{}:\\", char::from(letter)));
    let meta = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let judge = |file: &File, at: &Path, role: Role| -> io::Result<()> {
        if !check_access {
            return Ok(());
        }
        let security = Security::of_handle(file.as_raw_handle())?;
        match evaluate_with(security.owner, security.dacl, role, Rules::default())? {
            None => Ok(()),
            Some((sid, account, what)) => {
                let exposure = Exposure { path: at.to_path_buf(), sid, account, what };
                Err(refuse(&format!("can be changed by other accounts: {exposure}")))
            }
        }
    };
    let root = open_no_follow(&current, meta, SHARE_ALL).map_err(|e| with_path(&current, "cannot open", e))?;
    judge(&root, &current, Role::Root)?;
    let mut folders = vec![root];
    let last = names.len() - 1;
    for (index, name) in names.iter().enumerate() {
        current.push(name);
        let (access, share) = if index == last { (GENERIC_READ | meta, FILE_SHARE_READ) } else { (meta, SHARE_ALL) };
        let file = match open_no_follow(&current, access, share) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", path.display())));
            }
            Err(e) => return Err(with_path(&current, "cannot open", e)),
        };
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            return Err(if is_link(&file)? { link_error(&current) } else { reparse_error(&current) });
        }
        if is_dir(&info) != (index != last) {
            let what = if index == last { "is a directory" } else { "is not a directory" };
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} {what}", current.display())));
        }
        let role = match last - index {
            0 => Role::File,
            1 => Role::Dir,
            _ => Role::Ancestor,
        };
        judge(&file, &current, role)?;
        if index != last {
            folders.push(file);
            continue;
        }
        // Other names of the file (System32 shares its files with WinSxS)
        // change nothing: its own permissions, judged above, decide who
        // may write it, and nobody else could have made one.
        //
        // Whatever the folders were when they were opened, this is where
        // the file really is.
        let actual = final_path(&file)?.to_lowercase();
        let expected = format!(r"\\?\{}", absolute.display()).to_lowercase();
        if actual != expected {
            return Err(refuse(&format!("leads to {actual}; give the file's real full path")));
        }
        let mut file = file;
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).map_err(|e| with_path(path, "cannot read", e))?;
        return Ok(contents);
    }
    Err(refuse("is not a file"))
}

/// True when the drive `letter` (`b'C'`) is a local one: not a network
/// share, and there at all. Asked of the system without opening
/// anything on the drive.
fn is_local_drive(letter: u8) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;
    let root: Vec<u16> = format!("{}:\\", char::from(letter)).encode_utf16().chain([0]).collect();
    // SAFETY: `root` is NUL-terminated.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    matches!(kind, DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{TempDir, junction};
    use std::fs;

    #[test]
    fn outside_reads_stay_on_local_files_only_administrators_change() {
        // Refused before anything is opened: nothing reaches the network.
        for path in [
            r"\\attacker.invalid\share\list.txt",
            r"\\?\UNC\attacker.invalid\share\list.txt",
            r"\\?\C:\Windows\System32\svchost.exe",
            r"\\.\C:\Windows\System32\svchost.exe",
        ] {
            let err = crate::datadir::read_outside(Path::new(path)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{path}: {err}");
            assert!(err.to_string().contains("network or device path"), "{path}: {err}");
            let why = crate::datadir::why_not_local(Path::new(path));
            assert!(why.is_some_and(|why| err.to_string().ends_with(why)), "{path}: {why:?}");
        }
        assert_eq!(crate::datadir::why_not_local(Path::new(r"C:\Windows\System32\svchost.exe")), None);
        assert!(is_local_drive(b'C') || !Path::new(r"C:\").exists());
        assert!((b'A'..=b'Z').any(|letter| !is_local_drive(letter)), "some drive letter is unused");

        // Only administrators can change System32.
        let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let svchost = system32.join("svchost.exe");
        assert_eq!(crate::datadir::read_outside(&svchost).unwrap(), fs::read(&svchost).unwrap());
        let err = crate::datadir::read_outside(&system32.join("fastdpi-no-such-list.txt")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(crate::datadir::read_outside(&system32).is_err(), "a folder is not a list");

        // A file of the account running the tests: it could change it
        // after any check, so it is refused.
        let home = TempDir::new("outside");
        let mine = home.0.join("mine.txt");
        fs::write(&mine, b"example.com").unwrap();
        let err = crate::datadir::read_outside(&mine).unwrap_err();
        assert!(err.to_string().contains("can be changed by other accounts"), "{err}");
        // A link is never followed, wherever it leads.
        junction(&home.0.join("link"), &system32);
        assert!(crate::datadir::read_outside(&home.0.join("link").join("svchost.exe")).is_err());
        fs::remove_dir(home.0.join("link")).unwrap();
    }

    /// `read_local` reads files any account could change (elevated code
    /// shows or validates them, never runs them), but nothing it reads may
    /// lead elsewhere: no network path, no link on the way.
    #[test]
    fn local_reads_take_any_local_file_but_follow_nothing() {
        for path in [r"\\attacker.invalid\share\x.toml", r"\\?\UNC\attacker.invalid\share\x.toml", r"\\.\pipe\x"] {
            let err = crate::datadir::read_local(Path::new(path)).unwrap_err();
            assert!(err.to_string().contains("network or device path"), "{path}: {err}");
        }
        let home = TempDir::new("local");
        let mine = home.0.join("mine.toml");
        fs::write(&mine, b"extends = \"minimal\"").unwrap();
        assert_eq!(crate::datadir::read_local(&mine).unwrap(), b"extends = \"minimal\"");
        let err = crate::datadir::read_local(&home.0.join("missing.toml")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        let target = home.0.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("x.toml"), b"planted").unwrap();
        junction(&home.0.join("link"), &target);
        let err = crate::datadir::read_local(&home.0.join("link").join("x.toml")).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        fs::remove_dir(home.0.join("link")).unwrap();
    }
}
