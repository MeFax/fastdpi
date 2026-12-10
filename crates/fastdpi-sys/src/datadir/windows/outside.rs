//! Reading files outside the data directory ([`read_outside`](crate::datadir::read_outside)).

use super::SHARE_ALL;
use super::handle::{
    final_path, handle_info, is_dir, is_link, is_reparse, link_error, open_child, open_no_follow, reparse_error,
    with_path,
};
use crate::datadir::{LocalFile, Refusal, Refused};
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
    read_all(open_checked(path, true)?, path)
}

pub(in crate::datadir) fn read_local(path: &Path) -> io::Result<Vec<u8>> {
    read_all(open_checked(path, false)?, path)
}

pub(in crate::datadir) fn open_outside(path: &Path) -> io::Result<LocalFile> {
    open_checked(path, true)
}

pub(in crate::datadir) fn open_local(path: &Path) -> io::Result<LocalFile> {
    open_checked(path, false)
}

fn read_all(mut local: LocalFile, path: &Path) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    local.file.read_to_end(&mut contents).map_err(|e| with_path(path, "cannot read", e))?;
    Ok(contents)
}

/// [`open_outside`], judging who may change the file and the folders
/// above it only with `check_access` ([`open_local`] does not).
fn open_checked(path: &Path, check_access: bool) -> io::Result<LocalFile> {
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
    // Only the volume root is opened by its path; everything below by
    // name inside the folder opened before it, so a folder renamed or
    // swapped for a junction after it was opened leads nowhere else.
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
                let error = refuse(&format!("can be changed by other accounts: {exposure}"));
                Err(Refusal::error(Refused::Exposed(exposure), error))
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
        let parent = folders.last().expect("the volume root is open");
        let file = match open_child(parent, name, access, share) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", path.display())));
            }
            Err(e) => return Err(with_path(&current, "cannot open", e)),
        };
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            let error = if is_link(&file)? { link_error(&current) } else { reparse_error(&current) };
            return Err(Refusal::error(Refused::Link(current), error));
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
            super::after_folder(&current);
            continue;
        }
        // Other names of the file (System32 shares its files with WinSxS)
        // change nothing: its own permissions, judged above, decide who
        // may write it, and nobody else could have made one.
        //
        // Where the file really is: the folders on the way may have been
        // moved since they were opened.
        let real = final_path(&file)?;
        let actual = real.to_lowercase();
        let expected = format!(r"\\?\{}", long_names(&absolute).display()).to_lowercase();
        if actual != expected {
            return Err(refuse(&format!("leads to {actual}; give the file's real full path")));
        }
        return Ok(LocalFile { file, path: crate::fsacl::simplify(Path::new(&real)) });
    }
    Err(refuse("is not a file"))
}

/// `absolute` with any 8.3 short names (`RUNNER~1`, `PROGRA~1`) spelled
/// out, as the final path of the file spells them. Only names are looked
/// up: a link on the way is not resolved here, so a path through one still
/// differs from the file's final path and is refused.
fn long_names(absolute: &Path) -> PathBuf {
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    if !absolute.as_os_str().to_string_lossy().contains('~') {
        return absolute.to_path_buf();
    }
    let wide = crate::win::wide(absolute);
    let mut buffer = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated and `buffer` holds `len` u16s.
    let len = unsafe { GetLongPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return absolute.to_path_buf();
    }
    use std::os::windows::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len]))
}

/// True when the drive `letter` (`b'C'`) is a local one: not a network
/// share, and there at all. Asked of the system without opening
/// anything on the drive.
pub(super) fn is_local_drive(letter: u8) -> bool {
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
    use crate::datadir::windows::testutil::{TempDir, junction, lock_exclusively, swap_for_junction, when_opened};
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
        // A path spelled with 8.3 short names (as %TEMP% is on CI runners)
        // is the same file, where the volume keeps short names.
        let long_folder = home.0.join("a folder with a long name");
        fs::create_dir_all(&long_folder).unwrap();
        fs::write(long_folder.join("x.toml"), b"short").unwrap();
        if let Some(short) = short_name(&long_folder) {
            assert_eq!(crate::datadir::read_local(&short.join("x.toml")).unwrap(), b"short", "{}", short.display());
        }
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

    /// The open file is the one checked, at its real path, and a refusal
    /// says why: a link on the way, or another account that could change
    /// the file or a folder above it.
    #[test]
    fn opened_files_stay_held_and_refusals_tell_why() {
        use crate::datadir::{open_local, open_outside, refused_exposure, refused_link};
        let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let svchost = system32.join("svchost.exe");
        let held = open_outside(&svchost).unwrap();
        assert_eq!(held.path, crate::fsacl::canonical(&svchost).unwrap());

        let home = TempDir::new("open");
        let mine = home.0.join("mine.txt");
        fs::write(&mine, b"mine").unwrap();
        let held = open_local(&mine).unwrap();
        assert_eq!(held.path, crate::fsacl::canonical(&mine).unwrap());
        assert!(fs::write(&mine, b"changed").is_err(), "writers are denied while it is held");
        assert!(fs::rename(&mine, home.0.join("moved.txt")).is_err(), "so is renaming it");
        assert_eq!(fs::read(&mine).unwrap(), b"mine", "readers are not");
        drop(held);

        let err = open_outside(&mine).unwrap_err();
        let exposure = refused_exposure(&err).expect("an exposure");
        assert!(mine.starts_with(&exposure.path) || exposure.path.starts_with(&home.0), "{exposure}");
        assert_eq!(refused_link(&err), None);

        let link = home.0.join("link");
        junction(&link, &home.0);
        for err in [open_local(&link.join("mine.txt")).unwrap_err(), open_local(&link).unwrap_err()] {
            assert_eq!(refused_link(&err), Some(link.as_path()), "{err}");
            assert!(refused_exposure(&err).is_none());
            assert!(err.to_string().contains("junction"), "{err}");
        }
        let err = open_local(&home.0.join("missing.txt")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(refused_link(&err), None);
        fs::remove_dir(&link).unwrap();
    }

    /// As `checked_reads_never_pass_through_a_folder_swapped_for_a_link`
    /// for a file outside the data directory.
    #[test]
    fn local_reads_never_pass_through_a_folder_swapped_for_a_link() {
        let home = TempDir::new("local-swap");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(home.0.join("lists").join("deep")).unwrap();
        fs::create_dir_all(elsewhere.join("deep")).unwrap();
        let file = home.0.join("lists").join("deep").join("x.txt");
        fs::write(&file, b"mine").unwrap();
        fs::write(elsewhere.join("deep").join("x.txt"), b"planted").unwrap();
        let _locked = lock_exclusively(&elsewhere.join("deep").join("x.txt"));

        let lists = home.0.join("lists");
        let _swap = when_opened(&lists, {
            let (lists, elsewhere) = (lists.clone(), elsewhere.clone());
            move || swap_for_junction(&lists, &elsewhere)
        });
        let err = crate::datadir::read_local(&file).unwrap_err();
        assert!(!err.to_string().contains("in use"), "went through the junction: {err}");
        assert!(err.to_string().contains("leads to"), "{err}");
        let err = crate::datadir::read_local(&file).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
    }

    /// The 8.3 short spelling of `path`, when the volume keeps one.
    fn short_name(path: &Path) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let wide = crate::win::wide(path);
        let mut buffer = vec![0u16; 1024];
        // SAFETY: `wide` is NUL-terminated and `buffer` holds `len` u16s.
        let len = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        let short = PathBuf::from(std::ffi::OsString::from_wide(buffer.get(..len)?));
        (len > 0 && short.to_string_lossy().contains('~')).then_some(short)
    }
}
