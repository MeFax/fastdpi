//! Checked access to files inside the root ([`DataRoot::read`](crate::datadir::DataRoot::read)).

use super::SHARE_ALL;
use super::handle::{
    check_root_path, final_path, handle_info, is_dir, is_link, is_reparse, link_error, open_child, reparse_error,
    with_path,
};
use crate::datadir::DataRoot;
use crate::datadir::root::{Want, outside};
use crate::fsacl::{Exposure, Role, Rules, Security, evaluate_with, writable_by_non_admins};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL, SYNCHRONIZE};

/// The root's final path, lower-cased, after checking it.
pub(in crate::datadir) fn open_root(root: &Path, protected: bool) -> io::Result<String> {
    check_root_path(root)?;
    // From the volume root down, never through a path: a folder above
    // swapped for a link since the check is not followed either.
    let file = super::walk::open(root, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
        .map_err(|e| with_path(root, "cannot open the data directory", e))?;
    let info = handle_info(&file)?;
    if is_reparse(&info) {
        return Err(if is_link(&file)? { link_error(root) } else { reparse_error(root) });
    }
    if !is_dir(&info) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", root.display())));
    }
    if protected && let Some(exposure) = writable_by_non_admins(root)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the data directory is not limited to administrators: {exposure}"),
        ));
    }
    Ok(final_path(&file)?.to_lowercase())
}

pub(in crate::datadir) fn read(data: &DataRoot, path: &Path) -> io::Result<Option<Vec<u8>>> {
    let Some(mut file) = open_checked(data, path, Want::File)? else { return Ok(None) };
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).map_err(|e| with_path(path, "cannot read", e))?;
    Ok(Some(contents))
}

pub(in crate::datadir) fn read_owned(
    data: &DataRoot,
    path: &Path,
    also_trusted: Option<&str>,
) -> io::Result<Option<Vec<u8>>> {
    let Some(mut file) = open_checked(data, path, Want::File)? else { return Ok(None) };
    let security = Security::of_handle(file.as_raw_handle())?;
    if let Some((sid, account)) = crate::fsacl::untrusted_owner(security.owner, also_trusted)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} belongs to {}, not to an administrator", path.display(), account.unwrap_or(sid)),
        ));
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).map_err(|e| with_path(path, "cannot read", e))?;
    Ok(Some(contents))
}

pub(in crate::datadir) fn check(data: &DataRoot, path: &Path, want: Want) -> io::Result<bool> {
    Ok(open_checked(data, path, want)?.is_some())
}

/// Opens `path` inside the root, checking it and every folder on the
/// way as described in the module docs; `None` when something on the
/// way does not exist.
///
/// The root is opened as [`DataRoot::open`] opened it: every folder from
/// the volume root down by name inside the one before it
/// ([`super::walk::open`]). Every entry below is opened by name inside
/// the folder handle opened before it ([`open_child`]), never through a
/// path, and none is followed: a folder on the way that is renamed, or swapped for a
/// junction, after it was opened cannot send the walk anywhere else, to
/// another computer least of all.
fn open_checked(data: &DataRoot, path: &Path, want: Want) -> io::Result<Option<File>> {
    let relative = data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    let private = data.is_private(&relative);
    let names: Vec<&OsStr> = relative.iter().collect();
    let mut current = data.root.clone();
    let mut parent = match super::walk::open(&current, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL) {
        Ok(root) => root,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(with_path(&current, "cannot open the data directory", e)),
    };
    let info = handle_info(&parent)?;
    if is_reparse(&info) {
        return Err(if is_link(&parent)? { link_error(&current) } else { reparse_error(&current) });
    }
    for (index, name) in names.iter().enumerate() {
        current.push(name);
        let last = index + 1 == names.len();
        let reading = last && want == Want::File;
        let (access, share) = if reading {
            // Nobody may write it while it is checked and read.
            (GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
        } else {
            (READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
        };
        let file = match open_child(&parent, name, access, share) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(with_path(&current, "cannot open", e)),
        };
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            return Err(if is_link(&file)? { link_error(&current) } else { reparse_error(&current) });
        }
        let is_dir = is_dir(&info);
        if is_dir != (!last || want == Want::Dir) {
            let what = if is_dir { "is a directory" } else { "is not a directory" };
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} {what}", current.display())));
        }
        if !is_dir && info.nNumberOfLinks > 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} has {} names (hard links); fastdpi only uses files that have one",
                    current.display(),
                    info.nNumberOfLinks
                ),
            ));
        }
        if data.protected {
            let role = if last {
                if is_dir { Role::Dir } else { Role::File }
            } else if index + 2 == names.len() && want == Want::File {
                Role::Dir
            } else {
                Role::Ancestor
            };
            let security = Security::of_handle(file.as_raw_handle())?;
            let rules = Rules { private, ..Rules::default() };
            if let Some((sid, account, what)) = evaluate_with(security.owner, security.dacl, role, rules)? {
                let exposure = Exposure { path: current.clone(), sid, account, what };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{exposure}, so fastdpi will not use it with administrator rights"),
                ));
            }
        }
        if last {
            // Where the file really is: the folders on the way may have
            // been moved since they were opened.
            let actual = final_path(&file)?.to_lowercase();
            let mut expected = data.final_root.clone();
            for name in &names {
                expected.push('\\');
                expected.push_str(&name.to_string_lossy().to_lowercase());
            }
            if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} leads to {actual}, outside the data directory", current.display()),
                ));
            }
            return Ok(Some(file));
        }
        super::after_folder(&current);
        parent = file;
    }
    Err(outside(&data.root, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{
        TempDir, give_to, junction, lock_exclusively, swap_for_junction, when_opened,
    };
    use std::fs::{self, OpenOptions};

    #[test]
    fn checked_reads_refuse_links_and_escapes() {
        let home = TempDir::new("checked");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(root.join("lists").join("mine.txt"), b"example.com").unwrap();
        fs::write(elsewhere.join("x.toml"), b"evil").unwrap();
        junction(&root.join("profiles"), &elsewhere);

        let data = DataRoot::open(&root, &["state"], false).unwrap();
        assert_eq!(data.read(&root.join("lists").join("mine.txt")).unwrap().as_deref(), Some(&b"example.com"[..]));
        // Lexical `..` that stays inside is fine; leaving is not.
        assert!(data.check_file(&root.join("profiles").join("..").join("lists").join("mine.txt")).unwrap());
        let err = data.read(&root.join("..").join("elsewhere").join("x.toml")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        // Through the junction: refused, never read.
        let err = data.read(&root.join("profiles").join("x.toml")).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        let err = data.check_dir(&root.join("profiles")).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        // Missing things are not errors.
        assert_eq!(data.read(&root.join("lists").join("nope.txt")).unwrap(), None);
        assert!(!data.check_dir(&root.join("plugins")).unwrap());
        // Kinds are checked.
        assert!(data.check_file(&root.join("lists")).is_err());
        assert!(data.check_dir(&root.join("lists").join("mine.txt")).is_err());
    }

    /// A folder on the way swapped for a junction right after the walk
    /// opened it: the walk never goes through the junction (it could
    /// lead to `\RPC Control` and on to another computer). The file
    /// behind it is locked, so going there would show as "in use".
    #[test]
    fn checked_reads_never_pass_through_a_folder_swapped_for_a_link() {
        let home = TempDir::new("checked-swap");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(root.join("profiles").join("deep")).unwrap();
        fs::create_dir_all(elsewhere.join("deep")).unwrap();
        let file = root.join("profiles").join("deep").join("x.toml");
        fs::write(&file, b"mine").unwrap();
        fs::write(elsewhere.join("deep").join("x.toml"), b"planted").unwrap();
        let _locked = lock_exclusively(&elsewhere.join("deep").join("x.toml"));
        let data = DataRoot::open(&root, &[], false).unwrap();

        let profiles = root.join("profiles");
        let _swap = when_opened(&profiles, {
            let (profiles, elsewhere) = (profiles.clone(), elsewhere.clone());
            move || swap_for_junction(&profiles, &elsewhere)
        });
        let err = data.read(&file).unwrap_err();
        assert!(!err.to_string().contains("in use"), "went through the junction: {err}");
        assert!(err.to_string().contains("outside the data directory"), "{err}");
        // Now that it is there, the junction itself is refused.
        let err = data.read(&file).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        assert!(profiles.with_extension("aside").join("deep").join("x.toml").exists());
    }

    /// A file is read only when an administrator (or the account named)
    /// owns it: anybody may have put one in a directory they made.
    #[test]
    fn owned_reads_take_only_what_administrators_own() {
        let home = TempDir::new("owned");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("record.json");
        fs::write(&file, b"{}").unwrap();
        let me = crate::admin::current_user_sid().unwrap();
        // Whoever runs the tests, the file is theirs now (elevated, files
        // are the Administrators' by default).
        give_to(&file, &me);
        let data = DataRoot::open(&root, &[], false).unwrap();
        let err = data.read_owned(&file, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("not to an administrator"), "{err}");
        assert_eq!(data.read_owned(&file, Some(&me)).unwrap().as_deref(), Some(&b"{}"[..]));
        assert_eq!(data.read_owned(&root.join("missing.json"), None).unwrap(), None);
        if crate::admin::is_elevated() {
            give_to(&file, "BA");
            assert_eq!(data.read_owned(&file, None).unwrap().as_deref(), Some(&b"{}"[..]));
        }
    }

    #[test]
    fn checked_reads_refuse_hard_links_and_writers() {
        let home = TempDir::new("checked-hardlink");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::write(home.0.join("outside.txt"), b"x").unwrap();
        fs::hard_link(home.0.join("outside.txt"), root.join("lists").join("linked.txt")).unwrap();
        fs::write(root.join("lists").join("busy.txt"), b"y").unwrap();
        let data = DataRoot::open(&root, &[], false).unwrap();
        let err = data.read(&root.join("lists").join("linked.txt")).unwrap_err();
        assert!(err.to_string().contains("hard links"), "{err}");
        // Someone holding it open for writing could change it after the check.
        let _writer = OpenOptions::new().write(true).open(root.join("lists").join("busy.txt")).unwrap();
        let err = data.read(&root.join("lists").join("busy.txt")).unwrap_err();
        assert!(err.to_string().contains("in use"), "{err}");
    }

    #[test]
    fn protected_roots_refuse_what_other_accounts_can_change() {
        // Everything under the temp folder belongs to the user running
        // the tests: exactly what an elevated engine must not trust.
        let home = TempDir::new("protected");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(&root).unwrap();
        let err = DataRoot::open(&root, &[], true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("not limited to administrators"), "{err}");
    }
}
