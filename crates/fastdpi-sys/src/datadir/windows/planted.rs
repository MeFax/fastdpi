//! Something another account put where the root belongs: a file, or a
//! junction, symbolic link or other reparse point, instead of a folder.
//!
//! `%ProgramData%` lets every user create folders (and so junctions) in
//! it, so a standard user can make `%ProgramData%\fastdpi` before the first
//! elevated start. A folder is rebuilt like any tree another account could
//! change; anything else could never be used, and refusing it would stop
//! every elevated start until an administrator removed it. So it is moved
//! aside, by renaming the very object that was judged, never following it.

use super::handle::{file_id, handle_info, is_dir, is_in_use, is_link, is_reparse, open_no_follow, retry_in_use};
use super::quarantine::quarantine_name_now;
use super::rebuild::rename_handle_no_replace;
use super::{Principals, SHARE_ALL};
use crate::datadir::Quarantined;
use crate::fsacl::{Security, untrusted_owner};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE};

/// What stands where the root belongs, when it has to go.
struct Planted {
    /// E.g. "a junction or symbolic link that PC\bob owns".
    description: String,
    /// The account that owns it, when that can be told.
    owner: Option<String>,
    /// Which object it is (see [`file_id`]).
    id: (u32, u32, u32),
}

/// Moves what stands at `root` aside when it is not a folder (a file, or a
/// junction, symbolic link or other reparse point) and an account other
/// than SYSTEM, Administrators and TrustedInstaller owns it, or its owner
/// cannot be read: renamed, never followed, to
/// `<root>.quarantine-<date>-<time>` next to it, so that a new root can take
/// the name. Returns what was moved.
///
/// `None` when nothing is there, when it is a folder (the lockdown judges
/// that like any tree), and when a trusted account made it (the checks
/// that follow refuse it, as an administrator's choice that fastdpi does
/// not undo).
///
/// Fails, naming the owner and what to do, when it cannot be moved: a
/// program holds it open without sharing deletion.
pub(super) fn move_aside(root: &Path, who: &Principals) -> io::Result<Option<Quarantined>> {
    let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else { return Ok(None) };
    let Some(planted) = inspect(root, who)? else { return Ok(None) };
    let base = format!("{}.{}", name.display(), quarantine_name_now());
    let moved_to = retry_in_use(|| open_no_follow(root, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL))
        .and_then(|file| {
            // Only what was judged above: a name swapped meanwhile is left
            // to the next start.
            if file_id(&handle_info(&file)?) != planted.id {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "it was replaced while the data directory was being secured",
                ));
            }
            retry_in_use(|| rename_aside(&file, parent, &base))
        })
        .map_err(|e| stuck(root, &planted, e))?;
    tracing::warn!(
        "moved {} aside to {}: it was {}, where the data directory belongs",
        root.display(),
        moved_to.display(),
        planted.description
    );
    Ok(Some(Quarantined { path: root.to_path_buf(), moved_to, reason: format!("it was {}", planted.description) }))
}

/// What stands at `root`, if it is something [`move_aside`] moves.
fn inspect(root: &Path, who: &Principals) -> io::Result<Option<Planted>> {
    let file = match open_no_follow(root, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL) {
        Ok(file) => file,
        // Nothing there, or nothing that can be judged here: the checks
        // that follow report it.
        Err(_) => return Ok(None),
    };
    let info = handle_info(&file)?;
    let what = if is_reparse(&info) {
        if is_link(&file).unwrap_or(false) { "a junction or symbolic link" } else { "a reparse point" }
    } else if is_dir(&info) {
        return Ok(None);
    } else {
        "a file"
    };
    let owner = Security::of_handle(file.as_raw_handle())
        .and_then(|security| untrusted_owner(security.owner, who.also_trusted.as_deref()));
    let (description, owner) = match owner {
        Ok(None) => return Ok(None),
        Ok(Some((sid, account))) => {
            let owner = account.unwrap_or(sid);
            (format!("{what} that {owner} owns"), Some(owner))
        }
        Err(e) => (format!("{what} whose owner cannot be read ({e})"), None),
    };
    Ok(Some(Planted { description, owner, id: file_id(&info) }))
}

/// Renames the object behind `file` to `base` in `parent`, or to
/// `base-2`, `base-3`, … while those are taken; returns its new path.
fn rename_aside(file: &File, parent: &Path, base: &str) -> io::Result<PathBuf> {
    for n in 1..=64 {
        let path = parent.join(if n == 1 { base.to_string() } else { format!("{base}-{n}") });
        match rename_handle_no_replace(file, &path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("too many names like {} are taken", OsStr::new(base).display()),
    ))
}

/// Why `root` could not be moved aside, and what to do about it.
fn stuck(root: &Path, planted: &Planted, err: io::Error) -> io::Error {
    let why = if is_in_use(&err) { "a program has it open".to_string() } else { err.to_string() };
    let close = match &planted.owner {
        Some(owner) => format!("sign {owner} out, or restart Windows, and try again"),
        None => "close the program that has it open, or restart Windows, and try again".to_string(),
    };
    io::Error::new(
        err.kind(),
        format!(
            "{} is {}, not a folder fastdpi can use as its data directory, and it cannot be moved aside ({why}); \
             {close}, or remove it from an elevated terminal (removing a link does not touch what it points to)",
            root.display(),
            planted.description
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{TempDir, audit_as_me, give_to, junction, secure_as_me};
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    // These judge with the administrators alone as trusted: the account
    // running the tests is then as foreign as a standard user is to the
    // engine, and moving its things aside needs no elevation.

    /// Makes the account running the tests own `path`. Elevated (as on CI)
    /// what it creates belongs to the Administrators group, which these
    /// tests trust; unelevated it is the user already.
    fn own_as_me(path: &std::path::Path) {
        if crate::admin::is_elevated() {
            give_to(path, &crate::admin::current_user_sid().unwrap());
        }
    }

    #[test]
    fn a_junction_where_the_root_belongs_is_moved_aside_not_followed() {
        let home = TempDir::new("planted-junction");
        let target = home.0.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("default.toml"), b"theirs").unwrap();
        let root = home.0.join("fastdpi");
        junction(&root, &target);
        own_as_me(&root);

        let moved = move_aside(&root, &Principals::administrators()).unwrap().expect("moved aside");
        assert_eq!(moved.path, root);
        assert_eq!(moved.moved_to.parent(), Some(home.0.as_path()));
        let new_name = moved.moved_to.file_name().unwrap().to_string_lossy().into_owned();
        assert!(new_name.starts_with("fastdpi.quarantine-"), "{moved:?}");
        assert!(
            moved.reason.contains("a junction or symbolic link that") && moved.reason.ends_with("owns"),
            "{moved:?}"
        );
        assert!(fs::symlink_metadata(&root).is_err(), "the name is free");
        assert!(fs::symlink_metadata(&moved.moved_to).unwrap().file_type().is_symlink(), "the link itself moved");

        // A new root takes the name; what the link pointed to is untouched.
        let report = secure_as_me(&root).unwrap();
        assert!(report.changed && report.moved_aside.is_none(), "{report:?}");
        assert!(!fs::symlink_metadata(&root).unwrap().file_type().is_symlink() && root.is_dir());
        assert_eq!(audit_as_me(&root), []);
        let in_target: Vec<_> = fs::read_dir(&target).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(in_target, ["default.toml"]);
        assert_eq!(fs::read(target.join("default.toml")).unwrap(), b"theirs");
        fs::remove_dir(&moved.moved_to).unwrap();
    }

    #[test]
    fn a_file_where_the_root_belongs_is_moved_aside_and_kept() {
        let home = TempDir::new("planted-file");
        let root = home.0.join("fastdpi");
        fs::write(&root, b"in the way").unwrap();
        own_as_me(&root);
        let moved = move_aside(&root, &Principals::administrators()).unwrap().expect("moved aside");
        assert!(moved.reason.starts_with("it was a file that"), "{moved:?}");
        assert_eq!(fs::read(&moved.moved_to).unwrap(), b"in the way", "kept for review");
        secure_as_me(&root).unwrap();
        assert!(root.is_dir());
        assert_eq!(audit_as_me(&root), []);
        let names = home.names();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names[0] == "fastdpi" && names[1].starts_with("fastdpi.quarantine-"), "{names:?}");
    }

    #[test]
    fn folders_and_what_trusted_accounts_made_stay_where_they_are() {
        let home = TempDir::new("planted-kept");
        let root = home.0.join("fastdpi");
        // A folder is for the lockdown to repair or rebuild.
        fs::create_dir_all(&root).unwrap();
        assert_eq!(move_aside(&root, &Principals::administrators()).unwrap(), None);
        fs::remove_dir(&root).unwrap();
        // Nothing there: nothing to do.
        assert_eq!(move_aside(&root, &Principals::administrators()).unwrap(), None);
        // A link a trusted account made is refused later, not moved.
        let target = home.0.join("target");
        fs::create_dir_all(&target).unwrap();
        junction(&root, &target);
        assert_eq!(move_aside(&root, &Principals::current_user()).unwrap(), None);
        assert!(fs::symlink_metadata(&root).unwrap().file_type().is_symlink());
        let err = secure_as_me(&root).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn taken_names_get_a_number() {
        let home = TempDir::new("planted-names");
        let mut moved = Vec::new();
        for name in ["a", "b", "c"] {
            let path = home.0.join(name);
            fs::write(&path, name).unwrap();
            let file = open_no_follow(&path, DELETE | SYNCHRONIZE, SHARE_ALL).unwrap();
            moved.push(rename_aside(&file, &home.0, "fastdpi.quarantine-20261210-120000").unwrap());
        }
        let names: Vec<_> = moved.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(
            names,
            [
                "fastdpi.quarantine-20261210-120000",
                "fastdpi.quarantine-20261210-120000-2",
                "fastdpi.quarantine-20261210-120000-3"
            ]
        );
        assert_eq!(fs::read(&moved[2]).unwrap(), b"c");
    }

    #[test]
    fn what_cannot_be_moved_aside_fails_naming_its_owner() {
        let home = TempDir::new("planted-busy");
        let root = home.0.join("fastdpi");
        fs::write(&root, b"in the way").unwrap();
        own_as_me(&root);
        // Held without sharing deletion: it cannot be renamed meanwhile.
        let held = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&root).unwrap();
        let err = move_aside(&root, &Principals::administrators()).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("cannot be moved aside (a program has it open)"), "{text}");
        assert!(text.contains("restart Windows") && text.contains("elevated terminal"), "{text}");
        assert!(text.contains(" owns, not a folder") && text.contains("sign "), "{text}");
        if let Ok(me) = std::env::var("USERNAME") {
            assert!(text.to_lowercase().contains(&me.to_lowercase()), "the owner is named: {text}");
        }
        assert_eq!(fs::read(&root).unwrap(), b"in the way", "left as it was");
        drop(held);
        assert!(move_aside(&root, &Principals::administrators()).unwrap().is_some());
    }

    #[test]
    fn the_lockdown_moves_aside_what_another_account_put_where_the_root_belongs() {
        // Making another account the owner takes the restore privilege.
        if !crate::admin::is_elevated() {
            eprintln!("skipped: needs elevation");
            return;
        }
        for link in [false, true] {
            let home = TempDir::new("planted-lockdown");
            let target = home.0.join("target");
            fs::create_dir_all(&target).unwrap();
            let root = home.0.join("fastdpi");
            if link {
                junction(&root, &target);
            } else {
                fs::write(&root, b"in the way").unwrap();
            }
            give_to(&root, "BU");
            let report = secure_as_me(&root).unwrap();
            let moved = report.moved_aside.clone().expect("moved aside");
            assert!(report.changed && moved.path == root && moved.reason.contains("owns"), "{report:?}");
            assert!(root.is_dir() && !fs::symlink_metadata(&root).unwrap().file_type().is_symlink());
            assert_eq!(audit_as_me(&root), []);
            assert!(fs::read_dir(&target).unwrap().next().is_none(), "nothing was created in the target");
            if link {
                fs::remove_dir(&moved.moved_to).unwrap();
            }
        }
    }
}
