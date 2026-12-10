//! Repairing a tree in place: links and extra names removed, descriptors written, files rewritten.

use super::driver::{image_in_use, is_loaded_driver_image};
use super::handle::{
    check_place, delete, entries, file_id, final_path, handle_info, is_dir, is_link, is_reparse, link_error,
    open_entry, open_no_follow, reparse_error, retry_in_use, set_security, with_path,
};
use super::{Node, Principals, SHARE_ALL};
use crate::datadir::{Layout, Secured};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};

/// Repairs the tree where it is: one top-down pass that locks every
/// folder before listing its entries (so nothing new can appear in it
/// while it is walked) and, with `rewrite`, one that rewrites every
/// file. The root stays open without sharing deletion throughout, so
/// nobody can rename it and put something else in its place meanwhile;
/// each folder stays open while its entries are handled, which keeps it
/// from being renamed too; and every entry is used only once its handle
/// is shown to be where the walk expects it ([`open_entry`]). Whatever a
/// program holding an old handle swaps in, nothing outside the tree is
/// changed.
pub(super) fn repair(
    root: &Path,
    layout: &Layout<'_>,
    who: &Principals,
    report: &mut Secured,
    rewrite: bool,
) -> io::Result<()> {
    // Listing access: Windows only enforces sharing between handles
    // that have some data (or delete) access.
    let access = FILE_LIST_DIRECTORY | READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let pinned = open_no_follow(root, access, FILE_SHARE_READ | FILE_SHARE_WRITE)
        .map_err(|e| with_path(root, "cannot open", e))?;
    let info = handle_info(&pinned)?;
    if is_reparse(&info) {
        return Err(if is_link(&pinned)? { link_error(root) } else { reparse_error(root) });
    }
    if !is_dir(&info) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", root.display())));
    }
    let root_final = final_path(&pinned)?.to_lowercase();
    set_security(&pinned, Node::Root, who).map_err(|e| with_path(root, "cannot set the permissions of", e))?;
    for dir in layout.dirs {
        let path = root.join(dir);
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(with_path(&path, "cannot create", e)),
        }
    }
    lock_entries(&pinned, root, &root_final, Node::Root, layout, who, report)?;
    if rewrite {
        refresh(&pinned, root, &root_final, Node::Root, layout, who, report)?;
    }
    drop(pinned);
    Ok(())
}

/// Deletes the name `path` (at `here`) of the object behind `file`: a
/// link, or a file with more names. Opened again for deletion, and only
/// deleted if that is still the same object at the same place.
fn remove_name(file: &File, path: &Path, here: &str) -> io::Result<()> {
    let again = retry_in_use(|| open_no_follow(path, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL))?;
    check_place(&again, path, here)?;
    if file_id(&handle_info(&again)?) != file_id(&handle_info(file)?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} was replaced while the data directory was being secured", path.display()),
        ));
    }
    delete(&again)
}

fn lock_entries(
    dir_file: &File,
    dir: &Path,
    dir_final: &str,
    node: Node,
    layout: &Layout<'_>,
    who: &Principals,
    report: &mut Secured,
) -> io::Result<()> {
    for (path, name) in entries(dir_file, dir)? {
        // No data or delete access: nothing that shares the entry can
        // conflict with this handle.
        let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let Some((file, here)) = open_entry(dir_file, &path, &name, dir_final, access, SHARE_ALL)? else { continue };
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            if !is_link(&file)? {
                return Err(reparse_error(&path));
            }
            // The link goes; what it points to is never touched.
            remove_name(&file, &path, &here).map_err(|e| with_path(&path, "cannot remove the link", e))?;
            tracing::warn!("removed the link {} from the data directory", path.display());
            report.removed_links.push(path);
            continue;
        }
        let is_dir = is_dir(&info);
        if !is_dir && info.nNumberOfLinks > 1 {
            // Its permissions are shared with the other names, which
            // may be anywhere: leave the file alone, drop this name.
            remove_name(&file, &path, &here).map_err(|e| with_path(&path, "cannot remove the hard link", e))?;
            tracing::warn!("removed the hard link {} from the data directory", path.display());
            report.removed_hard_links.push(path);
            continue;
        }
        let child = node.child(&name, is_dir, layout);
        set_security(&file, child, who).map_err(|e| with_path(&path, "cannot set the permissions of", e))?;
        if is_dir {
            // `file` stays open meanwhile (see `repair`).
            lock_entries(&file, &path, &here, child, layout, who, report)?;
        }
    }
    Ok(())
}

/// Rewrites every file as a new one (see the module docs).
fn refresh(
    dir_file: &File,
    dir: &Path,
    dir_final: &str,
    node: Node,
    layout: &Layout<'_>,
    who: &Principals,
    report: &mut Secured,
) -> io::Result<()> {
    for (path, name) in entries(dir_file, dir)? {
        let access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let Some((file, here)) = open_entry(dir_file, &path, &name, dir_final, access, SHARE_ALL)? else { continue };
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            continue; // Appeared since the lock; the audit reports it.
        }
        let child = node.child(&name, is_dir(&info), layout);
        if is_dir(&info) {
            // `file` stays open meanwhile (see `repair`).
            refresh(&file, &path, &here, child, layout, who, report)?;
        } else {
            drop(file);
            refresh_file(&path, &here, child, who)?;
            report.refreshed += 1;
        }
    }
    Ok(())
}

/// Rewrites the file `path`, which must be at `here` (its final path,
/// lower-cased), as a new file with the descriptor of `node`.
fn refresh_file(path: &Path, here: &str, node: Node, who: &Principals) -> io::Result<()> {
    let data = {
        // Denying writers: if anyone still has it open for writing,
        // this fails instead of copying what they may change.
        let mut file = open_no_follow(path, GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
            .map_err(|e| with_path(path, "cannot read", e))?;
        check_place(&file, path, here)?;
        let info = handle_info(&file)?;
        if is_reparse(&info) || info.nNumberOfLinks > 1 {
            return Ok(()); // Changed since the lock; the audit reports it.
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(|e| with_path(path, "cannot read", e))?;
        data
    };
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.fastdpi-new", std::process::id()));
    let temp = path.with_file_name(format!(".{}", name.to_string_lossy()));
    let _ = fs::remove_file(&temp);
    let result = (|| {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&temp)?;
        out.write_all(&data)?;
        out.sync_all()?;
        set_security(&out, node, who)?;
        drop(out);
        fs::rename(&temp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&temp);
        // The WinDivert driver loaded by an earlier run keeps its image
        // mapped, so it cannot be replaced until it unloads (found in a
        // field test). Only that exact case is let through: the driver
        // service runs from this very file. Any other failure is fatal,
        // because a program holding an old handle (with WRITE_DAC, say)
        // can make the replace fail on purpose to keep that handle.
        // Keeping the loaded image is safe: the kernel has it mapped, so
        // it cannot be written, and the next start after the driver
        // unloads replaces it as usual.
        if image_in_use(&e) && is_loaded_driver_image(path) {
            tracing::debug!(path = %path.display(), "kept in place: the loaded WinDivert driver ({e})");
            return Ok(());
        }
        return Err(with_path(path, "cannot replace", e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{
        LAYOUT, TempDir, audit_as_me, compromised, junction, place_of, private_dacl, secure_as_me, set_dacl,
    };

    #[test]
    fn junctions_are_removed_and_their_targets_left_alone() {
        let home = TempDir::new("junction");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("attacker");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("default.toml"), "name = \"evil\"\n").unwrap();
        fs::write(root.join("lists").join("mine.txt"), "example.com\n").unwrap();
        junction(&root.join("profiles"), &elsewhere);
        fs::create_dir_all(root.join("plugins")).unwrap();
        junction(&root.join("plugins").join("nested"), &elsewhere);

        let findings = audit_as_me(&root);
        assert!(
            findings.iter().any(|f| f.path == root.join("profiles") && f.problem.contains("junction")),
            "{findings:?}"
        );

        let report = secure_as_me(&root).unwrap();
        assert!(report.changed);
        assert_eq!(report.removed_links.len(), 2, "{report:?}");
        assert!(report.removed_links.contains(&root.join("profiles")));
        assert!(report.removed_links.contains(&root.join("plugins").join("nested")));
        // Replaced by a real directory; the target is untouched.
        assert!(!fs::symlink_metadata(root.join("profiles")).unwrap().file_type().is_symlink());
        assert!(root.join("profiles").is_dir());
        assert_eq!(fs::read_to_string(elsewhere.join("default.toml")).unwrap(), "name = \"evil\"\n");
        assert_eq!(fs::read_to_string(root.join("lists").join("mine.txt")).unwrap(), "example.com\n");
        assert!(report.refreshed >= 1);
        assert_eq!(audit_as_me(&root), [], "secure afterwards");
        // Already secure: nothing to do.
        assert_eq!(secure_as_me(&root).unwrap(), Secured::default());
    }

    #[test]
    fn hard_links_lose_their_extra_name() {
        let home = TempDir::new("hardlink");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("logs")).unwrap();
        let outside = home.0.join("outside.log");
        fs::write(&outside, b"keep me").unwrap();
        fs::hard_link(&outside, root.join("logs").join("fastdpi.log")).unwrap();
        let report = secure_as_me(&root).unwrap();
        assert_eq!(report.removed_hard_links, [root.join("logs").join("fastdpi.log")]);
        assert!(!root.join("logs").join("fastdpi.log").exists());
        assert_eq!(fs::read(&outside).unwrap(), b"keep me");
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn a_handle_held_by_another_program_still_fails_the_lockdown() {
        // A handle with only WRITE_DAC does not stop the replace (sharing
        // applies to data access), so it ends up on the old file. One
        // that also reads, without sharing delete, makes the replace
        // fail. Accepting that would let the program keep its WRITE_DAC
        // and re-grant itself access later (found by a review). Only the
        // loaded driver image is kept, and this file is not it.
        let home = TempDir::new("in-use");
        let sys = home.0.join("WinDivert64.sys");
        fs::write(&sys, b"driver image").unwrap();
        let held =
            open_no_follow(&sys, GENERIC_READ | READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
        let here = place_of(&sys);
        let err = refresh_file(&sys, &here, Node::File { private: false }, &Principals::current_user()).unwrap_err();
        // Windows reports it as access denied (or a sharing violation).
        assert!(err.to_string().contains("WinDivert64.sys"), "{err}");
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1, "no temporary copy is left behind");
        drop(held);
        refresh_file(&sys, &here, Node::File { private: false }, &Principals::current_user()).unwrap();
        assert_eq!(fs::read(&sys).unwrap(), b"driver image");
    }

    #[test]
    fn refresh_replaces_files_held_by_old_handles() {
        let home = TempDir::new("refresh");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles")).unwrap();
        let profile = root.join("profiles").join("mine.toml");
        fs::write(&profile, b"original").unwrap();
        // A handle opened before the lockdown that could rewrite the
        // permissions later (no DACL change revokes it).
        let old = open_no_follow(&profile, READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
        let before = handle_info(&old).unwrap();
        let report = secure_as_me(&root).unwrap();
        assert!(report.refreshed >= 1);
        let now = handle_info(&File::open(&profile).unwrap()).unwrap();
        assert_ne!(
            (before.nFileIndexHigh, before.nFileIndexLow),
            (now.nFileIndexHigh, now.nFileIndexLow),
            "the old handle reaches a file that is no longer in use"
        );
        assert_eq!(fs::read(&profile).unwrap(), b"original");
    }

    #[test]
    fn files_held_open_for_writing_stop_the_lockdown() {
        let home = TempDir::new("busy");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles")).unwrap();
        let profile = root.join("profiles").join("mine.toml");
        fs::write(&profile, b"original").unwrap();
        let _writer = OpenOptions::new().write(true).share_mode(SHARE_ALL).open(&profile).unwrap();
        let err = secure_as_me(&root).unwrap_err();
        assert!(err.to_string().contains("in use"), "{err}");
    }

    #[test]
    fn in_place_repairs_stay_inside_the_tree() {
        let home = TempDir::new("in-place-escape");
        let tree = home.0.join("tree");
        fs::create_dir_all(tree.join("lists")).unwrap();
        fs::write(tree.join("lists").join("mine.txt"), b"example.com\n").unwrap();
        // What the walks meet when a folder was swapped for a link after
        // it was listed: entries that are not where they are expected.
        let me = Principals::current_user();
        let mut report = Secured::default();
        let elsewhere = r"\\?\c:\elsewhere";
        let held = open_no_follow(&tree, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap();
        for result in [
            lock_entries(&held, &tree, elsewhere, Node::Root, &LAYOUT, &me, &mut report),
            refresh(&held, &tree, elsewhere, Node::Root, &LAYOUT, &me, &mut report),
        ] {
            let err = result.unwrap_err();
            assert!(err.to_string().contains("outside the data directory"), "{err}");
        }
        assert_eq!(report, Secured::default(), "nothing was touched");

        // A program that could rename the root while it is walked (and
        // put something else in its place) stops the repair instead.
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("state")).unwrap();
        // Readable by everyone, in a private folder: repaired in place
        // (nobody but the trusted accounts could have written it).
        let learned = root.join("state").join("learned.json");
        fs::write(&learned, b"{}").unwrap();
        set_dacl(&learned, &private_dacl("(A;;FR;;;WD)"));
        assert!(!audit_as_me(&root).is_empty());
        assert!(!compromised(&root));
        let renamer = open_no_follow(&root, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap();
        let err = secure_as_me(&root).unwrap_err();
        assert!(err.to_string().contains("in use by another program"), "{err}");
        drop(renamer);
        let report = secure_as_me(&root).unwrap();
        assert!(report.changed && !report.rebuilt, "{report:?}");
        assert_eq!(report.quarantined, []);
        assert_eq!(fs::read(&learned).unwrap(), b"{}");
        assert_eq!(audit_as_me(&root), []);
    }
}
