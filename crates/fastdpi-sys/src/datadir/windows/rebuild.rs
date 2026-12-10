//! Rebuilding a tree another account could have held handles to: a new tree swapped in by renaming.

use super::driver::loaded_driver_inside;
use super::handle::{
    FileId, entries, file_id, final_path, handle_info, is_dir, is_in_use, is_link, is_reparse, link_error, open_entry,
    open_no_follow, reparse_error, retry_in_use, set_security, with_path,
};
use super::lockdown::create_dir_with;
use super::quarantine::{Quarantine, untrusted_contents, untrusted_folder};
use super::repair::repair;
use super::{ATTEMPTS, Node, Principals, SHARE_ALL};
use crate::datadir::{Layout, LeftOut, MAX_COPY_BYTES, Secured};
use crate::fsacl::{Security, untrusted_owner};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_RENAME_INFO, FILE_SHARE_READ, FileRenameInfo, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
    WRITE_DAC, WRITE_OWNER,
};

/// Replaces the tree at `root` with a copy made of new folders and files
/// (see the module docs). The copy is made next to the root, in its
/// parent, then swapped in by renaming. `surveyed` holds the folders that
/// another account owned or could change when the tree was surveyed
/// ([`Survey::untrusted_dirs`](super::survey::Survey::untrusted_dirs)):
/// nothing in or below them is carried over.
pub(super) fn rebuild(
    root: &Path,
    layout: &Layout<'_>,
    who: &Principals,
    surveyed: &HashMap<FileId, String>,
    report: &mut Secured,
) -> io::Result<()> {
    let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot rebuild {}: it has no parent folder", root.display()),
        ));
    };
    // Held while the tree is copied, which is walked from this handle,
    // never through the root's path.
    let root_file = open_no_follow(root, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
        .map_err(|e| with_path(root, "cannot open", e))?;
    let (root_final, owner, taint) = {
        let file = &root_file;
        let info = handle_info(file)?;
        if is_reparse(&info) {
            return Err(if is_link(file)? { link_error(root) } else { reparse_error(root) });
        }
        if !is_dir(&info) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", root.display())));
        }
        (
            final_path(file)?.to_lowercase(),
            untrusted_owner_of(file, who),
            folder_taint(file, &info, root, who, surveyed),
        )
    };
    tracing::info!(
        "rebuilding the data directory {}: another account owns part of it or could change it",
        root.display()
    );

    // Built for administrators only (see `Node::staged`): a handle that
    // anyone else opened in it would keep it from being renamed.
    let fresh = new_sibling(parent, name, "new", |path| create_dir_with(path, Node::Root.staged(), who))
        .map_err(|e| with_path(root, "cannot make a new folder next to", e))?;
    let mut copy = Secured::default();
    let mut quarantine = Quarantine::new(root, &root_file, &fresh);
    let walk = Walk { layout, who, surveyed };
    let copied = copy_entries(
        &root_file,
        root,
        &root_final,
        &fresh,
        Node::Root,
        taint.as_deref(),
        &walk,
        &mut copy,
        &mut quarantine,
    )
    .and_then(|()| {
        for dir in layout.dirs {
            let path = fresh.join(dir);
            if fs::symlink_metadata(&path).is_err() {
                let node = Node::Root.child(OsStr::new(dir), true, layout);
                create_dir_with(&path, node.staged(), who).map_err(|e| with_path(&path, "cannot create", e))?;
            }
        }
        Ok(())
    });
    drop(root_file);
    if let Err(e) = copied {
        let _ = fs::remove_dir_all(&fresh);
        return Err(e);
    }

    let old = swap(&fresh, root, parent, name, owner.as_deref())?;
    if let Err(e) = fs::remove_dir_all(&old) {
        tracing::warn!("cannot delete the old data directory, now {}: {e}", old.display());
    }
    // In place, nobody else has anything open in it: now the public
    // part may become readable. Only descriptors are written, through
    // handles without data or delete access, which nothing can refuse.
    repair(root, layout, who, &mut copy, false)?;
    report.rebuilt = true;
    report.removed_links.append(&mut copy.removed_links);
    report.removed_hard_links.append(&mut copy.removed_hard_links);
    report.left_out.append(&mut copy.left_out);
    report.refreshed += copy.refreshed;
    if !quarantine.items.is_empty() {
        report.quarantine = Some(root.join(&quarantine.name));
        report.quarantined.append(&mut quarantine.items);
    }
    Ok(())
}

/// Why nothing in or below the folder `path` (open as `dir`, with
/// READ_CONTROL, `info` its attributes) may be carried over, if not: an
/// account other than SYSTEM, Administrators and TrustedInstaller owned it
/// or could change it when the tree was surveyed (`surveyed`, by file ID),
/// or does or can now ([`untrusted_folder`]).
fn folder_taint(
    dir: &File,
    info: &BY_HANDLE_FILE_INFORMATION,
    path: &Path,
    who: &Principals,
    surveyed: &HashMap<FileId, String>,
) -> Option<String> {
    if let Some(reason) = surveyed.get(&file_id(info)) {
        return Some(reason.clone());
    }
    match Security::of_handle(dir.as_raw_handle()) {
        Ok(security) => untrusted_folder(&security, path, who),
        Err(e) => Some(format!("the permissions of {}, a folder it was in, cannot be read ({e})", path.display())),
    }
}

/// What every folder of a copy shares.
struct Walk<'a> {
    layout: &'a Layout<'a>,
    who: &'a Principals,
    /// See [`rebuild`].
    surveyed: &'a HashMap<FileId, String>,
}

/// The account other than SYSTEM, Administrators and TrustedInstaller
/// that owns what `file` is (opened with READ_CONTROL), if one does.
fn untrusted_owner_of(file: &File, who: &Principals) -> Option<String> {
    let security = Security::of_handle(file.as_raw_handle()).ok()?;
    let (sid, account) = untrusted_owner(security.owner, who.also_trusted.as_deref()).ok()??;
    Some(account.unwrap_or(sid))
}

/// Moves the tree at `root` aside and `fresh` into its place; returns
/// where the old tree went. On failure `fresh` is deleted and the old
/// tree is where it was (or, if even that fails, the error says where
/// both are). `owner` is the other account that owns the root, if any.
fn swap(fresh: &Path, root: &Path, parent: &Path, name: &OsStr, owner: Option<&str>) -> io::Result<PathBuf> {
    // Fails while anything in the old tree is open: Windows does not
    // rename a folder then. A handle to the root itself that allows
    // deletion follows it to its new name.
    let old = match new_sibling(parent, name, "old", |path| retry_in_use(|| rename_no_replace(root, path))) {
        Ok(old) => old,
        Err(e) => {
            let _ = fs::remove_dir_all(fresh);
            return Err(in_use(root, owner, e));
        }
    };
    let Err(e) = place(fresh, root, parent, name) else { return Ok(old) };
    // Put the old tree back: nothing is lost, nothing elevated uses it
    // (this fails the lockdown), and the next start tries again.
    let whereabouts = if rename_no_replace(&old, root).is_ok() {
        let _ = fs::remove_dir_all(fresh);
        String::new()
    } else {
        format!(" (it is {}, and the old one {})", fresh.display(), old.display())
    };
    Err(io::Error::new(
        e.kind(),
        format!("cannot put the rebuilt data directory in place of {}{whereabouts}: {e}", root.display()),
    ))
}

/// Renames the new tree `fresh` to `root`. Between moving the old tree
/// away and this, anyone who may create folders in the parent can take
/// the name; whatever they put there is moved aside too, a few times.
fn place(fresh: &Path, root: &Path, parent: &Path, name: &OsStr) -> io::Result<()> {
    let mut placed = retry_in_use(|| rename_no_replace(fresh, root));
    for _ in 0..ATTEMPTS {
        match &placed {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(taken) = new_sibling(parent, name, "old", |path| rename_no_replace(root, path)) {
                    tracing::warn!("moved {} out of the way of the rebuilt data directory", taken.display());
                    let _ = fs::remove_dir_all(&taken);
                }
                placed = retry_in_use(|| rename_no_replace(fresh, root));
            }
            _ => break,
        }
    }
    placed
}

/// Makes `.<name>.fastdpi-<tag>-<pid>-<n>` in `parent` with `make`
/// (which must fail with `AlreadyExists` rather than reuse what is
/// there), trying the next `n` while names are taken.
fn new_sibling(parent: &Path, name: &OsStr, tag: &str, make: impl Fn(&Path) -> io::Result<()>) -> io::Result<PathBuf> {
    for n in 0..64 {
        let path = sibling_name(parent, name, tag, n);
        match make(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("too many folders are named like {}", name.display())))
}

fn sibling_name(parent: &Path, name: &OsStr, tag: &str, n: usize) -> PathBuf {
    parent.join(format!(".{}.fastdpi-{tag}-{}-{n}", name.display(), std::process::id()))
}

/// Renames `from` to `to` (a full path on the same volume); fails with
/// `AlreadyExists` when something is at `to`, a folder included. A link
/// at `from` is renamed itself. Opened for backup, so the privileges
/// [`secure`] enables let it move a tree another account denies
/// administrators.
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let file = open_no_follow(from, DELETE | SYNCHRONIZE, SHARE_ALL)?;
    rename_handle_no_replace(&file, to)
}

/// [`rename_no_replace`] for the object behind `file` (opened with DELETE,
/// without following it).
pub(super) fn rename_handle_no_replace(file: &File, to: &Path) -> io::Result<()> {
    let name: Vec<u16> = to.as_os_str().encode_wide().collect();
    let name_bytes = name.len() * size_of::<u16>();
    let size = size_of::<FILE_RENAME_INFO>() + name_bytes;
    // u64 units keep the structure (a handle inside) aligned; zeroed:
    // no replacing, no root directory.
    let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the buffer is aligned for FILE_RENAME_INFO and holds it
    // followed by room for `name`, which is written from `FileName` on.
    unsafe {
        (*info).FileNameLength = u32::try_from(name_bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
        ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
    }
    // SAFETY: valid handle opened with DELETE; the buffer holds a
    // FILE_RENAME_INFO of `size` bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            buffer.as_ptr().cast(),
            u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Why the old tree could not be renamed away. `owner` is the other
/// account that owns the root, if any: a program of that account may be
/// what keeps it open, on purpose even.
fn in_use(root: &Path, owner: Option<&str>, err: io::Error) -> io::Error {
    if !is_in_use(&err) {
        return with_path(root, "cannot move away", err);
    }
    let user = if loaded_driver_inside(root) {
        "the WinDivert driver loaded from it (unload it with `fastdpi driver unload`, or restart Windows, and try \
         again)"
            .to_string()
    } else if let Some(owner) = owner {
        format!(
            "another program; {owner} owns it, so that account's programs may hold it (sign {owner} out, or \
             restart Windows, and try again)"
        )
    } else {
        "another program (close it, or restart Windows, and try again)".to_string()
    };
    io::Error::new(
        err.kind(),
        format!(
            "{} must be rebuilt because another account owns part of it or could change it, but it, or \
             something in it, is in use by {user}",
            root.display()
        ),
    )
}

/// Copies the entries of `src` (a folder of the old tree whose final
/// path, lower-cased, is `src_final`) into the new folder `dst`, as new
/// folders and files with the staged descriptors of their nodes
/// ([`Node::staged`]). Links and extra names of hard-linked files are
/// left out, reported as removed. A file that another account owns or
/// could change ([`untrusted_contents`]), or that sits in or below a
/// folder another account owned or could change (`taint` says why, for
/// `src`; [`folder_taint`] for the folders below), goes to `quarantine`
/// instead: whoever planted it must not have it adopted by elevated code,
/// and the file's own owner and permissions do not show who put it there.
/// A file too large or sparse to copy ([`not_copied`]) goes nowhere: it is
/// reported as left out, and deleted with the old tree.
///
/// Every entry is opened without following links, for reading while
/// denying writers, and used only once its handle is shown to be at
/// `src_final\name`: whatever is renamed or swapped meanwhile, nothing
/// outside the tree is read. A folder stays open while its entries are
/// copied, which keeps it, and every folder above it, from being
/// renamed.
#[allow(clippy::too_many_arguments)]
fn copy_entries(
    src_file: &File,
    src: &Path,
    src_final: &str,
    dst: &Path,
    node: Node,
    taint: Option<&str>,
    walk: &Walk<'_>,
    report: &mut Secured,
    quarantine: &mut Quarantine,
) -> io::Result<()> {
    let (layout, who) = (walk.layout, walk.who);
    let relative = src.strip_prefix(&quarantine.root).unwrap_or(Path::new("")).to_path_buf();
    for (path, name) in entries(src_file, src)? {
        let access = GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let Some((file, expected)) = open_entry(src_file, &path, &name, src_final, access, FILE_SHARE_READ)? else {
            continue;
        };
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            if !is_link(&file)? {
                return Err(reparse_error(&path));
            }
            // The link stays with the old tree; its target is untouched.
            tracing::warn!("left the link {} out of the rebuilt data directory", path.display());
            report.removed_links.push(path);
            continue;
        }
        let is_dir = is_dir(&info);
        let child = node.child(&name, is_dir, layout);
        let target = dst.join(&name);
        if is_dir {
            create_dir_with(&target, child.staged(), who).map_err(|e| with_path(&target, "cannot create", e))?;
            super::after_folder(&path);
            let below = match taint {
                Some(reason) => Some(reason.to_string()),
                None => folder_taint(&file, &info, &path, who, walk.surveyed),
            };
            copy_entries(&file, &path, &expected, &target, child, below.as_deref(), walk, report, quarantine)?;
        } else if info.nNumberOfLinks > 1 {
            tracing::warn!("left the hard link {} out of the rebuilt data directory", path.display());
            report.removed_hard_links.push(path);
        } else if let Some(mut reason) = not_copied(&info) {
            if let Some(untrusted) = untrusted(&file, taint, who) {
                reason = format!("{reason}, and {untrusted}");
            }
            tracing::warn!("left {} out of the rebuilt data directory ({reason}); it is deleted", path.display());
            report.left_out.push(LeftOut { path, reason });
        } else if let Some(reason) = untrusted(&file, taint, who) {
            quarantine.put(file, &path, &relative.join(&name), reason, who)?;
        } else {
            copy_file(file, &target, child.staged(), who).map_err(|e| with_path(&path, "cannot copy", e))?;
            report.refreshed += 1;
        }
    }
    Ok(())
}

/// Why the file `file` may not be carried over, if not: it sits in or
/// below a folder another account controlled (`taint`), or another account
/// owns it or could change it ([`untrusted_contents`]).
fn untrusted(file: &File, taint: Option<&str>, who: &Principals) -> Option<String> {
    taint.map(str::to_string).or_else(|| untrusted_contents(file, who))
}

/// Why the file behind `info` is not copied at all, if it is not: it is
/// sparse, or larger than [`MAX_COPY_BYTES`]. Written out densely by an
/// elevated copy, a sparse file of terabytes that any account can make
/// would fill the drive.
fn not_copied(info: &BY_HANDLE_FILE_INFORMATION) -> Option<String> {
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if info.dwFileAttributes & FILE_ATTRIBUTE_SPARSE_FILE != 0 {
        Some(format!("it is a sparse file of {size} bytes"))
    } else if size > MAX_COPY_BYTES {
        Some(format!("it is larger than {} MiB ({size} bytes)", MAX_COPY_BYTES >> 20))
    } else {
        None
    }
}

/// Writes what is left to read of `src` into the new file `target`, with
/// the descriptor of `node`. Fails past [`MAX_COPY_BYTES`], should the
/// file have grown since it was looked at (the rebuild fails then, and its
/// new tree is deleted).
pub(super) fn copy_file(src: File, target: &Path, node: Node, who: &Principals) -> io::Result<()> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(target)?;
    if io::copy(&mut src.take(MAX_COPY_BYTES + 1), &mut out)? > MAX_COPY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("it is larger than {} MiB", MAX_COPY_BYTES >> 20),
        ));
    }
    out.sync_all()?;
    set_security(&out, node, who)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::MAX_COPY_BYTES;
    use crate::datadir::windows::testutil::{
        LAYOUT, TempDir, audit_as_me, compromised, expose, give_to, id_at, id_of, junction, lock_exclusively,
        secure_as_me, set_dacl_of, swap_for_junction,
    };
    use crate::datadir::windows::testutil::{private_dacl, set_dacl};
    use crate::fsacl::{Role, Security, evaluate_with};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    /// Creates `path` as a sparse file of `len` bytes, none of them on
    /// disk, as any account may.
    fn make_sparse(path: &Path, len: u64) {
        const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
        let file = File::create(path).unwrap();
        let mut returned = 0u32;
        // SAFETY: valid handle opened for writing; the control code takes
        // no buffers.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        file.set_len(len).unwrap();
    }

    #[test]
    fn files_too_large_or_sparse_are_left_out_not_copied() {
        // A standard user may plant a sparse file of terabytes before the
        // first elevated run: copied, into the new tree or the
        // quarantine, it would fill the drive at every start.
        let home = TempDir::new("rebuild-large");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::create_dir_all(root.join("profiles")).unwrap();
        let mine = root.join("lists").join("mine.txt");
        fs::write(&mine, b"example.com\n").unwrap();
        // Over the cap; allocated, never written, so quick to make.
        let large = root.join("lists").join("large.txt");
        File::create(&large).unwrap().set_len(MAX_COPY_BYTES + 1).unwrap();
        // Sparse, and others could change it: it would be quarantined
        // (and has the tree rebuilt).
        let sparse = root.join("profiles").join("default.toml");
        make_sparse(&sparse, 1 << 20);
        set_dacl(&sparse, &private_dacl("(A;;FA;;;WD)"));

        let report = secure_as_me(&root).unwrap();
        assert!(report.rebuilt, "{report:?}");
        let mut left: Vec<_> = report.left_out.iter().map(|l| (l.path.clone(), l.reason.clone())).collect();
        left.sort();
        assert_eq!(left.iter().map(|(p, _)| p).collect::<Vec<_>>(), [&large, &sparse], "{report:?}");
        assert!(left[0].1.contains("larger than 64 MiB"), "{}", left[0].1);
        assert!(left[1].1.contains("sparse") && left[1].1.contains("Everyone"), "{}", left[1].1);
        assert!(report.quarantined.is_empty() && report.quarantine.is_none(), "nothing copied: {report:?}");
        assert!(!large.exists() && !sparse.exists(), "not carried over");
        assert_eq!(fs::read(&mine).unwrap(), b"example.com\n", "the rest is");
        assert_eq!(audit_as_me(&root), []);
        assert_eq!(home.names(), ["fastdpi"], "deleted with the old tree");
    }

    #[test]
    fn copies_stop_at_the_cap() {
        let home = TempDir::new("copy-cap");
        let src = home.0.join("src.bin");
        File::create(&src).unwrap().set_len(MAX_COPY_BYTES + 1).unwrap();
        let target = home.0.join("dst.bin");
        let err =
            copy_file(File::open(&src).unwrap(), &target, Node::File { private: true }, &Principals::current_user())
                .unwrap_err();
        assert!(err.to_string().contains("larger than 64 MiB"), "{err}");
    }

    #[test]
    fn folders_others_could_change_are_rebuilt_and_old_handles_left_behind() {
        let home = TempDir::new("rebuild");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles")).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        fs::write(root.join("profiles").join("mine.toml"), b"extends = \"default\"\n").unwrap();
        fs::write(root.join("state").join("learned.json"), b"{}").unwrap();
        expose(&root);
        // Opened while everyone could change the root and kept: access
        // is checked at open, so no change of permissions revokes it.
        let access = READ_CONTROL | WRITE_DAC | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES;
        let old = open_no_follow(&root, access | SYNCHRONIZE, SHARE_ALL).unwrap();
        assert!(compromised(&root));
        assert!(audit_as_me(&root).iter().any(|f| f.path == root && f.problem.contains("Everyone")));

        let report = secure_as_me(&root).unwrap();
        assert!(report.changed && report.rebuilt, "{report:?}");
        assert_ne!(id_of(&old), id_at(&root), "the old handle reaches a folder no longer in use");
        // Everyone could have put anything in the old tree: none of its
        // files keeps its place, however trusted it looks itself.
        assert_eq!(report.refreshed, 0, "{report:?}");
        let mut moved: Vec<_> = report.quarantined.iter().map(|q| q.path.clone()).collect();
        moved.sort();
        assert_eq!(moved, [root.join("profiles").join("mine.toml"), root.join("state").join("learned.json")]);
        for item in &report.quarantined {
            assert!(item.reason.contains("Everyone") && item.reason.contains("a folder it was in"), "{}", item.reason);
            assert_eq!(item.reason, report.quarantined[0].reason, "the root is named for both");
        }
        assert!(!root.join("profiles").join("mine.toml").exists() && root.join("profiles").is_dir());
        assert_eq!(audit_as_me(&root), [], "secure afterwards");
        assert!(!compromised(&root));
        // Whatever the old handle still does, it does elsewhere.
        let _ = set_dacl_of(&old, "D:(A;OICI;FA;;;WD)");
        assert_eq!(audit_as_me(&root), []);
        drop(old);
        assert_eq!(home.names(), ["fastdpi"], "the old tree is gone, nothing is left next to it");
        // Already secure: nothing to do.
        assert_eq!(secure_as_me(&root).unwrap(), Secured::default());
    }

    #[test]
    fn folders_untrusted_when_surveyed_keep_their_files_out_even_once_they_look_trusted() {
        let home = TempDir::new("rebuild-surveyed");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles")).unwrap();
        fs::create_dir_all(root.join("lists")).unwrap();
        let planted = root.join("profiles").join("default.toml");
        fs::write(&planted, b"planted").unwrap();
        fs::write(root.join("lists").join("mine.txt"), b"example.com\n").unwrap();
        expose(&root.join("profiles"));
        let me = Principals::current_user();
        let surveyed = crate::datadir::windows::survey::survey(&root, &LAYOUT, &me).unwrap();
        assert!(surveyed.compromised);
        assert_eq!(surveyed.untrusted_dirs.len(), 1, "{:?}", surveyed.untrusted_dirs);
        // Whoever could change the folder drops that right between the
        // survey and the copy: it looks trusted by then.
        set_dacl(&root.join("profiles"), &private_dacl(""));
        assert!(!compromised(&root));

        let mut report = Secured::default();
        rebuild(&root, &LAYOUT, &me, &surveyed.untrusted_dirs, &mut report).unwrap();
        assert!(report.rebuilt);
        assert_eq!(report.quarantined.iter().map(|q| &q.path).collect::<Vec<_>>(), [&planted], "{report:?}");
        assert!(report.quarantined[0].reason.contains("Everyone"), "{}", report.quarantined[0].reason);
        assert!(!planted.exists());
        assert_eq!(fs::read(root.join("lists").join("mine.txt")).unwrap(), b"example.com\n");
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn anything_open_in_a_tree_to_rebuild_stops_the_lockdown() {
        let home = TempDir::new("rebuild-busy");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("state")).unwrap();
        fs::write(root.join("state").join("learned.json"), b"{}").unwrap();
        expose(&root);
        // A folder handle that could re-grant access later; it keeps
        // the tree from being renamed away.
        let held = open_no_follow(&root.join("state"), READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
        let err = secure_as_me(&root).unwrap_err();
        assert!(err.to_string().contains("in use by another program"), "{err}");
        assert!(err.to_string().contains("another account owns part of it or could change it"), "{err}");
        // Nothing was changed, and nothing is left behind.
        assert!(compromised(&root));
        assert_eq!(fs::read(root.join("state").join("learned.json")).unwrap(), b"{}");
        assert_eq!(home.names(), ["fastdpi"]);
        drop(held);
        let report = secure_as_me(&root).unwrap();
        assert!(report.rebuilt);
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn a_tree_another_account_owns_and_holds_open_names_that_account() {
        // Making another account the owner takes the restore privilege.
        if !crate::admin::is_elevated() {
            eprintln!("skipped: needs elevation");
            return;
        }
        let home = TempDir::new("rebuild-owner-busy");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("state")).unwrap();
        give_to(&root, "BU");
        let held = open_no_follow(&root.join("state"), READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
        let err = secure_as_me(&root).unwrap_err();
        assert!(err.to_string().contains("owns it, so that account's programs may hold it (sign "), "{err}");
        drop(held);
        assert!(secure_as_me(&root).unwrap().rebuilt);
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn names_taken_next_to_the_root_are_not_used() {
        let home = TempDir::new("rebuild-names");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(root.join("lists").join("mine.txt"), b"example.com\n").unwrap();
        // Planted where the copy and the old tree would go first.
        let new = sibling_name(&home.0, OsStr::new("fastdpi"), "new", 0);
        let old = sibling_name(&home.0, OsStr::new("fastdpi"), "old", 0);
        junction(&new, &elsewhere);
        fs::create_dir(&old).unwrap();
        // What has the tree rebuilt (and only what is in it quarantined).
        fs::create_dir(root.join("profiles")).unwrap();
        expose(&root.join("profiles"));
        let report = secure_as_me(&root).unwrap();
        assert!(report.rebuilt);
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing went through the planted link");
        assert!(fs::symlink_metadata(&new).unwrap().file_type().is_symlink());
        assert!(fs::read_dir(&old).unwrap().next().is_none());
        assert_eq!(fs::read(root.join("lists").join("mine.txt")).unwrap(), b"example.com\n");
        assert_eq!(audit_as_me(&root), []);
        fs::remove_dir(&new).unwrap();
    }

    #[test]
    fn links_and_hard_links_stay_out_of_a_rebuilt_tree() {
        let home = TempDir::new("rebuild-links");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("attacker");
        fs::create_dir_all(root.join("logs")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("default.toml"), b"name = \"evil\"\n").unwrap();
        junction(&root.join("profiles"), &elsewhere);
        let outside = home.0.join("outside.log");
        fs::write(&outside, b"keep me").unwrap();
        fs::hard_link(&outside, root.join("logs").join("fastdpi.log")).unwrap();
        expose(&root);
        let report = secure_as_me(&root).unwrap();
        assert!(report.rebuilt);
        assert_eq!(report.removed_links, [root.join("profiles")]);
        assert_eq!(report.removed_hard_links, [root.join("logs").join("fastdpi.log")]);
        assert!(!fs::symlink_metadata(root.join("profiles")).unwrap().file_type().is_symlink());
        assert!(fs::read_dir(root.join("profiles")).unwrap().next().is_none());
        assert!(!root.join("logs").join("fastdpi.log").exists());
        assert_eq!(fs::read(elsewhere.join("default.toml")).unwrap(), b"name = \"evil\"\n");
        assert_eq!(fs::read(&outside).unwrap(), b"keep me");
        assert_eq!(audit_as_me(&root), []);
    }

    /// A folder swapped for a junction while it is copied is not
    /// followed: what is in it is listed from the folder held, and opened
    /// by name inside it, never through the path. (The folders below it
    /// are held without sharing deletion while they are copied, which
    /// keeps them in place; the root's handle shares it.)
    #[test]
    fn copies_never_pass_through_a_folder_swapped_for_a_link() {
        let home = TempDir::new("copy-swap");
        let src = home.0.join("src");
        let dst = home.0.join("dst");
        fs::create_dir_all(src.join("profiles")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("profiles").join("mine.toml"), b"mine").unwrap();
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(elsewhere.join("profiles")).unwrap();
        fs::write(elsewhere.join("planted.toml"), b"planted").unwrap();
        // A copy that reaches it fails as "in use".
        let _locked = lock_exclusively(&elsewhere.join("planted.toml"));
        let me = Principals::current_user();
        let mut report = Secured::default();
        let held = open_no_follow(&src, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap();
        let mut quarantine = Quarantine::new(&src, &held, &dst);
        let surveyed = HashMap::new();
        let walk = Walk { layout: &LAYOUT, who: &me, surveyed: &surveyed };
        let src_final = final_path(&held).unwrap().to_lowercase();
        swap_for_junction(&src, &elsewhere);
        // The folder held has moved: its entries are not where the walk
        // expects them, and are refused, never read through the junction.
        let err = copy_entries(&held, &src, &src_final, &dst, Node::Root, None, &walk, &mut report, &mut quarantine)
            .unwrap_err();
        assert!(err.to_string().contains("outside the data directory"), "went through the junction: {err}");
        assert!(!dst.join("planted.toml").exists());
        fs::remove_dir(&src).unwrap();
    }

    #[test]
    fn copies_refuse_entries_found_elsewhere_than_expected() {
        // What a folder swapped for a link mid-copy looks like: the
        // entry's handle is not where the walk expects it.
        let home = TempDir::new("copy-escape");
        let src = home.0.join("src");
        let dst = home.0.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("secret.txt"), b"x").unwrap();
        let me = Principals::current_user();
        let mut report = Secured::default();
        let held = open_no_follow(&src, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap();
        let mut quarantine = Quarantine::new(&src, &held, &dst);
        let surveyed = HashMap::new();
        let walk = Walk { layout: &LAYOUT, who: &me, surveyed: &surveyed };
        let elsewhere = r"\\?\c:\elsewhere";
        let err = copy_entries(&held, &src, elsewhere, &dst, Node::Root, None, &walk, &mut report, &mut quarantine)
            .unwrap_err();
        assert!(err.to_string().contains("outside the data directory"), "{err}");
        assert!(!dst.join("secret.txt").exists());
        // Where it is expected, it is copied.
        let src_final = final_path(&open_no_follow(&src, FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap()).unwrap();
        fs::create_dir(src.join("profiles")).unwrap();
        let src_final = src_final.to_lowercase();
        copy_entries(&held, &src, &src_final, &dst, Node::Root, None, &walk, &mut report, &mut quarantine).unwrap();
        assert!(quarantine.items.is_empty());
        assert_eq!(fs::read(dst.join("secret.txt")).unwrap(), b"x");
        assert_eq!(report.refreshed, 1);
        // Nobody else may open what is copied until the tree is in
        // place, not even the public part.
        for (path, role) in [(dst.join("secret.txt"), Role::File), (dst.join("profiles"), Role::Dir)] {
            let file = open_no_follow(&path, READ_CONTROL, SHARE_ALL).unwrap();
            let security = Security::of_handle(file.as_raw_handle()).unwrap();
            let others = evaluate_with(security.owner, security.dacl, role, me.rules(true, false)).unwrap();
            assert_eq!(others, None, "{}", path.display());
        }
    }

    #[test]
    fn a_new_tree_that_cannot_be_put_in_place_gives_the_old_one_back() {
        let home = TempDir::new("swap-back");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::write(root.join("lists").join("mine.txt"), b"example.com\n").unwrap();
        let before = id_at(&root);
        let fresh = home.0.join("fresh");
        fs::create_dir_all(fresh.join("lists")).unwrap();
        // Open inside the new tree, as a reader who got in early would
        // be: it cannot be renamed.
        let held = open_no_follow(&fresh.join("lists"), READ_CONTROL, SHARE_ALL).unwrap();
        let err = swap(&fresh, &root, &home.0, OsStr::new("fastdpi"), None).unwrap_err();
        assert!(err.to_string().contains("cannot put the rebuilt data directory in place"), "{err}");
        assert!(!err.to_string().contains("the old one"), "the old tree was put back: {err}");
        assert_eq!(id_at(&root), before);
        assert_eq!(fs::read(root.join("lists").join("mine.txt")).unwrap(), b"example.com\n");
        drop(held);
        assert!(!home.names().iter().any(|n| n.contains("fastdpi-old")), "{:?}", home.names());
    }
}
