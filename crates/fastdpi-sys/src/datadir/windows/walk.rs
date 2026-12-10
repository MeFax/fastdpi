//! Paths looked at from the volume root down without following any link:
//! what elevated code may learn about a path before it trusts anything on
//! it ([`crate::datadir::real_path`], [`crate::datadir::list_dir`], and
//! the link and permission checks of [`crate::fsacl`]).
//!
//! Only the volume root is opened by its path. Every folder below it is
//! opened by its name inside the folder opened before it ([`open_child`]),
//! without following it, so a folder renamed, or swapped for a junction,
//! after it was opened leads nowhere else: no link is ever followed, and
//! least of all one that leads through `\RPC Control` to another
//! computer, which would get the credentials of whoever looks.

use super::SHARE_ALL;
use super::handle::{final_path, handle_info, is_dir, is_link, is_reparse, open_child, open_no_follow};
use crate::datadir::{DirEntry, Refusal, Refused};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FULL_DIR_INFO, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx,
    SYNCHRONIZE,
};

/// Enough access to tell what an entry is.
pub(crate) const LOOK: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// One folder or file on the way, held open.
pub(crate) struct Step {
    /// Where it is, as the path names it (the volume root `X:\`, then one
    /// name more at every step).
    pub(crate) path: PathBuf,
    pub(crate) file: File,
    pub(crate) dir: bool,
    /// A reparse point that is no link (a cloud placeholder, a compressed
    /// system file): looked at, never followed.
    pub(crate) reparse: bool,
}

impl Step {
    /// Where it really is (every short name spelled out), from its handle.
    pub(crate) fn real(&self) -> io::Result<PathBuf> {
        Ok(crate::fsacl::simplify(Path::new(&final_path(&self.file)?)))
    }
}

/// How a walk ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// Everything on the path exists, and the last step is the path.
    Complete,
    /// The entry after the last step does not exist (nor, then, anything
    /// below it).
    Missing,
    /// The entry after the last step is a junction, symbolic link or mount
    /// point: it was not followed; `last` when it is the path itself.
    Link { at: PathBuf, last: bool },
}

pub(crate) struct Walk {
    /// From the volume root down.
    pub(crate) steps: Vec<Step>,
    pub(crate) end: End,
    /// The names after the last step, when the walk ended early.
    pub(crate) rest: Vec<OsString>,
}

impl Walk {
    /// The step at the path itself, when the walk got there.
    pub(crate) fn target(&self) -> Option<&Step> {
        if self.end == End::Complete { self.steps.last() } else { None }
    }

    /// Refuses a link on the way, or at the path, as the checked opens do.
    pub(crate) fn refuse_link(&self) -> io::Result<()> {
        match &self.end {
            End::Link { at, .. } => {
                let error = io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} is a junction, symbolic link or mount point, which fastdpi does not follow",
                        at.display()
                    ),
                );
                Err(Refusal::error(Refused::Link(at.clone()), error))
            }
            _ => Ok(()),
        }
    }
}

/// Walks `path` from the volume root down, opening every entry with
/// `access` (`last_access` for the path itself) and never following a
/// link. Refused (`PermissionDenied`) unless `path` is a full path on a
/// local drive: nothing on another computer is ever opened. A missing
/// entry, or a link, ends the walk ([`End`]); an entry on the way that is
/// a file fails with `NotADirectory`.
pub(crate) fn walk(path: &Path, access: u32, last_access: u32) -> io::Result<Walk> {
    let absolute = std::path::absolute(path)?;
    let refuse = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("{} {why}", path.display()));
    let mut components = absolute.components();
    let letter = match (components.next(), components.next()) {
        (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err(refuse("is a network or device path; fastdpi does not look at it")),
        },
        _ => return Err(refuse("is not a full path on a drive")),
    };
    if !super::outside::is_local_drive(letter) {
        return Err(refuse("is not on a local drive (a network drive, or none); fastdpi does not look at it"));
    }
    let mut names = Vec::new();
    for component in components {
        match component {
            Component::Normal(name) => names.push(name.to_os_string()),
            _ => return Err(refuse("is not a plain full path")),
        }
    }
    let root = PathBuf::from(format!("{}:\\", char::from(letter)));
    let first = if names.is_empty() { last_access } else { access };
    let file = open_no_follow(&root, first, SHARE_ALL)?;
    let mut steps = vec![Step { path: root, file, dir: true, reparse: false }];
    for (index, name) in names.iter().enumerate() {
        let parent = steps.last().expect("the volume root is open");
        let at = parent.path.join(name);
        if !parent.dir {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("{} is not a directory", parent.path.display()),
            ));
        }
        let last = index + 1 == names.len();
        let wanted = if last { last_access } else { access };
        let file = match open_child(&parent.file, name, wanted, SHARE_ALL) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Walk { steps, end: End::Missing, rest: names[index..].to_vec() });
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("cannot open {}: {e}", at.display()))),
        };
        if is_link(&file)? {
            return Ok(Walk { steps, end: End::Link { at, last }, rest: names[index..].to_vec() });
        }
        let info = handle_info(&file)?;
        steps.push(Step { path: at, file, dir: is_dir(&info), reparse: is_reparse(&info) });
        super::after_folder(&steps.last().expect("just pushed").path);
    }
    Ok(Walk { steps, end: End::Complete, rest: Vec::new() })
}

/// Opens `path` itself with `access` and `share`, without following it
/// (a link there is opened itself, for the caller to refuse), every folder
/// above it opened as [`walk`] opens them: from the volume root down, each
/// by its name inside the one before it, never through a path, a link
/// among them refused. `NotFound` when it, or a folder above, does not
/// exist; refused like [`walk`] refuses a path off a local drive.
pub(crate) fn open(path: &Path, access: u32, share: u32) -> io::Result<File> {
    let absolute = std::path::absolute(path)?;
    let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
        // A volume root: checked like any path, then opened again.
        let walk = walk(&absolute, LOOK, LOOK)?;
        return super::handle::reopen(&walk.steps[0].file, access, share);
    };
    let walk = walk(parent, LOOK, LOOK)?;
    walk.refuse_link()?;
    let Some(folder) = walk.target() else {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", path.display())));
    };
    open_child(&folder.file, name, access, share)
}

/// Opens the folder `path` (see [`open`]) and holds it without sharing
/// deletion: until the handle is closed nobody can rename or delete it, or
/// any folder above it, and so put something else, a link say, where its
/// path leads. Refused when it is a reparse point or no folder.
pub(crate) fn hold_dir(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    let dir = open(path, FILE_LIST_DIRECTORY | LOOK, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
    let info = handle_info(&dir)?;
    if is_reparse(&info) || !is_dir(&info) {
        let what = if is_reparse(&info) { "is a reparse point" } else { "is not a directory" };
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} {what}", path.display())));
    }
    Ok(dir)
}

/// `path` as the system names it, every short 8.3 name spelled out, from
/// the handles of a [`walk`] (see [`crate::datadir::real_path`]).
pub(crate) fn real_path(path: &Path) -> io::Result<PathBuf> {
    let walk = walk(path, LOOK, LOOK)?;
    walk.refuse_link()?;
    let mut real = walk.steps.last().expect("the volume root is open").real()?;
    real.extend(&walk.rest);
    Ok(real)
}

/// The entries of the folder `dir`, listed from its handle (see
/// [`crate::datadir::list_dir`]).
pub(crate) fn list_dir(dir: &Path) -> io::Result<Option<Vec<DirEntry>>> {
    let walk = walk(dir, LOOK, LOOK | FILE_LIST_DIRECTORY)?;
    walk.refuse_link()?;
    let Some(step) = walk.target() else { return Ok(None) };
    if !step.dir || step.reparse {
        let what = if step.dir { "is a reparse point" } else { "is not a directory" };
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} {what}", dir.display())));
    }
    list_handle(&step.file)
        .map(Some)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot list {}: {e}", dir.display())))
}

/// The entries of the folder open as `dir` (with `FILE_LIST_DIRECTORY`),
/// as the folder lists them: nothing in it is opened, let alone followed.
/// `.` and `..` are left out.
pub(crate) fn list_handle(dir: &File) -> io::Result<Vec<DirEntry>> {
    // 64 KiB, aligned for the records.
    let mut buffer = vec![0u64; 8 * 1024];
    let bytes = u32::try_from(buffer.len() * 8).expect("a small buffer");
    let mut class = FileFullDirectoryRestartInfo;
    let mut entries = Vec::new();
    loop {
        // SAFETY: valid handle; the buffer holds `bytes` bytes.
        let ok = unsafe { GetFileInformationByHandleEx(dir.as_raw_handle(), class, buffer.as_mut_ptr().cast(), bytes) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                return Ok(entries);
            }
            return Err(err);
        }
        class = FileFullDirectoryInfo;
        let base = buffer.as_ptr().cast::<u8>();
        let mut offset = 0usize;
        loop {
            let name_at = offset + std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
            // SAFETY: the system wrote whole records into the buffer, each
            // starting at `offset`; read unaligned to assume nothing.
            let info = unsafe { std::ptr::read_unaligned(base.add(offset).cast::<FILE_FULL_DIR_INFO>()) };
            let units = info.FileNameLength as usize / 2;
            if name_at + units * 2 > buffer.len() * 8 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "a directory record overruns its buffer"));
            }
            let name: Vec<u16> = (0..units)
                // SAFETY: within the record's name, inside the buffer (checked above).
                .map(|i| unsafe { std::ptr::read_unaligned(base.add(name_at + i * 2).cast::<u16>()) })
                .collect();
            let name = OsString::from_wide(&name);
            if name != "." && name != ".." {
                entries.push(DirEntry {
                    name,
                    dir: info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
                    reparse: info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                });
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{TempDir, junction, when_opened};
    use std::fs;

    /// Short 8.3 names are spelled out; what does not exist is kept as
    /// given; a link on the way, or at the path, is refused, not followed.
    #[test]
    fn real_paths_spell_out_short_names_and_follow_nothing() {
        let home = TempDir::new("real-path");
        let long = home.0.join("a folder with a long name");
        fs::create_dir_all(&long).unwrap();
        let real = real_path(&long.join("missing").join("x")).unwrap();
        assert_eq!(real, crate::fsacl::canonical(&long).unwrap().join("missing").join("x"));
        // The short name, when the volume makes them.
        let short = crate::win::wide(&long);
        let mut buffer = vec![0u16; 1024];
        // SAFETY: NUL-terminated input; the buffer holds its length.
        let len = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(
                short.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        } as usize;
        let short = PathBuf::from(OsString::from_wide(&buffer[..len]));
        assert_eq!(real_path(&short.join("x")).unwrap(), crate::fsacl::canonical(&long).unwrap().join("x"));

        let target = home.0.join("target");
        fs::create_dir_all(target.join("inner")).unwrap();
        let link = home.0.join("link");
        junction(&link, &target);
        for path in [link.clone(), link.join("inner"), link.join("missing")] {
            let err = real_path(&path).unwrap_err();
            assert_eq!(crate::datadir::refused_link(&err), Some(link.as_path()), "{err}");
        }
        for path in [r"\\attacker.invalid\share\x", r"\\?\UNC\attacker.invalid\share\x", r"\\.\pipe\x"] {
            let err = real_path(Path::new(path)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{path}: {err}");
        }
        fs::remove_dir(&link).unwrap();
    }

    /// A folder swapped for a junction after it was opened is not
    /// followed: the walk goes on inside the folder it holds.
    #[test]
    fn walks_never_pass_through_a_folder_swapped_for_a_link() {
        let home = TempDir::new("walk-swap");
        let dir = home.0.join("dir");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::create_dir_all(elsewhere.join("planted")).unwrap();
        let moved = home.0.join("moved");
        let _swap = when_opened(&dir, {
            let (dir, elsewhere, moved) = (dir.clone(), elsewhere.clone(), moved.clone());
            move || {
                fs::rename(&dir, &moved).unwrap();
                junction(&dir, &elsewhere);
            }
        });
        let listed = list_dir(&dir).unwrap().unwrap();
        let names: Vec<_> = listed.iter().map(|e| e.name.to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["inner"], "the folder held, not the one swapped in");
        fs::remove_dir(&dir).unwrap();

        // Resolving a path: the long names come from the folders held.
        fs::rename(&moved, &dir).unwrap();
        let _swap = when_opened(&dir, {
            let (dir, elsewhere, moved) = (dir.clone(), elsewhere.clone(), moved.clone());
            move || {
                fs::rename(&dir, &moved).unwrap();
                junction(&dir, &elsewhere);
            }
        });
        let real = real_path(&dir.join("inner").join("missing")).unwrap();
        assert_eq!(real, crate::fsacl::canonical(&moved).unwrap().join("inner").join("missing"));
        let err = real_path(&dir.join("planted")).unwrap_err();
        assert!(crate::datadir::refused_link(&err).is_some(), "the junction now in place is refused: {err}");
        fs::remove_dir(&dir).unwrap();
    }

    /// Who may change a path is judged from handles, folder by folder from
    /// the volume root down: a link on the way, or at the path, is refused
    /// rather than followed to judge what it leads to, a folder swapped for
    /// one after it was opened is not followed either, and nothing off a
    /// local drive is opened.
    #[test]
    fn permission_checks_follow_no_link() {
        use crate::fsacl::{ancestors_writable_by_non_admins, is_reparse_point, link_above, writable_by_non_admins};
        let home = TempDir::new("acl-links");
        let target = home.0.join("target");
        fs::create_dir_all(target.join("inner")).unwrap();
        fs::write(target.join("inner").join("file.txt"), b"x").unwrap();
        let link = home.0.join("link");
        junction(&link, &target);
        for path in [link.clone(), link.join("inner"), link.join("inner").join("file.txt")] {
            let err = writable_by_non_admins(&path).unwrap_err();
            assert_eq!(crate::datadir::refused_link(&err), Some(link.as_path()), "{}: {err}", path.display());
        }
        for path in [link.join("x"), link.join("inner").join("missing").join("x")] {
            let err = ancestors_writable_by_non_admins(&path).unwrap_err();
            assert_eq!(crate::datadir::refused_link(&err), Some(link.as_path()), "{}: {err}", path.display());
        }
        assert!(ancestors_writable_by_non_admins(&link).is_ok(), "the path itself is not looked at");
        assert!(is_reparse_point(&link).unwrap());
        let err = is_reparse_point(&link.join("inner")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert_eq!(link_above(&link.join("inner").join("file.txt")).unwrap(), Some(link.clone()));
        assert_eq!(writable_by_non_admins(&home.0.join("missing")).unwrap_err().kind(), io::ErrorKind::NotFound);

        // Swapped for a junction once opened: still judged in the folder held.
        let dir = home.0.join("dir");
        let moved = home.0.join("moved");
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::write(dir.join("inner").join("file.txt"), b"x").unwrap();
        let _swap = when_opened(&dir, {
            let (dir, target, moved) = (dir.clone(), target.clone(), moved.clone());
            move || {
                fs::rename(&dir, &moved).unwrap();
                junction(&dir, &target);
            }
        });
        let exposure = writable_by_non_admins(&dir.join("inner").join("file.txt")).unwrap().expect("ours");
        let moved_real = crate::fsacl::canonical(&moved).unwrap();
        assert!(exposure.path.starts_with(&moved_real), "{exposure}");
        fs::remove_dir(&dir).unwrap();

        for path in [r"\\attacker.invalid\share\x", r"\\?\UNC\attacker.invalid\share\x", r"\\.\pipe\x"] {
            let path = Path::new(path);
            assert_eq!(writable_by_non_admins(path).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(ancestors_writable_by_non_admins(path).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(is_reparse_point(path).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(link_above(path).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn folders_list_from_their_handles() {
        let home = TempDir::new("list");
        let dir = home.0.join("dir");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("file.txt"), b"x").unwrap();
        junction(&dir.join("link"), &home.0);
        let mut listed = list_dir(&dir).unwrap().unwrap();
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        let seen: Vec<_> = listed.iter().map(|e| (e.name.to_string_lossy().into_owned(), e.dir, e.reparse)).collect();
        assert_eq!(seen, [("file.txt".into(), false, false), ("link".into(), true, true), ("sub".into(), true, false)]);
        assert_eq!(list_dir(&home.0.join("missing")).unwrap(), None);
        assert!(list_dir(&dir.join("file.txt")).is_err(), "a file is no folder");
        let err = list_dir(&dir.join("link")).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        // Many entries take more than one call.
        let many = home.0.join("many");
        fs::create_dir_all(&many).unwrap();
        for i in 0..1500 {
            fs::write(many.join(format!("a-rather-long-file-name-to-fill-the-buffer-{i:04}.txt")), b"").unwrap();
        }
        assert_eq!(list_dir(&many).unwrap().unwrap().len(), 1500);
        fs::remove_dir(dir.join("link")).unwrap();
    }
}
