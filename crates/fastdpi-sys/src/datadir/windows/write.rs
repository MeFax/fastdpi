//! Checked writes inside the root ([`DataRoot::write`](crate::datadir::DataRoot::write) and the rest).

use super::handle::{
    check_place, delete, handle_info, is_dir, is_link, is_reparse, link_error, open_child, open_no_follow,
    reparse_error, with_path,
};
use super::{IN_USE_DELAY, IN_USE_RETRIES, SHARE_ALL};
use crate::datadir::DataRoot;
use crate::datadir::root::{TEMP_ATTEMPTS, outside, temp_name};
use crate::win::{SecurityDescriptor, wide};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, SYNCHRONIZE,
};

/// The folders from the root down to the folder of a file being
/// written, opened without following links and checked to be plain
/// directories at their places in the tree. They stay open, without
/// sharing deletion, for as long as this lives: none can be renamed
/// (and something else put in its place) meanwhile.
struct Folders {
    /// Root first, the file's folder last.
    open: Vec<File>,
    /// The file's folder, by the path it was opened with.
    path: PathBuf,
    /// Its final path, lower-cased.
    place: String,
}

impl Folders {
    /// Opens the folders `names` below the root of `data`; with
    /// `create`, missing ones are created (inheriting the permissions of
    /// their parent), otherwise `None` is returned for them.
    fn open(data: &DataRoot, names: &[&OsStr], create: bool) -> io::Result<Option<Folders>> {
        let mut open = Vec::with_capacity(names.len() + 1);
        let mut path = data.root.clone();
        let Some(root) = open_folder(None, &path, &data.final_root, false)? else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("the data directory {} no longer exists", path.display()),
            ));
        };
        open.push(root);
        let mut place = data.final_root.clone();
        for name in names {
            path.push(name);
            place = format!("{place}\\{}", name.to_string_lossy().to_lowercase());
            let parent = open.last().expect("the root is open");
            match open_folder(Some((parent, name)), &path, &place, create)? {
                Some(folder) => open.push(folder),
                None => return Ok(None),
            }
        }
        Ok(Some(Folders { open, path, place }))
    }

    /// The folder's handle.
    fn handle(&self) -> &File {
        self.open.last().expect("the root is always open")
    }

    /// The path and final path (lower-cased) of the entry `name`.
    fn entry(&self, name: &OsStr) -> (PathBuf, String) {
        (self.path.join(name), format!("{}\\{}", self.place, name.to_string_lossy().to_lowercase()))
    }
}

/// Opens the folder `path` for [`Folders`], which must be at `place`:
/// the entry `name` of the folder `parent` holds, opened by that name
/// inside it, or (the root, without a parent) from the volume root down
/// the same way ([`super::walk::open`]); never through a path. `None`
/// when it does not exist and `create` is false.
fn open_folder(parent: Option<(&File, &OsStr)>, path: &Path, place: &str, create: bool) -> io::Result<Option<File>> {
    // Listing access: Windows only enforces sharing between handles
    // with some data (or delete) access, so nobody can open the folder
    // for deletion, or rename it, while this handle is open. Writing
    // stays shared: renaming a file into the folder needs that.
    let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let open = || match parent {
        Some((parent, name)) => open_child(parent, name, access, share),
        None => super::walk::open(path, access, share),
    };
    let folder = match retry_sharing(open) {
        Ok(folder) => folder,
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
            // By its path, which leads through the folders held (none
            // of them can be renamed meanwhile); a link that appears
            // there instead is opened itself below, and refused.
            match fs::create_dir(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(with_path(path, "cannot create", e)),
            }
            retry_sharing(open).map_err(|e| with_path(path, "cannot open", e))?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(with_path(path, "cannot open", e)),
    };
    let info = handle_info(&folder)?;
    if is_reparse(&info) {
        return Err(if is_link(&folder)? { link_error(path) } else { reparse_error(path) });
    }
    if !is_dir(&info) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", path.display())));
    }
    check_place(&folder, path, place)?;
    Ok(Some(folder))
}

/// Runs `op` again, for about a second, while it fails with a sharing
/// violation (virus scanners open new files and folders for a moment).
fn retry_sharing<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..IN_USE_RETRIES {
        match op() {
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => std::thread::sleep(IN_USE_DELAY),
            result => return result,
        }
    }
    op()
}

/// Creates the new file `path`, which must turn out to be at `place`:
/// `CREATE_NEW` fails on anything already there, a link included, and
/// the name is not followed. Nobody else may write, rename or delete it
/// while the handle is open. A file that was created elsewhere (a folder
/// on the way became a mount point) is deleted again.
fn create_new(path: &Path, place: &str) -> io::Result<File> {
    create_new_with(path, place, None)
}

/// [`create_new`], the file created with `descriptor` (owner and DACL)
/// when one is given: it never exists with what its folder passes on.
fn create_new_with(path: &Path, place: &str, descriptor: Option<&SecurityDescriptor>) -> io::Result<File> {
    let access = GENERIC_WRITE | DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let file = match descriptor {
        None => OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(access)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?,
        Some(descriptor) => {
            let name = wide(path);
            let attributes = descriptor.attributes();
            // SAFETY: `name` is NUL-terminated; `attributes` points at a
            // descriptor that outlives the call; no template file. The
            // handle returned is taken over right away.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    access,
                    FILE_SHARE_READ,
                    &raw const attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a valid file handle that nothing else owns.
            unsafe { File::from_raw_handle(handle) }
        }
    };
    if let Err(e) = check_place(&file, path, place) {
        let _ = delete(&file);
        return Err(e);
    }
    Ok(file)
}

/// Renames the object behind `file` (opened with DELETE) to `name` in
/// the folder `folder`: the new name is looked up from the folder's
/// handle, not from a path. (`SetFileInformationByHandle` takes no
/// folder handle, hence the native call.)
///
/// A file being replaced may be open elsewhere (a reader sharing
/// deletion keeps what it opened): POSIX semantics allow that, as
/// `std::fs::rename` does, where the file system supports them.
fn rename_into(file: &File, folder: &File, name: &OsStr, replace: bool) -> io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformation,
        FileRenameInformationEx, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::{
        RtlNtStatusToDosError, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let name: Vec<u16> = name.encode_wide().collect();
    if name.is_empty() || name.iter().any(|&unit| unit == u16::from(b'\\') || unit == u16::from(b'/')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain file name"));
    }
    let name_bytes = name.len() * size_of::<u16>();
    let size = size_of::<FILE_RENAME_INFORMATION>() + name_bytes;
    let rename = |posix: bool| -> io::Result<i32> {
        // u64 units keep the structure (a handle inside) aligned.
        let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        // SAFETY: the buffer is aligned for FILE_RENAME_INFORMATION and
        // holds it followed by room for `name`, which is written from
        // `FileName` on.
        unsafe {
            if posix {
                let replace = if replace { FILE_RENAME_REPLACE_IF_EXISTS } else { 0 };
                (*info).Anonymous.Flags = replace | FILE_RENAME_POSIX_SEMANTICS;
            } else {
                (*info).Anonymous.ReplaceIfExists = replace;
            }
            (*info).RootDirectory = folder.as_raw_handle();
            (*info).FileNameLength = u32::try_from(name_bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
            ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
        }
        let class = if posix { FileRenameInformationEx } else { FileRenameInformation };
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: valid handle opened with DELETE; the buffer holds a
        // FILE_RENAME_INFORMATION of `size` bytes whose folder handle
        // is open; the status block is writable.
        Ok(unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status_block,
                buffer.as_ptr().cast(),
                u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?,
                class,
            )
        })
    };
    let mut status = rename(true)?;
    if matches!(status, STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED) {
        // Older Windows, or a file system without POSIX semantics.
        status = rename(false)?;
    }
    if status < 0 {
        // SAFETY: plain conversion of a status code.
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    Ok(())
}

/// Opens the existing entry `path`, which must be at `place`, for
/// deletion or renaming, without following it; `None` when it does not
/// exist. Plain folders are refused: these are file operations.
fn open_existing(path: &Path, place: &str) -> io::Result<Option<File>> {
    let file = match retry_sharing(|| open_no_follow(path, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(with_path(path, "cannot open", e)),
    };
    check_place(&file, path, place)?;
    let info = handle_info(&file)?;
    if is_dir(&info) && !is_reparse(&info) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a directory", path.display())));
    }
    Ok(Some(file))
}

/// The folders and name of `path`, a file inside the root.
fn locate(data: &DataRoot, path: &Path, create: bool) -> io::Result<Option<(Folders, std::ffi::OsString)>> {
    let relative = data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    let (names, name) = data.split(path, &relative)?;
    Ok(Folders::open(data, &names, create)?.map(|folders| (folders, name.to_os_string())))
}

pub(in crate::datadir) fn write(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
    write_with(data, path, contents, None)
}

pub(in crate::datadir) fn write_restricted(
    data: &DataRoot,
    path: &Path,
    contents: &[u8],
    reader: Option<&str>,
) -> io::Result<()> {
    let mut sddl = String::from("D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    if let Some(sid) = reader {
        // A SID, and nothing that could add entries of its own.
        let digits = sid.get(2..).unwrap_or_default();
        if !sid.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("S-"))
            || digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{sid} is not a SID")));
        }
        sddl.push_str(&format!("(A;;FR;;;{sid})"));
    }
    let descriptor = SecurityDescriptor::from_sddl(&sddl)?;
    write_with(data, path, contents, Some(&descriptor))
}

pub(in crate::datadir) fn list(data: &DataRoot, dir: &Path) -> io::Result<Vec<PathBuf>> {
    let relative = data.relative(dir).ok_or_else(|| outside(&data.root, dir))?;
    let names: Vec<&OsStr> = relative.iter().collect();
    let folders = match Folders::open(data, &names, false) {
        Ok(Some(folders)) => folders,
        Ok(None) => return Ok(Vec::new()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    // Listed by path while every folder on the way is held open without
    // sharing deletion: none can be renamed and replaced meanwhile.
    let mut files = Vec::new();
    for entry in fs::read_dir(&folders.path).map_err(|e| with_path(&folders.path, "cannot list", e))? {
        let entry = entry.map_err(|e| with_path(&folders.path, "cannot list", e))?;
        // What the listing says, not what a link would lead to: a link
        // is not a plain file here.
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            files.push(entry.path());
        }
    }
    drop(folders);
    files.sort();
    Ok(files)
}

fn write_with(
    data: &DataRoot,
    path: &Path,
    contents: &[u8],
    descriptor: Option<&SecurityDescriptor>,
) -> io::Result<()> {
    let Some((folders, name)) = locate(data, path, true)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("cannot create the folder of {}", path.display())));
    };
    let (target, place) = folders.entry(&name);
    let mut attempt = 0;
    let (temp, temp_path) = loop {
        let (temp_path, temp_place) = folders.entry(&temp_name(&name));
        match create_new_with(&temp_path, &temp_place, descriptor) {
            Ok(file) => break (file, temp_path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt + 1 < TEMP_ATTEMPTS => attempt += 1,
            Err(e) => return Err(with_path(&temp_path, "cannot create", e)),
        }
    };
    let result = (|| {
        (&temp).write_all(contents)?;
        temp.sync_all()?;
        rename_into(&temp, folders.handle(), &name, true)?;
        check_place(&temp, &target, &place)
    })();
    if let Err(e) = result {
        // Wherever it is now, the file is this process's own.
        let _ = delete(&temp);
        return Err(with_path(if temp_path.exists() { &temp_path } else { &target }, "cannot write", e));
    }
    Ok(())
}

pub(in crate::datadir) fn create(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
    let Some((folders, name)) = locate(data, path, true)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("cannot create the folder of {}", path.display())));
    };
    let (target, place) = folders.entry(&name);
    let file = create_new(&target, &place)?;
    let result = (&file).write_all(contents).and_then(|()| file.sync_all());
    if let Err(e) = result {
        let _ = delete(&file);
        return Err(with_path(&target, "cannot write", e));
    }
    Ok(())
}

pub(in crate::datadir) fn remove(data: &DataRoot, path: &Path) -> io::Result<bool> {
    let Some((folders, name)) = locate(data, path, false)? else { return Ok(false) };
    let (target, place) = folders.entry(&name);
    let Some(file) = open_existing(&target, &place)? else { return Ok(false) };
    delete(&file).map_err(|e| with_path(&target, "cannot delete", e))?;
    Ok(true)
}

pub(in crate::datadir) fn rename(data: &DataRoot, from: &Path, to: &Path) -> io::Result<()> {
    let (to_relative, from_relative) = (
        data.relative(to).ok_or_else(|| outside(&data.root, to))?,
        data.relative(from).ok_or_else(|| outside(&data.root, from))?,
    );
    let ((to_names, to_name), (from_names, _)) = (data.split(to, &to_relative)?, data.split(from, &from_relative)?);
    let same_folder =
        to_names.len() == from_names.len() && to_names.iter().zip(&from_names).all(|(a, b)| a.eq_ignore_ascii_case(b));
    if !same_folder {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} and {} are not in the same folder", from.display(), to.display()),
        ));
    }
    let missing = || io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", from.display()));
    let (folders, name) = locate(data, from, false)?.ok_or_else(missing)?;
    let (source, place) = folders.entry(&name);
    let file = open_existing(&source, &place)?.ok_or_else(missing)?;
    rename_into(&file, folders.handle(), to_name, true).map_err(|e| with_path(&source, "cannot rename", e))?;
    let (target, place) = folders.entry(to_name);
    check_place(&file, &target, &place)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{TempDir, junction};
    use std::io::Read;

    /// The names in `dir`, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn checked_writes_replace_create_remove_and_rename() {
        let home = TempDir::new("writes");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(&root).unwrap();
        let data = DataRoot::open(&root, &["state"], false).unwrap();
        let learned = root.join("state").join("learned.json");
        // Missing folders are created on the way.
        data.write(&learned, b"{\"version\": 1}").unwrap();
        assert_eq!(fs::read(&learned).unwrap(), b"{\"version\": 1}");
        data.write(&learned, b"{}").unwrap();
        assert_eq!(fs::read(&learned).unwrap(), b"{}");
        assert_eq!(names_in(&root.join("state")), ["learned.json"], "no temporary file is left");
        // A reader that has the old file open (sharing deletion, as
        // most do) does not stop the replacement, and keeps what it
        // opened.
        let mut reader = File::open(&learned).unwrap();
        data.write(&learned, b"{\"new\": true}").unwrap();
        let mut old = Vec::new();
        reader.read_to_end(&mut old).unwrap();
        assert_eq!(old, b"{}");
        drop(reader);
        assert_eq!(fs::read(&learned).unwrap(), b"{\"new\": true}");
        data.write(&learned, b"{}").unwrap();

        let profile = root.join("profiles").join("mine.toml");
        data.create(&profile, b"extends = \"default\"\n").unwrap();
        let err = data.create(&profile, b"other").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(fs::read(&profile).unwrap(), b"extends = \"default\"\n");

        let aside = root.join("state").join("learned.json.corrupt");
        data.rename(&learned, &aside).unwrap();
        assert!(!learned.exists() && fs::read(&aside).unwrap() == b"{}");
        let err = data.rename(&learned, &aside).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(data.rename(&aside, &root.join("lists").join("x")).is_err(), "only within one folder");

        assert!(data.remove(&profile).unwrap());
        assert!(!data.remove(&profile).unwrap());
        assert!(!data.remove(&root.join("plugins").join("none.lua")).unwrap(), "a missing folder");
        let err = data.remove(&root.join("state")).unwrap_err();
        assert!(err.to_string().contains("is a directory"), "{err}");
        for outside in [home.0.join("elsewhere.txt"), root.clone()] {
            assert_eq!(data.write(&outside, b"x").unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        assert!(!home.0.join("elsewhere.txt").exists());
    }

    #[test]
    fn checked_writes_never_go_through_links() {
        let home = TempDir::new("write-links");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("mine.toml"), b"theirs").unwrap();
        junction(&root.join("profiles"), &elsewhere);
        let data = DataRoot::open(&root, &[], false).unwrap();
        let through = root.join("profiles").join("mine.toml");
        for result in [
            data.write(&through, b"ours"),
            data.create(&root.join("profiles").join("new.toml"), b"ours"),
            data.remove(&through).map(drop),
            data.rename(&through, &root.join("profiles").join("moved.toml")),
        ] {
            let err = result.unwrap_err();
            assert!(err.to_string().contains("junction"), "{err}");
        }
        assert_eq!(names_in(&elsewhere), ["mine.toml"]);
        assert_eq!(fs::read(elsewhere.join("mine.toml")).unwrap(), b"theirs");

        // A link where the file should be is replaced or deleted
        // itself; what it points to stays as it is.
        fs::create_dir_all(root.join("lists")).unwrap();
        let mine = root.join("lists").join("mine.txt");
        junction(&mine, &elsewhere);
        assert!(data.create(&mine, b"ours").is_err());
        match data.write(&mine, b"ours") {
            // The link itself gave way (POSIX semantics).
            Ok(()) => {
                assert!(!fs::symlink_metadata(&mine).unwrap().file_type().is_symlink());
                assert_eq!(fs::read(&mine).unwrap(), b"ours");
                fs::remove_file(&mine).unwrap();
            }
            // Or a folder's name is not taken over.
            Err(_) => assert!(fs::symlink_metadata(&mine).unwrap().file_type().is_symlink()),
        }
        assert_eq!(names_in(&elsewhere), ["mine.toml"]);
        if fs::symlink_metadata(&mine).is_err() {
            junction(&mine, &elsewhere);
        }
        assert!(data.remove(&mine).unwrap());
        assert!(fs::symlink_metadata(&mine).is_err());
        assert_eq!(names_in(&elsewhere), ["mine.toml"]);
        assert_eq!(names_in(&root.join("lists")), Vec::<String>::new(), "no temporary file is left");

        // A second name of a file elsewhere is replaced as a name: the
        // file it shares stays as it was.
        let outside = home.0.join("outside.txt");
        fs::write(&outside, b"keep me").unwrap();
        fs::hard_link(&outside, root.join("lists").join("linked.txt")).unwrap();
        data.write(&root.join("lists").join("linked.txt"), b"ours").unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"keep me");
        assert_eq!(fs::read(root.join("lists").join("linked.txt")).unwrap(), b"ours");
    }

    #[test]
    fn a_root_swapped_for_a_link_after_it_was_opened_is_not_written() {
        let home = TempDir::new("write-swap");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(root.join("state")).unwrap();
        fs::create_dir_all(elsewhere.join("state")).unwrap();
        let data = DataRoot::open(&root, &[], false).unwrap();
        fs::rename(&root, home.0.join("moved")).unwrap();
        junction(&root, &elsewhere);
        let err = data.write(&root.join("state").join("learned.json"), b"{}").unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        assert!(names_in(&elsewhere.join("state")).is_empty());
        // A plain folder in its place is where the data directory is:
        // written there, never through the link that was.
        fs::remove_dir(&root).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        data.write(&root.join("state").join("learned.json"), b"{}").unwrap();
        assert_eq!(names_in(&root.join("state")), ["learned.json"]);
        assert!(names_in(&elsewhere.join("state")).is_empty());
    }

    #[test]
    fn folders_being_written_cannot_be_renamed_and_misplaced_files_are_undone() {
        let home = TempDir::new("write-pinned");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles")).unwrap();
        let data = DataRoot::open(&root, &[], false).unwrap();
        let folders = Folders::open(&data, &[OsStr::new("profiles")], false).unwrap().unwrap();
        // Neither the folder nor the root can be moved away (and
        // replaced by a link) while the write holds them.
        assert!(fs::rename(root.join("profiles"), root.join("other")).is_err());
        assert!(fs::rename(&root, home.0.join("other")).is_err());
        // A folder that turned out to be elsewhere, as one turned into
        // a mount point would: the new file is not kept.
        let (path, _) = folders.entry(OsStr::new("mine.toml"));
        let err = create_new(&path, r"\\?\c:\elsewhere\mine.toml").unwrap_err();
        assert!(err.to_string().contains("outside the data directory"), "{err}");
        assert!(!path.exists());
        let err = open_folder(None, &root.join("profiles"), r"\\?\c:\elsewhere", false).unwrap_err();
        assert!(err.to_string().contains("outside the data directory"), "{err}");
        drop(folders);
        fs::rename(root.join("profiles"), root.join("other")).unwrap();
    }

    /// `write_restricted`: a file only SYSTEM, Administrators and the one
    /// account named may read, from the moment it exists; nothing its
    /// folder passes on (the root lets every user read) reaches it.
    #[test]
    fn restricted_writes_are_readable_by_the_named_account_only() {
        use crate::datadir::windows::testutil::{private_dacl, set_dacl};
        use crate::fsacl::{Role, Rules, Security, evaluate_with};
        let home = TempDir::new("write-restricted");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(&root).unwrap();
        // What the data directory's root passes on: every user reads.
        set_dacl(&root, &private_dacl("(A;OICI;0x1200a9;;;BU)"));
        let data = DataRoot::open(&root, &[], false).unwrap();
        let file = root.join("daemon-error.json");
        let me = crate::admin::current_user_sid().unwrap();

        // Not even the account that wrote it (unelevated, as the tests
        // run) reads it when it is not named.
        data.write_restricted(&file, b"one", None).unwrap();
        if !crate::admin::is_elevated() {
            let err = fs::read(&file).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }

        // Named, it does; replacing the file keeps it restricted.
        data.write_restricted(&file, b"two", Some(&me)).unwrap();
        assert_eq!(data.read(&file).unwrap().as_deref(), Some(&b"two"[..]));
        let handle = open_no_follow(&file, READ_CONTROL | SYNCHRONIZE, SHARE_ALL).unwrap();
        let security = Security::of_handle(handle.as_raw_handle()).unwrap();
        // Read by nobody but SYSTEM, Administrators and this account
        // (trusted here like them): Users are not in it.
        let rules = Rules { private: true, inheritable: false, also_trusted: Some(&me) };
        assert_eq!(evaluate_with(security.owner, security.dacl, Role::File, rules).unwrap(), None);
        drop(handle);
        assert_eq!(names_in(&root), ["daemon-error.json"], "no temporary file is left");

        // Only a SID is taken: no entries of the caller's own making.
        for bad in ["S-1-1-0)(A;;FA;;;WD", "WD", "S-", "", "S-1-5-21-1 "] {
            let err = data.write_restricted(&file, b"x", Some(bad)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}: {err}");
        }
        assert_eq!(data.read(&file).unwrap().as_deref(), Some(&b"two"[..]));
    }

    /// `list`: the plain files of a folder, never through a link on the
    /// way, links in it left out, the folders held while it lists.
    #[test]
    fn listings_follow_no_links() {
        let home = TempDir::new("list");
        let root = home.0.join("fastdpi");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(root.join("profiles").join("sub")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(root.join("profiles").join("b.toml"), b"").unwrap();
        fs::write(root.join("profiles").join("a.toml"), b"").unwrap();
        fs::write(elsewhere.join("planted.toml"), b"").unwrap();
        junction(&root.join("profiles").join("linked"), &elsewhere);
        let data = DataRoot::open(&root, &[], false).unwrap();
        let listed = data.list(&root.join("profiles")).unwrap();
        assert_eq!(listed, [root.join("profiles").join("a.toml"), root.join("profiles").join("b.toml")]);
        assert_eq!(data.list(&root.join("plugins")).unwrap(), Vec::<PathBuf>::new(), "a missing folder");
        assert!(data.list(&home.0).is_err(), "outside the root");
        // A folder that is a junction is refused, not listed.
        junction(&root.join("lists"), &elsewhere);
        let err = data.list(&root.join("lists")).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        // A root that is gone lists nothing.
        let other = home.0.join("other");
        fs::create_dir_all(&other).unwrap();
        let gone = DataRoot::open(&other, &[], false).unwrap();
        fs::remove_dir(&other).unwrap();
        assert_eq!(gone.list(&other.join("profiles")).unwrap(), Vec::<PathBuf>::new());
    }

    #[test]
    fn temporary_names_are_random() {
        let a = temp_name(OsStr::new("learned.json"));
        let b = temp_name(OsStr::new("learned.json"));
        assert_ne!(a, b);
        let a = a.to_string_lossy();
        assert!(a.starts_with(".learned.json.") && a.ends_with(".tmp") && a.len() == ".learned.json.".len() + 20);
    }
}
