//! Off Windows there is no elevated engine: nothing to lock down, and
//! [`DataRoot`] reads and writes plain files.

use super::root::{Want, outside};
use super::{DataRoot, Finding, Layout, Secured};
use std::io;
use std::path::Path;

pub(super) struct Principals;

impl Principals {
    pub(super) fn administrators() -> Self {
        Principals
    }
}

pub(super) fn secure(_: &Path, _: &Layout<'_>, _: &Principals) -> io::Result<Secured> {
    Ok(Secured::default())
}

pub(super) fn audit(_: &Path, _: &Layout<'_>, _: &Principals) -> io::Result<Vec<Finding>> {
    Ok(Vec::new())
}

pub(super) fn open_root(root: &Path, _: bool) -> io::Result<String> {
    if !root.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is not a directory", root.display())));
    }
    Ok(String::new())
}

pub(super) fn read_outside(path: &Path) -> io::Result<Vec<u8>> {
    std::fs::read(path)
}

pub(super) fn read_local(path: &Path) -> io::Result<Vec<u8>> {
    std::fs::read(path)
}

pub(super) fn open_outside(path: &Path) -> io::Result<super::LocalFile> {
    open_local(path)
}

pub(super) fn open_local(path: &Path) -> io::Result<super::LocalFile> {
    let file = std::fs::File::open(path)?;
    Ok(super::LocalFile { file, path: std::fs::canonicalize(path)? })
}

pub(super) fn why_not_local(_: &Path) -> Option<&'static str> {
    None
}

pub(super) fn real_path(path: &Path) -> io::Result<std::path::PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut rest = Vec::new();
    let mut existing = absolute.as_path();
    loop {
        match std::fs::canonicalize(existing) {
            Ok(mut real) => {
                real.extend(rest.iter().rev());
                return Ok(real);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else { return Ok(absolute) };
        rest.push(name);
        existing = parent;
    }
}

pub(super) fn list_dir(dir: &Path) -> io::Result<Option<Vec<super::DirEntry>>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut listed = Vec::new();
    for entry in entries {
        let entry = entry?;
        let kind = entry.file_type()?;
        listed.push(super::DirEntry { name: entry.file_name(), dir: kind.is_dir(), reparse: kind.is_symlink() });
    }
    Ok(Some(listed))
}

pub(super) fn read(data: &DataRoot, path: &Path) -> io::Result<Option<Vec<u8>>> {
    data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    match std::fs::read(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) fn read_owned(data: &DataRoot, path: &Path, _: Option<&str>) -> io::Result<Option<Vec<u8>>> {
    read(data, path)
}

pub(super) fn check(data: &DataRoot, path: &Path, want: Want) -> io::Result<bool> {
    data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_dir() == (want == Want::Dir) => Ok(true),
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} has the wrong kind", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn write(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return Err(outside(&data.root, path)) };
    std::fs::create_dir_all(dir)?;
    let temp = dir.join(super::root::temp_name(name));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

pub(super) fn write_restricted(data: &DataRoot, path: &Path, contents: &[u8], _: Option<&str>) -> io::Result<()> {
    write(data, path, contents)
}

pub(super) fn list(data: &DataRoot, dir: &Path) -> io::Result<Vec<std::path::PathBuf>> {
    data.relative(dir).ok_or_else(|| outside(&data.root, dir))?;
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

pub(super) fn create(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

pub(super) fn remove(data: &DataRoot, path: &Path) -> io::Result<bool> {
    data.relative(path).ok_or_else(|| outside(&data.root, path))?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn rename(data: &DataRoot, from: &Path, to: &Path) -> io::Result<()> {
    data.relative(from).ok_or_else(|| outside(&data.root, from))?;
    data.relative(to).ok_or_else(|| outside(&data.root, to))?;
    std::fs::rename(from, to)
}
