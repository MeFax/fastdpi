//! fastdpi's data directory as elevated code may trust it.
//!
//! The engine runs as SYSTEM or as an elevated administrator and loads
//! profiles, plugins, host lists, learned state and driver files from the
//! data directory (`%ProgramData%\fastdpi`), and writes logs and state into
//! it. `%ProgramData%` lets every user create folders, so before the first
//! elevated run the directory, or anything in it, may have been made by a
//! standard user. Two things keep that user out afterwards:
//!
//! * [`secure`] locks the tree down. Every entry ends up with Administrators
//!   as owner and an explicit DACL: SYSTEM and Administrators full control,
//!   Users read for the public part, nobody else at all for the private
//!   subdirectories (`state` and `logs`, which name the hosts users connect
//!   to). Junctions, symbolic links and mount points go (only the link:
//!   what it points to is never touched), and so do extra names of
//!   hard-linked files; any other reparse point (a cloud placeholder, say,
//!   whose contents a program supplies) is refused.
//!
//!   Access is checked when a handle is opened, so a handle opened while
//!   the user still had access keeps it after any change of permissions.
//!   Every file is therefore rewritten as a new file, and when the tree
//!   shows that another account could have held such a handle to a
//!   *folder* (it owns an entry, a folder lets it change the folder, or an
//!   entry cannot be checked at all), the whole tree is rebuilt instead of
//!   repaired: new folders that nobody else could open from the moment they
//!   exist, new files with the contents copied through handles that are
//!   checked to lie inside the tree, then the old tree is renamed away, the
//!   new one takes its name, and the old one is deleted. Windows refuses to
//!   rename a folder while anything inside it is open, so that either
//!   fails, and the lockdown with it, or leaves the old handles on the
//!   renamed tree. Until it is in place, only administrators may open
//!   anything in the new tree (a handle opened there would block the
//!   rename in turn); if it cannot be put in place, the old tree is put
//!   back. A missing root is created with its final permissions. A file
//!   or link that another account put where the root belongs (it may
//!   create one in `%ProgramData%` before the first elevated run) is moved
//!   aside first, never followed, so that a new root can take its place
//!   ([`Secured::moved_aside`]). The tree is audited again afterwards. A
//!   directory that is already secure is left alone.
//!
//!   A rebuild only carries over files that SYSTEM, Administrators or
//!   TrustedInstaller own, that no other account could have written
//!   (their data or their permissions), and whose folder and every folder
//!   above it up to the root, the root included, only those accounts owned
//!   and could change, both when the tree was surveyed and when it is
//!   copied. The others were possibly planted: a standard user may create
//!   `profiles\default.toml` before the first elevated run, and the
//!   elevated engine must not adopt it. A file's own owner and permissions
//!   do not show who put it there: an unelevated program of an
//!   administrator's account can take a file that Administrators own but
//!   that account may change (elevated tools leave such files in its
//!   `%TEMP%`), write it, rename it into a folder it made in the tree, and
//!   drop its own access. So everything in or below a folder another
//!   account controlled goes too. They are
//!   copied into a quarantine folder at the top of the tree
//!   (`quarantine-<date>-<time>`, [`is_quarantine`]) that only SYSTEM and
//!   administrators may open, and that nothing loads, for an administrator
//!   to review ([`Secured::quarantined`]). A file too large to copy
//!   ([`MAX_COPY_BYTES`]) or sparse is not copied anywhere, so a planted
//!   sparse file of terabytes cannot fill the drive; it is reported
//!   ([`Secured::left_out`]) and deleted with the old tree. A file that
//!   other accounts could write also makes the tree count as one to
//!   rebuild, so it never keeps its contents through an in-place repair
//!   either.
//!
//!   What is judged is the tree as it is found. A tree that, root
//!   included, only SYSTEM, Administrators and TrustedInstaller own and can
//!   change is used as it is, whoever assembled it: the program above
//!   could build one from folders and files elevated tools left in its
//!   `%TEMP%` before the first elevated run. No record of the root fastdpi
//!   created (its file ID in a registry key only administrators may
//!   change, say) tells the two apart, because every tree made before
//!   such a record (by an earlier version, by an administrator for
//!   `--home`, or restored from a backup or copied to another drive, which
//!   changes file IDs) would have unknown origins, and the only safe
//!   treatment of that is quarantining all of it, the user's profiles,
//!   lists and plugins included.
//!
//!   Whether repaired or rebuilt, every entry is changed, deleted or read
//!   only through a handle shown to be at its place in the tree, and the
//!   folders being walked stay open (the root without sharing deletion), so
//!   nothing swapped in meanwhile leads the privileged walk outside the
//!   tree. Each folder is listed from its own handle, and what is in it
//!   opened by name inside that handle, never through a path: a folder
//!   swapped for a junction while the survey or a copy is in it is not
//!   gone through (one through `\RPC Control` could lead to another
//!   computer, which would get the credentials of the account walking).
//!
//! * [`DataRoot`] checks each file before it is used: inside the root by
//!   its path, no link or other reparse point on the way (each folder and
//!   the file opened by name inside the folder handle opened before it,
//!   never through a path, so a folder swapped for a link meanwhile is
//!   never gone through), a single name,
//!   opened while denying writers, actually located where its path says
//!   (the final path of the handle), and, for a protected root, owned by
//!   and changeable by administrators only (readable too, when private).
//!   [`DataRoot::read`] returns the contents of the very handle that was
//!   checked.
//!
//! * [`DataRoot::write`], [`create`](DataRoot::create),
//!   [`remove`](DataRoot::remove) and [`rename`](DataRoot::rename) change
//!   files without trusting a path either: the folders on the way are held
//!   open (so none can be renamed and replaced by a link) after showing they
//!   are plain directories at their places, new contents go to a new file
//!   with a random name created with `CREATE_NEW` without following the
//!   name, and renames and deletions go through handles whose final path is
//!   checked, the new name looked up from the folder's handle. A link in the
//!   way is refused, or, where the file itself should be, replaced or
//!   deleted itself. That keeps an elevated write in a folder other
//!   accounts could change from landing anywhere else.
//!
//! Off Windows there is no elevated engine: [`secure`] and [`audit`] do
//! nothing and [`DataRoot`] reads and writes plain files.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

mod root;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as imp;
#[cfg(not(windows))]
mod portable;
#[cfg(not(windows))]
use self::portable as imp;

#[cfg(windows)]
pub(crate) use self::windows::walk;
pub use root::DataRoot;
pub(crate) use root::temp_name;

/// What the data directory contains, as [`secure`] needs to know it.
#[derive(Debug, Clone, Copy)]
pub struct Layout<'a> {
    /// Subdirectories created when missing.
    pub dirs: &'a [&'a str],
    /// Subdirectories that only SYSTEM and administrators may read.
    pub private: &'a [&'a str],
}

impl Layout<'_> {
    /// The private subdirectories of the layout, and the quarantine
    /// folders ([`is_quarantine`]).
    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_private(&self, name: &OsStr) -> bool {
        self.private.iter().any(|p| name.eq_ignore_ascii_case(p)) || is_quarantine(name)
    }
}

/// How the folders that hold what a rebuild left out start
/// (`quarantine-<date>-<time>`).
pub const QUARANTINE_PREFIX: &str = "quarantine-";

/// True for the name of a quarantine folder at the top of the data
/// directory: what [`secure`] left out of a rebuilt tree because another
/// account could have written it. Only SYSTEM and administrators may open
/// them, and nothing in them is ever loaded.
pub fn is_quarantine(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.len() > QUARANTINE_PREFIX.len()
        && name.get(..QUARANTINE_PREFIX.len()).is_some_and(|start| start.eq_ignore_ascii_case(QUARANTINE_PREFIX))
}

/// Where `path` meets a quarantine folder, if it does: `path` up to the
/// first of its components that is named like the quarantine folder of a
/// rebuild ([`is_quarantine`]) or like what was moved aside from where a
/// root belonged (`<name>.quarantine-<date>-<time>`,
/// [`Secured::moved_aside`]), in any case. Such a folder holds what another
/// account could have planted, so neither it nor anything below it may be
/// a data directory: users may list a quarantine folder's name, and an
/// unelevated program could otherwise point the elevated engine at it.
/// Decided from the path alone (which a short 8.3 name hides: check the
/// path the system resolves too).
pub fn quarantine_on_path(path: &Path) -> Option<PathBuf> {
    let mut at = PathBuf::new();
    for component in path.components() {
        at.push(component);
        if let std::path::Component::Normal(name) = component
            && (is_quarantine(name) || is_moved_aside(name))
        {
            return Some(at);
        }
    }
    None
}

/// True for a name like `<name>.quarantine-<date>-<time>`.
fn is_moved_aside(name: &OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    let marker = format!(".{QUARANTINE_PREFIX}");
    name.find(&marker).is_some_and(|at| name.len() > at + marker.len())
}

/// `quarantine-YYYYMMDD-HHMMSS` for the moment `secs` (seconds since the
/// Unix epoch, already shifted to local time when known).
#[cfg_attr(not(windows), allow(dead_code))]
fn quarantine_name(secs: i64) -> String {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (rest / 3_600, rest % 3_600 / 60, rest % 60);
    format!("{QUARANTINE_PREFIX}{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// What [`secure`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Secured {
    /// False when the directory was already secure and nothing changed.
    pub changed: bool,
    /// Junctions, symbolic links and mount points removed (the links only).
    pub removed_links: Vec<PathBuf>,
    /// Names of hard-linked files removed (the other names stay).
    pub removed_hard_links: Vec<PathBuf>,
    /// Files rewritten (or copied into a rebuilt tree) so that older handles
    /// no longer reach them.
    pub refreshed: usize,
    /// The whole tree was rebuilt as new folders and files (see the module
    /// docs): another account owned part of it or could change a folder in
    /// it.
    pub rebuilt: bool,
    /// Files a rebuild left out because another account owned them or could
    /// change what they hold, or owned or could change a folder they were
    /// in: copied, for review, into the quarantine folder
    /// ([`quarantine`](Self::quarantine)) instead of their places.
    pub quarantined: Vec<Quarantined>,
    /// The quarantine folder those went to (`<root>\quarantine-<date>-<time>`),
    /// when there are any.
    pub quarantine: Option<PathBuf>,
    /// Files a rebuild neither carried over nor copied into the quarantine,
    /// because they are larger than [`MAX_COPY_BYTES`] or sparse: copying
    /// one could fill the drive (a standard user can plant a sparse file of
    /// terabytes before the first elevated run). They are deleted with the
    /// old tree.
    pub left_out: Vec<LeftOut>,
    /// What stood where the root belongs when it was not a folder but a
    /// file, or a junction, symbolic link or other reparse point, that an
    /// account other than SYSTEM, Administrators and TrustedInstaller owns:
    /// renamed, never followed, to `<root>.quarantine-<date>-<time>` next to
    /// the root, for an administrator to review and delete. A new root took
    /// its place.
    pub moved_aside: Option<Quarantined>,
}

/// A file that a rebuild did not carry over (see [`Secured::quarantined`]),
/// or what was moved aside from where the root belongs
/// ([`Secured::moved_aside`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantined {
    /// Where it was.
    pub path: PathBuf,
    /// Where its copy is now, in the quarantine folder; for
    /// [`Secured::moved_aside`], its new name.
    pub moved_to: PathBuf,
    /// Why, e.g. `PC\bob owns it`, `BUILTIN\Users can modify it` or
    /// `PC\bob owns C:\ProgramData\fastdpi\profiles, a folder it was in`.
    pub reason: String,
}

/// Largest file a rebuild copies, into the new tree or into the quarantine
/// (see [`Secured::left_out`]). What the data directory holds is far
/// smaller: a plugin is at most 1 MiB, a log file rotates at 5 MiB.
pub const MAX_COPY_BYTES: u64 = 64 * 1024 * 1024;

/// A file that a rebuild left out without a copy (see
/// [`Secured::left_out`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// Where it was.
    pub path: PathBuf,
    /// Why, e.g. `it is a sparse file`.
    pub reason: String,
}

/// Something that keeps the data directory from being trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    /// What is wrong, e.g. "is a junction or symbolic link".
    pub problem: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.path.display(), self.problem)
    }
}

/// Locks `root` (a real directory, reached without links; created when
/// missing) down for elevated use, as described in the module docs,
/// creating the missing `layout.dirs`. Requires elevation; returns quickly,
/// changing nothing, when [`audit`] finds nothing. A rebuild renames the
/// root within its parent, which must allow that.
///
/// Files another account owns or could have written, or that were in or
/// below a folder another account owned or could change, are not carried
/// over by a rebuild but quarantined ([`Secured::quarantined`]).
///
/// A file or link in place of the root that another account owns is moved
/// aside, and a new root made ([`Secured::moved_aside`]).
///
/// Fails rather than leave a directory that may not be trusted: when a
/// folder above the root is a link, when the root is a link or file that a
/// trusted account made, or one that cannot be moved aside because a
/// program holds it, when an entry is a reparse point other than a link,
/// when a file is held open by another program (or, for a rebuild,
/// anything in the tree is), or when the audit afterwards still finds a
/// problem. No-op off Windows.
pub fn secure(root: &Path, layout: &Layout<'_>) -> io::Result<Secured> {
    imp::secure(root, layout, &imp::Principals::administrators())
}

/// Everything under `root` (included) that [`secure`] would have to repair:
/// links and other reparse points, hard-linked files, missing `layout.dirs`,
/// owners other than SYSTEM, Administrators and TrustedInstaller, and
/// entries that let other accounts change (or, in a private directory,
/// read) something now or in files created later. Empty off Windows.
pub fn audit(root: &Path, layout: &Layout<'_>) -> io::Result<Vec<Finding>> {
    imp::audit(root, layout, &imp::Principals::administrators())
}

/// The contents of the file `path` outside the data directory (a list a
/// profile names by its full path), for elevated code: read from a handle
/// that is checked first, so nothing swapped in after the check is read.
///
/// Refused, before anything is opened, unless `path` is a full path on a
/// local drive: a network (UNC) or device path, or a drive that is a
/// network share, would hand the credentials of the account running the
/// engine (the machine's, for the service) to whoever runs that server.
/// Then every folder from the volume root down is opened without
/// following it, by name inside the folder opened before it (never
/// through a path), and judged by its handle, like the file: nothing on the
/// way may be a link or other reparse point (so none is ever followed),
/// and only SYSTEM, Administrators and TrustedInstaller may be able to
/// change the file, add to its folder, or rename, delete or re-permission
/// any folder above (the rules of [`crate::fsacl::writable_by_non_admins`]).
/// The file must exist (`NotFound` otherwise), be a plain file, opened
/// while denying writers, and be found where its path says. Off Windows a
/// plain read.
pub fn read_outside(path: &Path) -> io::Result<Vec<u8>> {
    imp::read_outside(path)
}

/// The contents of the file `path`, for elevated code that reads a file
/// before (or without) locking anything down: [`read_outside`] without its
/// judgement of who may change the file. Refused, before anything is
/// opened, unless `path` is a full path on a local drive; then every
/// folder from the volume root down is opened without following it, by
/// name inside the folder opened before it, nothing on the way may be a link or other reparse point, and the file
/// must be a plain file found where its path says. Nothing it reads can
/// lead the process to another computer, which would hand that server the
/// credentials of the account running it. `NotFound` when it does not
/// exist. Off Windows a plain read.
pub fn read_local(path: &Path) -> io::Result<Vec<u8>> {
    imp::read_local(path)
}

/// A file opened by [`open_outside`] or [`open_local`], held while denying
/// writers: nobody can write, rename or delete it while it is open.
#[derive(Debug)]
pub struct LocalFile {
    /// The file, open for reading from its start.
    pub file: std::fs::File,
    /// Where it really is: the final path of the handle, which the checks
    /// showed to be the path asked for (without `\\?\` where the plain
    /// form means the same). Only administrators can change the folders on
    /// it after [`open_outside`], so they still lead to this file.
    pub path: PathBuf,
}

/// [`read_outside`] without the reading: the file, after the same checks,
/// still open (see [`LocalFile`]), for code that must use the very file
/// it checked (the WinDivert DLL it hashes, then loads). Refusals tell why
/// through [`refused_link`] and [`refused_exposure`].
pub fn open_outside(path: &Path) -> io::Result<LocalFile> {
    imp::open_outside(path)
}

/// [`read_local`] without the reading: [`open_outside`] without its
/// judgement of who may change the file.
pub fn open_local(path: &Path) -> io::Result<LocalFile> {
    imp::open_local(path)
}

/// The link or other reparse point on the way, when that is why
/// [`open_outside`], [`open_local`], [`read_outside`] or [`read_local`]
/// refused a path.
pub fn refused_link(err: &io::Error) -> Option<&Path> {
    match &refusal(err)?.why {
        Refused::Link(link) => Some(link),
        Refused::Exposed(_) => None,
    }
}

/// How another account could change the file or a folder on the way, when
/// that is why [`open_outside`] or [`read_outside`] refused a path.
pub fn refused_exposure(err: &io::Error) -> Option<&crate::fsacl::Exposure> {
    match &refusal(err)?.why {
        Refused::Exposed(exposure) => Some(exposure),
        Refused::Link(_) => None,
    }
}

/// What a refusal of the checked opens carries besides its message.
#[derive(Debug)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum Refused {
    Link(PathBuf),
    Exposed(crate::fsacl::Exposure),
}

/// The error inside an [`io::Error`] of a checked open that refused a
/// path: its message, and why ([`refused_link`], [`refused_exposure`]).
#[derive(Debug)]
pub(crate) struct Refusal {
    why: Refused,
    message: String,
}

impl Refusal {
    /// `error` (kind and message kept), telling `why`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn error(why: Refused, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), Refusal { why, message: error.to_string() })
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

fn refusal(err: &io::Error) -> Option<&Refusal> {
    err.get_ref()?.downcast_ref::<Refusal>()
}

/// Why elevated code must not open `path` at all, if it must not: it is
/// not a full path on a local drive, but a network (UNC) or device path, or
/// on a drive that is a network share, so opening it would hand the
/// credentials of the account running the engine to whoever runs that
/// server. Decided from the path alone, as [`read_outside`] decides it;
/// nothing is opened. Completes "`path` ...". `None` off Windows.
pub fn why_not_local(path: &Path) -> Option<&'static str> {
    imp::why_not_local(path)
}

/// `path` as the system resolves it, without following any link: every
/// folder from the volume root down is opened by its name inside the one
/// opened before it (Windows), never through a path, and the path is
/// taken from the handle of the deepest one that exists, so every short
/// 8.3 name on it is spelled out. What does not exist is kept as given.
/// Refused, before anything is opened, unless `path` is a full path on a
/// local drive; refused when a junction, symbolic link or mount point is
/// on the way or at `path` ([`refused_link`] names it), which is never
/// followed: one may lead through `\RPC Control` to another computer,
/// which would get the credentials of whoever looks. Off Windows
/// [`std::fs::canonicalize`] of what exists.
pub fn real_path(path: &Path) -> io::Result<PathBuf> {
    imp::real_path(path)
}

/// An entry of a folder, as [`list_dir`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: std::ffi::OsString,
    /// A folder (or a link to one: see `reparse`).
    pub dir: bool,
    /// A junction, symbolic link or other reparse point, never followed.
    pub reparse: bool,
}

/// The entries of the folder `dir`, unsorted; `None` when it does not
/// exist. Listed (Windows) from a handle of the folder that was opened as
/// [`real_path`] opens folders, from the volume root down and never
/// through a link, so no link on the way or at `dir` is followed, and one
/// swapped in meanwhile changes nothing; nothing in the folder is opened.
/// Refused like [`real_path`] refuses a path, and when `dir` is a file or
/// a reparse point. Off Windows a plain listing.
pub fn list_dir(dir: &Path) -> io::Result<Option<Vec<DirEntry>>> {
    imp::list_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_folders_are_found_on_a_path() {
        let base = Path::new("data").join("fastdpi");
        assert_eq!(quarantine_on_path(&base), None);
        assert_eq!(quarantine_on_path(&base.join("profiles")), None);
        // A rebuild's quarantine folder, as the root or above it, in any case.
        let folder = base.join("quarantine-20261210-120000");
        assert_eq!(quarantine_on_path(&folder), Some(folder.clone()));
        assert_eq!(quarantine_on_path(&folder.join("profiles")), Some(folder.clone()));
        let upper = base.join("QUARANTINE-20261210-120000-2");
        assert_eq!(quarantine_on_path(&upper.join("x").join("y")), Some(upper));
        // What was moved aside from where a root belonged.
        let aside = Path::new("data").join("fastdpi.quarantine-20261210-120000");
        assert_eq!(quarantine_on_path(&aside.join("profiles")), Some(aside.clone()));
        let aside = Path::new("data").join("x.Quarantine-20261210-120000-3");
        assert_eq!(quarantine_on_path(&aside), Some(aside.clone()));
        // Names that only look alike.
        for name in ["quarantine-", "fastdpi.quarantine-", "fastdpi-it-quarantine-1", "my-quarantine", "quarantine"] {
            assert_eq!(quarantine_on_path(&base.join(name)), None, "{name}");
        }
    }
}
