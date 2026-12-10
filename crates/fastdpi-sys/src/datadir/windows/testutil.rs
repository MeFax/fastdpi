//! What the tests of the Windows side share: temporary trees, links and
//! permissions.

use super::handle::{file_id, final_path, handle_info, open_no_follow};
use super::lockdown::secure;
use super::survey::{audit, survey};
use super::{Principals, SHARE_ALL};
use crate::datadir::{Finding, Layout, Secured};
use crate::win::{SecurityDescriptor, enable_privileges};
use std::fs::{self, File};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SE_RESTORE_NAME,
    SetKernelObjectSecurity,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};

pub(super) const LAYOUT: Layout<'static> =
    Layout { dirs: &["profiles", "plugins", "lists", "state", "logs", "driver"], private: &["state", "logs"] };

/// A fresh directory under the temp folder, removed on drop. Only
/// SYSTEM, Administrators and the account running the tests may use
/// it, whatever the temp folder passes on (some grant other
/// accounts, which would make every tree look compromised).
pub(super) struct TempDir(pub(super) PathBuf);

impl TempDir {
    pub(super) fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fastdpi-datadir-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        set_dacl(&dir, &private_dacl(""));
        TempDir(dir)
    }

    /// The names in the folder (the root and anything left next to it).
    pub(super) fn names(&self) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

/// A protected DACL for SYSTEM, Administrators and the account
/// running the tests, plus `extra` entries.
pub(super) fn private_dacl(extra: &str) -> String {
    let me = crate::admin::current_user_sid().unwrap();
    format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me}){extra}")
}

/// Writes the DACL of `path` (a file or folder, not below it).
pub(super) fn set_dacl(path: &Path, sddl: &str) {
    let file = open_no_follow(path, READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
    set_dacl_of(&file, sddl).unwrap();
}

pub(super) fn set_dacl_of(file: &File, sddl: &str) -> io::Result<()> {
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    // SAFETY: valid handle opened with WRITE_DAC; the descriptor
    // outlives the call.
    let ok = unsafe {
        SetKernelObjectSecurity(
            file.as_raw_handle(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.as_ptr(),
        )
    };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Makes `owner` (an SDDL alias such as `BU`) the owner of `path` itself,
/// a link included: another account, which takes the restore privilege
/// (elevation).
pub(super) fn give_to(path: &Path, owner: &str) {
    let _privileges = enable_privileges(&[SE_RESTORE_NAME]).unwrap();
    let file = open_no_follow(path, READ_CONTROL | WRITE_OWNER, SHARE_ALL).unwrap();
    let descriptor = SecurityDescriptor::from_sddl(&format!("O:{owner}")).unwrap();
    // SAFETY: valid handle opened with WRITE_OWNER; the descriptor
    // outlives the call.
    let ok = unsafe { SetKernelObjectSecurity(file.as_raw_handle(), OWNER_SECURITY_INFORMATION, descriptor.as_ptr()) };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
}

/// Lets everyone change the folder `path` itself, as a folder a
/// standard user created in `%ProgramData%` lets them.
pub(super) fn expose(path: &Path) {
    set_dacl(path, &private_dacl("(A;;FA;;;WD)"));
}

pub(super) fn id_at(path: &Path) -> (u32, u32, u32) {
    id_of(&open_no_follow(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap())
}

pub(super) fn id_of(file: &File) -> (u32, u32, u32) {
    file_id(&handle_info(file).unwrap())
}

/// Where `path` really is, as the walks compare it.
pub(super) fn place_of(path: &Path) -> String {
    final_path(&open_no_follow(path, FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap()).unwrap().to_lowercase()
}

pub(super) fn compromised(root: &Path) -> bool {
    survey(root, &LAYOUT, &Principals::current_user()).unwrap().compromised
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A directory junction `link` → `target` (no elevation needed).
pub(super) fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J {} {}", link.display(), target.display());
}

/// Runs `swap` once, right after the walks of this thread have opened
/// the folder `at` (and before they open what is in it), for as long as
/// the guard lives: what an account that can change the folder above does
/// at the worst moment.
pub(super) fn when_opened(at: &Path, swap: impl FnOnce() + 'static) -> impl Drop {
    let at = at.to_path_buf();
    let mut swap = Some(swap);
    super::AFTER_FOLDER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |opened: &Path| {
            if opened == at
                && let Some(swap) = swap.take()
            {
                swap();
            }
        }))
    });
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            super::AFTER_FOLDER.with(|hook| *hook.borrow_mut() = None);
        }
    }
    Clear
}

/// Moves the folder `folder` aside and puts a junction to `target` in
/// its place.
pub(super) fn swap_for_junction(folder: &Path, target: &Path) {
    fs::rename(folder, folder.with_extension("aside")).unwrap();
    junction(folder, target);
}

/// Opens `path` so that nobody else can open it at all: a walk that
/// reaches it fails with a sharing violation ("in use"), which tells
/// that it went there.
pub(super) fn lock_exclusively(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new().read(true).share_mode(0).open(path).unwrap()
}

pub(super) fn secure_as_me(root: &Path) -> io::Result<Secured> {
    secure(root, &LAYOUT, &Principals::current_user())
}

pub(super) fn audit_as_me(root: &Path) -> Vec<Finding> {
    audit(root, &LAYOUT, &Principals::current_user()).unwrap()
}
