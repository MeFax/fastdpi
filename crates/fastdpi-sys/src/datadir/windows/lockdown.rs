//! [`secure`](crate::datadir::secure): the lockdown of a whole tree, repaired in place or rebuilt.

use super::handle::{check_root_path, open_no_follow, set_security, with_path};
use super::planted::move_aside;
use super::rebuild::rebuild;
use super::repair::repair;
use super::survey::survey;
use super::{ATTEMPTS, Node, Principals, SHARE_ALL};
use crate::datadir::{Layout, Secured};
use crate::win::{SecurityDescriptor, enable_privileges, wide};
use std::fs;
use std::io;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Security::{SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};

pub(in crate::datadir) fn secure(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Secured> {
    let root = std::path::absolute(root)?;
    check_root_path(&root)?;
    // Owner changes, and access to whatever another account locked us
    // out of (so the audit sees everything too); skipped silently when
    // the token lacks them (tests).
    let _privileges = enable_privileges(&[SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME])?;
    // A file or link another account put where the root belongs would
    // stop every start: it goes aside, and a new root takes its place.
    let moved_aside = move_aside(&root, who)?;
    let created = create_root(&root, who)?;
    let mut report = Secured { changed: created || moved_aside.is_some(), moved_aside, ..Secured::default() };
    let mut survey = survey(&root, layout, who)?;
    if survey.findings.is_empty() {
        return Ok(report);
    }
    for finding in &survey.findings {
        tracing::debug!("data directory: {finding}");
    }
    report.changed = true;
    for _ in 0..ATTEMPTS {
        if survey.compromised {
            rebuild(&root, layout, who, &survey.untrusted_dirs, &mut report)?;
        } else {
            repair(&root, layout, who, &mut report, true)?;
        }
        survey = self::survey(&root, layout, who)?;
        if survey.findings.is_empty() {
            return Ok(report);
        }
    }
    let findings = &survey.findings;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("cannot secure {}: {} (and {} more)", root.display(), findings[0], findings.len() - 1),
    ))
}

/// Creates `root` with its final descriptor when nothing is there yet
/// (true), so that it never exists with permissions inherited from its
/// parent (`%ProgramData%` lets every user add to what is created in it).
fn create_root(root: &Path, who: &Principals) -> io::Result<bool> {
    match fs::symlink_metadata(root) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(with_path(root, "cannot inspect", e)),
    }
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent).map_err(|e| with_path(parent, "cannot create", e))?;
    }
    match create_dir_with(root, Node::Root, who) {
        Ok(()) => Ok(true),
        // Someone else was quicker: judged like any existing root.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(with_path(root, "cannot create", e)),
    }
}

/// Creates the directory `path` with the descriptor of `node`: given at
/// creation for the protected nodes, inherited from the (already
/// secure) parent for the others, then written exactly.
pub(super) fn create_dir_with(path: &Path, node: Node, who: &Principals) -> io::Result<()> {
    let descriptor = SecurityDescriptor::from_sddl(&node.sddl(who))?;
    let attributes = descriptor.attributes();
    let given = if node.protected() { &raw const attributes } else { ptr::null() };
    let name = wide(path);
    // SAFETY: `name` is NUL-terminated; `given` is null or points at
    // attributes whose descriptor outlives the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), given) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let dir = open_no_follow(path, access, SHARE_ALL)?;
    set_security(&dir, node, who)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::DataRoot;
    use crate::datadir::windows::testutil::{TempDir, audit_as_me, junction, private_dacl, secure_as_me, set_dacl};
    use crate::fsacl::{Role, Security, evaluate_with};
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    #[test]
    fn a_junction_root_is_refused_not_followed() {
        let home = TempDir::new("junction-root");
        let target = home.0.join("target");
        fs::create_dir_all(&target).unwrap();
        let root = home.0.join("fastdpi");
        junction(&root, &target);
        let err = secure_as_me(&root).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        assert!(fs::read_dir(&target).unwrap().next().is_none(), "nothing was created in the target");
        let err = DataRoot::open(&root, &[], false).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");

        // Nor may the path to the root go through a link.
        fs::create_dir_all(target.join("inner")).unwrap();
        let err = DataRoot::open(&root.join("inner"), &[], false).unwrap_err();
        assert!(err.to_string().contains("reached through the link"), "{err}");
    }

    #[test]
    fn private_directories_shut_out_other_accounts() {
        let home = TempDir::new("private");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("state")).unwrap();
        fs::write(root.join("state").join("learned.json"), b"{}").unwrap();
        fs::write(root.join("config.toml"), b"log-to-file = true\n").unwrap();
        secure_as_me(&root).unwrap();
        let me = Principals::current_user();
        let users_may_read = |path: &Path| {
            let file = File::open(path).unwrap();
            let security = Security::of_handle(file.as_raw_handle()).unwrap();
            // Only the account running the tests is trusted besides the
            // administrators, so any finding names another account.
            evaluate_with(security.owner, security.dacl, Role::File, me.rules(true, false)).unwrap().is_some()
        };
        assert!(!users_may_read(&root.join("state").join("learned.json")));
        assert!(users_may_read(&root.join("config.toml")), "the public part stays readable");
        // A file created later in a private folder inherits its privacy.
        fs::write(root.join("logs").join("fastdpi.log"), b"discord.com").unwrap();
        assert!(!users_may_read(&root.join("logs").join("fastdpi.log")));
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn a_missing_root_is_created_locked_down() {
        let home = TempDir::new("create");
        // What is created in the parent lets everyone in, as anything a
        // standard user may add to in %ProgramData% would.
        set_dacl(&home.0, &private_dacl("(A;OICI;FA;;;WD)"));
        let root = home.0.join("fastdpi");
        let report = secure_as_me(&root).unwrap();
        assert!(report.changed && !report.rebuilt, "{report:?}");
        assert!(root.join("state").is_dir() && root.join("profiles").is_dir());
        assert_eq!(audit_as_me(&root), []);
        assert_eq!(home.names(), ["fastdpi"]);
    }
}
