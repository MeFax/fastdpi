//! Files a rebuild does not carry over, kept for review in a folder only administrators may open.

use super::handle::{entries, with_path};
use super::lockdown::create_dir_with;
use super::rebuild::copy_file;
use super::{Node, Principals};
use crate::datadir::{Quarantined, quarantine_name};
use crate::fsacl::{Role, Security, evaluate_with};
use std::fs::{self, File};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

/// `quarantine-YYYYMMDD-HHMMSS` for now, in local time when it is known.
pub(super) fn quarantine_name_now() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let local = i64::try_from(now).unwrap_or(0) + crate::localtime::utc_offset_secs().unwrap_or(0);
    quarantine_name(local)
}

/// Where a rebuild puts the files it does not carry over: the folder
/// `quarantine-<date>-<time>` of the new tree (private, see
/// [`Layout::is_private`]), created with the first of them, each file
/// below it at its old place relative to the root.
pub(super) struct Quarantine {
    /// The old root (the paths reported are where things are once the
    /// new tree has its name).
    pub(super) root: PathBuf,
    /// The folder in the new tree.
    dir: PathBuf,
    pub(super) name: String,
    created: bool,
    pub(super) items: Vec<Quarantined>,
}

impl Quarantine {
    /// The quarantine of a rebuild of `root`, open as `root_file`, into
    /// `fresh`.
    pub(super) fn new(root: &Path, root_file: &File, fresh: &Path) -> Quarantine {
        let base = quarantine_name_now();
        // A name the old tree does not use (it is copied next to it), as
        // its handle lists it: the root's path is not looked through.
        let taken: Vec<_> = entries(root_file, root).unwrap_or_default().into_iter().map(|(_, name)| name).collect();
        let name = (1..)
            .map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") })
            .find(|name| !taken.iter().any(|taken| taken.eq_ignore_ascii_case(name)))
            .unwrap_or(base);
        Quarantine { root: root.to_path_buf(), dir: fresh.join(&name), name, created: false, items: Vec::new() }
    }

    /// Copies what is left to read of `src`, the file `relative` (to the
    /// root) found at `path`, into the quarantine folder.
    pub(super) fn put(
        &mut self,
        src: File,
        path: &Path,
        relative: &Path,
        reason: String,
        who: &Principals,
    ) -> io::Result<()> {
        if !self.created {
            match create_dir_with(&self.dir, Node::PrivateTop, who) {
                // Copied from the old tree, which used the name meanwhile:
                // a folder of the new tree, like any other, so nobody but
                // administrators made it.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                result => result.map_err(|e| with_path(&self.dir, "cannot create", e))?,
            }
            self.created = true;
        }
        let mut target = self.dir.clone();
        if let Some(folders) = relative.parent() {
            for folder in folders {
                target.push(folder);
                if fs::symlink_metadata(&target).is_err() {
                    create_dir_with(&target, Node::Dir { private: true }, who)
                        .map_err(|e| with_path(&target, "cannot create", e))?;
                }
            }
        }
        target.push(relative.file_name().unwrap_or_default());
        copy_file(src, &target, Node::File { private: true }, who)
            .map_err(|e| with_path(path, "cannot copy into the quarantine", e))?;
        let moved_to = self.root.join(&self.name).join(relative);
        tracing::warn!(
            "left {} out of the rebuilt data directory ({reason}); it is in {}",
            path.display(),
            moved_to.display()
        );
        self.items.push(Quarantined { path: path.to_path_buf(), moved_to, reason });
        Ok(())
    }
}

/// Why what the file behind `file` holds may not be trusted: an account
/// other than SYSTEM, Administrators and TrustedInstaller owns it or
/// could change its data or its permissions (or that cannot be told).
pub(super) fn untrusted_contents(file: &File, who: &Principals) -> Option<String> {
    let security = match Security::of_handle(file.as_raw_handle()) {
        Ok(security) => security,
        Err(e) => return Some(format!("its permissions cannot be read ({e})")),
    };
    match evaluate_with(security.owner, security.dacl, Role::Contents, who.rules(false, false)) {
        Ok(None) => None,
        Ok(Some((sid, account, what))) => Some(format!("{} {what} it", account.unwrap_or(sid))),
        Err(e) => Some(format!("its permissions cannot be checked ({e})")),
    }
}

/// Why nothing found in the folder `path`, or below it, may be trusted,
/// whatever its own owner and permissions say: an account other than
/// SYSTEM, Administrators and TrustedInstaller owns the folder (whose owner
/// and DACL `security` holds) or could change it (or that cannot be told).
/// Such an account could have put anything there, files that
/// Administrators own included (an elevated tool leaves those in the
/// user's %TEMP%, where the user may still change them, rename them away
/// and then drop their own access).
pub(super) fn untrusted_folder(security: &Security, path: &Path, who: &Principals) -> Option<String> {
    match evaluate_with(security.owner, security.dacl, Role::Dir, who.rules(false, false)) {
        Ok(None) => None,
        Ok(Some((sid, account, what))) => {
            Some(format!("{} {what} {}, a folder it was in", account.unwrap_or(sid), path.display()))
        }
        Err(e) => Some(format!("the permissions of {}, a folder it was in, cannot be checked ({e})", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::SHARE_ALL;
    use crate::datadir::windows::handle::open_no_follow;
    use crate::datadir::windows::testutil::{
        TempDir, audit_as_me, compromised, expose, private_dacl, secure_as_me, set_dacl,
    };
    use crate::datadir::{Secured, is_quarantine};
    use crate::win::{SecurityDescriptor, enable_privileges};
    use std::ffi::OsStr;
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, SE_RESTORE_NAME, SetKernelObjectSecurity};
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_OWNER};

    /// Who may read `path` besides SYSTEM, the administrators and the
    /// account running the tests, if anyone.
    fn others_may_read(path: &Path, role: Role) -> bool {
        let file = open_no_follow(path, READ_CONTROL, SHARE_ALL).unwrap();
        let security = Security::of_handle(file.as_raw_handle()).unwrap();
        let me = Principals::current_user();
        evaluate_with(security.owner, security.dacl, role, me.rules(true, false)).unwrap().is_some()
    }

    /// The quarantine folders at the top of `root`.
    fn quarantines(root: &Path) -> Vec<PathBuf> {
        fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| is_quarantine(p.file_name().unwrap()))
            .collect()
    }

    #[test]
    fn files_others_could_change_are_quarantined_not_carried_over() {
        // A profile other accounts could write (as one a standard user
        // created would be): its contents are theirs, so the rebuilt
        // tree does not adopt it, wherever the folders came from.
        let home = TempDir::new("quarantine");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("lists")).unwrap();
        fs::create_dir_all(root.join("profiles")).unwrap();
        let mine = root.join("lists").join("mine.txt");
        fs::write(&mine, b"example.com\n").unwrap();
        let planted = root.join("profiles").join("default.toml");
        fs::write(&planted, b"[dns]\nmode = \"redirect\"\n").unwrap();
        set_dacl(&planted, &private_dacl("(A;;FA;;;WD)"));
        // Only the file: no folder could have been changed, yet the
        // tree is rebuilt, not repaired in place with those contents.
        assert!(compromised(&root));

        let report = secure_as_me(&root).unwrap();
        assert!(report.changed && report.rebuilt, "{report:?}");
        let quarantine = report.quarantine.clone().expect("a quarantine folder");
        assert_eq!(quarantines(&root), std::slice::from_ref(&quarantine));
        assert_eq!(report.quarantined.len(), 1, "{report:?}");
        let item = &report.quarantined[0];
        assert_eq!(item.path, planted);
        assert_eq!(item.moved_to, quarantine.join("profiles").join("default.toml"));
        assert!(item.reason.contains("Everyone"), "{}", item.reason);
        assert!(!planted.exists(), "not adopted");
        assert_eq!(fs::read(&item.moved_to).unwrap(), b"[dns]\nmode = \"redirect\"\n", "kept for review");
        assert_eq!(fs::read(&mine).unwrap(), b"example.com\n", "trusted files are carried over");
        // Only administrators may even read the quarantine.
        assert!(!others_may_read(&quarantine, Role::Dir));
        assert!(!others_may_read(&item.moved_to, Role::File));
        assert!(others_may_read(&mine, Role::File), "the public part stays readable");
        assert_eq!(audit_as_me(&root), [], "secure afterwards");
        assert_eq!(secure_as_me(&root).unwrap(), Secured::default(), "nothing more to do");
        assert_eq!(home.names(), ["fastdpi"]);
    }

    #[test]
    fn files_in_folders_others_could_change_are_quarantined_whoever_owns_them() {
        // An unelevated program of an administrator's account can take a
        // file that Administrators own but it may change (elevated tools
        // leave such files in %TEMP%), write it, rename it into a folder
        // it made in the data directory, and drop its own access: the file
        // then looks like an administrator's. Where it sat gives it away.
        let home = TempDir::new("quarantine-folder");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles").join("deep")).unwrap();
        fs::create_dir_all(root.join("lists")).unwrap();
        let mine = root.join("lists").join("mine.txt");
        fs::write(&mine, b"example.com\n").unwrap();
        let planted = root.join("profiles").join("default.toml");
        fs::write(&planted, b"[dns]\nupstream = \"203.0.113.1\"\n").unwrap();
        let deeper = root.join("profiles").join("deep").join("universal.toml");
        fs::write(&deeper, b"planted").unwrap();
        // The folder lets everyone change it; the files in it are as
        // trusted as `mine.txt` themselves.
        expose(&root.join("profiles"));
        let me = Principals::current_user();
        for file in [&planted, &deeper] {
            let file = File::open(file).unwrap();
            assert_eq!(untrusted_contents(&file, &me), None, "the files themselves look trusted");
        }
        assert!(compromised(&root));

        let report = secure_as_me(&root).unwrap();
        assert!(report.rebuilt, "{report:?}");
        let mut moved: Vec<_> = report.quarantined.iter().map(|q| (q.path.clone(), q.reason.clone())).collect();
        moved.sort();
        assert_eq!(moved.iter().map(|(p, _)| p).collect::<Vec<_>>(), [&deeper, &planted], "{report:?}");
        for (_, reason) in &moved {
            assert!(reason.contains("Everyone") && reason.contains("profiles"), "{reason}");
        }
        assert!(!planted.exists() && !deeper.exists(), "not adopted");
        assert!(root.join("profiles").join("deep").is_dir(), "folders are made anew");
        let quarantine = report.quarantine.unwrap();
        let copy = fs::read(quarantine.join("profiles").join("default.toml")).unwrap();
        assert_eq!(copy, b"[dns]\nupstream = \"203.0.113.1\"\n");
        assert_eq!(fs::read(&mine).unwrap(), b"example.com\n", "files of trusted folders are carried over");
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn administrators_files_in_a_folder_a_user_owns_are_quarantined() {
        // The scenario as it happens: a folder a standard user made, and in
        // it a file that Administrators own and only they and SYSTEM may
        // change. Judged as the elevated engine judges it.
        if !crate::admin::is_elevated() {
            eprintln!("skipped: needs elevation");
            return;
        }
        let home = TempDir::new("quarantine-user-folder");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles")).unwrap();
        let planted = root.join("profiles").join("default.toml");
        fs::write(&planted, b"planted").unwrap();
        set_dacl(&planted, "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
        crate::datadir::windows::testutil::give_to(&root.join("profiles"), "BU");
        let admins = Principals::administrators();
        assert_eq!(untrusted_contents(&File::open(&planted).unwrap(), &admins), None);

        let report =
            crate::datadir::windows::lockdown::secure(&root, &crate::datadir::windows::testutil::LAYOUT, &admins)
                .unwrap();
        assert!(report.rebuilt);
        assert_eq!(report.quarantined.iter().map(|q| &q.path).collect::<Vec<_>>(), [&planted], "{report:?}");
        // The reason names the first untrusted folder on the way: here the
        // temporary root (the test account's) or `profiles` (Users').
        assert!(report.quarantined[0].reason.ends_with("a folder it was in"), "{}", report.quarantined[0].reason);
        assert!(!planted.exists());
    }

    #[test]
    fn planted_files_other_accounts_own_are_quarantined() {
        // Making another account the owner takes the restore privilege.
        if !crate::admin::is_elevated() {
            eprintln!("skipped: needs elevation");
            return;
        }
        let home = TempDir::new("quarantine-owner");
        let root = home.0.join("fastdpi");
        fs::create_dir_all(root.join("profiles").join("deep")).unwrap();
        let planted = root.join("profiles").join("deep").join("universal.toml");
        fs::write(&planted, b"planted").unwrap();
        let config = root.join("config.toml");
        fs::write(&config, b"default-profile = \"universal\"\n").unwrap();
        {
            let _privileges = enable_privileges(&[SE_RESTORE_NAME]).unwrap();
            for path in [&planted, &config] {
                let file = open_no_follow(path, READ_CONTROL | WRITE_OWNER, SHARE_ALL).unwrap();
                let descriptor = SecurityDescriptor::from_sddl("O:BU").unwrap();
                // SAFETY: valid handle opened with WRITE_OWNER; the
                // descriptor outlives the call.
                let ok = unsafe {
                    SetKernelObjectSecurity(file.as_raw_handle(), OWNER_SECURITY_INFORMATION, descriptor.as_ptr())
                };
                assert_ne!(ok, 0, "{}", io::Error::last_os_error());
            }
        }
        assert!(compromised(&root));
        let report = secure_as_me(&root).unwrap();
        assert!(report.rebuilt);
        let mut moved: Vec<&Path> = report.quarantined.iter().map(|q| q.path.as_path()).collect();
        moved.sort();
        assert_eq!(moved, [config.as_path(), planted.as_path()]);
        assert!(report.quarantined.iter().all(|q| q.reason.contains("owns it")), "{report:?}");
        assert!(!planted.exists() && !config.exists());
        let quarantine = report.quarantine.unwrap();
        assert_eq!(fs::read(quarantine.join("profiles").join("deep").join("universal.toml")).unwrap(), b"planted");
        assert!(root.join("profiles").join("deep").is_dir(), "folders are made anew");
        assert_eq!(audit_as_me(&root), []);
    }

    #[test]
    fn quarantine_folders_are_named_by_the_time() {
        assert_eq!(quarantine_name(0), "quarantine-19700101-000000");
        assert_eq!(quarantine_name(1_796_860_798), "quarantine-20261209-235958");
        assert_eq!(quarantine_name(1_709_168_523), "quarantine-20240229-010203");
        assert!(is_quarantine(OsStr::new("Quarantine-20261209-235958")));
        assert!(!is_quarantine(OsStr::new("quarantine-")));
        assert!(!is_quarantine(OsStr::new("profiles")));
    }
}
