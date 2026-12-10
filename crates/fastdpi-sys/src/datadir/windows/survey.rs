//! [`audit`](crate::datadir::audit): a walk of the tree that finds what the lockdown must change.

use super::handle::{FileId, file_id, handle_info, is_dir, is_link, is_reparse, open_no_follow};
use super::quarantine::untrusted_folder;
use super::{Node, Principals, SHARE_ALL};
use crate::datadir::{Finding, Layout};
use crate::fsacl::{Role, Security, evaluate_with, untrusted_owner};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE};

pub(in crate::datadir) fn audit(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Vec<Finding>> {
    Ok(survey(root, layout, who)?.findings)
}

/// What a walk of the tree found.
#[derive(Debug, Default)]
pub(super) struct Survey {
    pub(super) findings: Vec<Finding>,
    /// Another account owns something in the tree, or may change a
    /// folder of it (or the walk could not tell): it may hold handles
    /// to folders opened back then, which no change of permissions
    /// revokes, so the tree is rebuilt rather than repaired in place.
    pub(super) compromised: bool,
    /// The folders (by file ID) that another account owned or could
    /// change when the walk saw them, with why: a rebuild carries nothing
    /// found in or below one over ([`untrusted_folder`]), even should the
    /// folder look trusted by the time it is copied.
    pub(super) untrusted_dirs: HashMap<FileId, String>,
}

impl Survey {
    fn found(&mut self, path: &Path, problem: String) {
        self.findings.push(Finding { path: path.to_path_buf(), problem });
    }

    /// A finding that also says the tree cannot be repaired in place.
    fn unknown(&mut self, path: &Path, problem: String) {
        self.found(path, problem);
        self.compromised = true;
    }
}

pub(super) fn survey(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Survey> {
    let root = std::path::absolute(root)?;
    let mut survey = Survey::default();
    if inspect(&root, Node::Root, who, &mut survey) {
        for dir in layout.dirs {
            let path = root.join(dir);
            if fs::symlink_metadata(&path).is_err() {
                survey.found(&path, "is missing".into());
            }
        }
        survey_entries(&root, Node::Root, layout, who, &mut survey);
    }
    Ok(survey)
}

fn survey_entries(dir: &Path, node: Node, layout: &Layout<'_>, who: &Principals, survey: &mut Survey) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // Gone since it was seen (a file the engine replaces, say).
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => return survey.unknown(dir, format!("cannot be listed ({e})")),
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return survey.unknown(dir, "cannot be listed".into());
        };
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let child = node.child(&entry.file_name(), is_dir, layout);
        if inspect(&path, child, who, survey) && is_dir {
            survey_entries(&path, child, layout, who, survey);
        }
    }
}

/// Records what is wrong with `path` itself; true when it is a plain
/// directory or file (worth descending into, for a directory).
fn inspect(path: &Path, node: Node, who: &Principals, survey: &mut Survey) -> bool {
    let file = match open_no_follow(path, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL) {
        Ok(file) => file,
        // Listed, then gone (a file the engine replaces, say): neither
        // a problem nor a sign of another account.
        Err(e) if e.kind() == io::ErrorKind::NotFound && node != Node::Root => return false,
        Err(e) => {
            survey.unknown(path, format!("cannot be checked ({e})"));
            return false;
        }
    };
    let (info, security) =
        match handle_info(&file).and_then(|info| Ok((info, Security::of_handle(file.as_raw_handle())?))) {
            Ok(both) => both,
            Err(e) => {
                survey.unknown(path, format!("cannot be checked ({e})"));
                return false;
            }
        };
    let is_dir = is_dir(&info);
    // Signs of handles that the lockdown cannot take back: an owner
    // that is not trusted (it could create the entry, or change its
    // permissions), or a folder that lets others change it.
    match untrusted_owner(security.owner, who.also_trusted.as_deref()) {
        Ok(None) => {}
        Ok(Some(_)) => survey.compromised = true,
        Err(e) => {
            survey.unknown(path, format!("cannot be checked ({e})"));
            return false;
        }
    }
    if !is_reparse(&info) && is_dir {
        // Whatever is in a folder another account could change may be
        // that account's, whoever owns it now: a rebuild quarantines it.
        if let Some(reason) = untrusted_folder(&security, path, who) {
            survey.compromised = true;
            survey.untrusted_dirs.insert(file_id(&info), reason);
        }
    } else if !is_reparse(&info) {
        // What a file holds is no better than whoever could write it: a
        // rebuild quarantines such files instead of carrying them over.
        let changes = evaluate_with(security.owner, security.dacl, Role::Contents, who.rules(false, false));
        if !matches!(changes, Ok(None)) {
            survey.compromised = true;
        }
    }
    if is_reparse(&info) {
        let what = if is_link(&file).unwrap_or(false) {
            "is a junction or symbolic link"
        } else {
            "is a reparse point of another kind"
        };
        survey.found(path, what.into());
        return false;
    }
    if node == Node::Root && !is_dir {
        survey.found(path, "is not a directory".into());
        return false;
    }
    if !is_dir && info.nNumberOfLinks > 1 {
        survey.found(path, format!("has {} names (hard links)", info.nNumberOfLinks));
    }
    match evaluate_with(security.owner, security.dacl, node.role(), who.rules(node.private(), is_dir)) {
        Ok(None) => {}
        Ok(Some((sid, account, what))) => {
            survey.found(path, format!("is unsafe: {} {what} it", account.unwrap_or(sid)));
        }
        Err(e) => survey.unknown(path, format!("cannot be checked ({e})")),
    }
    true
}
