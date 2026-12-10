//! [`audit`](crate::datadir::audit): a walk of the tree that finds what the lockdown must change.

use super::handle::{FileId, entries, file_id, handle_info, is_dir, is_link, is_reparse, open_child, open_no_follow};
use super::quarantine::untrusted_folder;
use super::{Node, Principals, SHARE_ALL};
use crate::datadir::{Finding, Layout};
use crate::fsacl::{Role, Security, evaluate_with, untrusted_owner};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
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
    // Only the root is opened by its path (the folders above it are
    // administrators' own, or refused before), and not followed. Every
    // entry below is listed from its folder's handle and opened by name
    // inside it, never through a path: a folder that another account
    // renames, or swaps for a junction, while the walk is in it leads
    // nowhere else, least of all to another computer through
    // `\RPC Control`.
    let dir = match open_no_follow(&root, LOOK, SHARE_ALL) {
        Ok(dir) => dir,
        Err(e) => {
            survey.unknown(&root, format!("cannot be checked ({e})"));
            return Ok(survey);
        }
    };
    if !inspect(&dir, &root, Node::Root, who, &mut survey) {
        return Ok(survey);
    }
    let Some(listed) = list(&dir, &root, &mut survey) else { return Ok(survey) };
    for name in layout.dirs {
        if !listed.iter().any(|(_, entry)| entry.eq_ignore_ascii_case(name)) {
            survey.found(&root.join(name), "is missing".into());
        }
    }
    survey_listed(&dir, listed, Node::Root, layout, who, &mut survey);
    Ok(survey)
}

/// What the walk opens: enough to judge an entry, nothing that sharing
/// could refuse.
const LOOK: u32 = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// The entries of the folder open as `dir`, from that handle; `None`
/// (and noted) when it cannot be listed.
fn list(dir: &File, path: &Path, survey: &mut Survey) -> Option<Vec<(PathBuf, OsString)>> {
    match entries(dir, path) {
        Ok(listed) => Some(listed),
        // Gone since it was seen (a folder the engine replaces, say).
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            survey.unknown(path, format!("cannot be listed ({e})"));
            None
        }
    }
}

/// Surveys the entries `listed` of the folder open as `dir`, each opened
/// by its name inside that folder.
fn survey_listed(
    dir: &File,
    listed: Vec<(PathBuf, OsString)>,
    node: Node,
    layout: &Layout<'_>,
    who: &Principals,
    survey: &mut Survey,
) {
    for (path, name) in listed {
        let file = match open_child(dir, &name, LOOK, SHARE_ALL) {
            Ok(file) => file,
            // Listed, then gone (a file the engine replaces, say):
            // neither a problem nor a sign of another account.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                survey.unknown(&path, format!("cannot be checked ({e})"));
                continue;
            }
        };
        let is_dir = handle_info(&file).is_ok_and(|info| is_dir(&info) && !is_reparse(&info));
        let child = node.child(&name, is_dir, layout);
        if !(inspect(&file, &path, child, who, survey) && is_dir) {
            continue;
        }
        super::after_folder(&path);
        if let Some(listed) = list(&file, &path, survey) {
            survey_listed(&file, listed, child, layout, who, survey);
        }
    }
}

/// Records what is wrong with `path` itself, open as `file` (not
/// followed); true when it is a plain directory or file (worth
/// descending into, for a directory).
fn inspect(file: &File, path: &Path, node: Node, who: &Principals, survey: &mut Survey) -> bool {
    let (info, security) =
        match handle_info(file).and_then(|info| Ok((info, Security::of_handle(file.as_raw_handle())?))) {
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
        let what = if is_link(file).unwrap_or(false) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::{LAYOUT, TempDir, junction, swap_for_junction, when_opened};
    use std::fs;

    /// A folder swapped for a junction while the survey is in it is not
    /// followed: what is in it is listed from the folder held, and opened
    /// by name inside it, never through the path.
    #[test]
    fn surveys_never_pass_through_a_folder_swapped_for_a_link() {
        let home = TempDir::new("survey-swap");
        let root = home.0.join("fastdpi");
        let profiles = root.join("profiles");
        fs::create_dir_all(&profiles).unwrap();
        fs::write(profiles.join("mine.toml"), b"x").unwrap();
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(elsewhere.join("inside")).unwrap();
        // What the survey reports if it gets there.
        junction(&elsewhere.join("trap"), &elsewhere.join("inside"));
        let _swap = when_opened(&profiles, {
            let (profiles, elsewhere) = (profiles.clone(), elsewhere.clone());
            move || swap_for_junction(&profiles, &elsewhere)
        });
        let found = survey(&root, &LAYOUT, &Principals::current_user()).unwrap().findings;
        assert!(!found.iter().any(|f| f.path.ends_with("trap")), "went through the junction: {found:?}");
        fs::remove_dir(&profiles).unwrap();
        fs::remove_dir(elsewhere.join("trap")).unwrap();
    }
}
