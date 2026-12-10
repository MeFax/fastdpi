//! The Windows side of the data directory: the lockdown, the audit and
//! the checked file access that [`super`] describes.

use crate::datadir::Layout;
use crate::fsacl::{Role, Rules};
use std::ffi::OsStr;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

mod driver;
mod handle;
mod lockdown;
mod outside;
mod planted;
mod quarantine;
mod read;
mod rebuild;
mod repair;
mod survey;
#[cfg(test)]
mod testutil;
pub(crate) mod walk;
mod write;

pub(super) use lockdown::secure;
pub(super) use outside::{open_local, open_outside, read_local, read_outside, why_not_local};
pub(super) use read::{check, open_root, read, read_owned};
pub(super) use survey::audit;
pub(super) use walk::{list_dir, real_path};
pub(super) use write::{create, list, remove, rename, write, write_restricted};

/// Open the object a path names, never what it may point to; directories
/// too.
pub(super) const NO_FOLLOW: u32 = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
pub(super) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Rounds of lockdown before giving up on a tree someone keeps changing.
pub(super) const ATTEMPTS: usize = 3;
/// How often, and how far apart, renaming a tree is retried while
/// something in it is open.
pub(super) const IN_USE_RETRIES: usize = 10;
pub(super) const IN_USE_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

/// What tests run where [`after_folder`] is called.
#[cfg(test)]
pub(super) type FolderHook = Box<dyn FnMut(&std::path::Path)>;

#[cfg(test)]
thread_local! {
    /// See [`after_folder`].
    pub(super) static AFTER_FOLDER: std::cell::RefCell<Option<FolderHook>> = const { std::cell::RefCell::new(None) };
}

/// Called by the checked walks right after they open a folder on the
/// way, with the path it was opened as: tests swap folders there
/// ([`testutil::when_opened`]). Nothing otherwise.
pub(super) fn after_folder(_path: &std::path::Path) {
    #[cfg(test)]
    AFTER_FOLDER.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(_path)
        }
    });
}

/// Who [`secure`] makes the owner, and who besides the administrators
/// counts as trusted (tests running without elevation).
pub(super) struct Principals {
    owner: String,
    also_trusted: Option<String>,
}

impl Principals {
    pub(super) fn administrators() -> Self {
        Self { owner: "BA".into(), also_trusted: None }
    }

    /// The account running the tests owns and may do everything.
    #[cfg(test)]
    pub(super) fn current_user() -> Self {
        let sid = crate::admin::current_user_sid().expect("the current account");
        Self { owner: sid.clone(), also_trusted: Some(sid) }
    }

    fn rules(&self, private: bool, inheritable: bool) -> Rules<'_> {
        Rules { private, inheritable, also_trusted: self.also_trusted.as_deref() }
    }
}

/// Where an entry sits in the tree, which decides its descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Node {
    Root,
    /// A private subdirectory of the root.
    PrivateTop,
    Dir {
        private: bool,
    },
    File {
        private: bool,
    },
}

impl Node {
    /// The node of an entry called `name` in a directory of this node.
    fn child(self, name: &OsStr, is_dir: bool, layout: &Layout<'_>) -> Node {
        let private = match self {
            Node::Root if is_dir && layout.is_private(name) => return Node::PrivateTop,
            Node::Root => false,
            Node::PrivateTop => true,
            Node::Dir { private } | Node::File { private } => private,
        };
        if is_dir { Node::Dir { private } } else { Node::File { private } }
    }

    fn private(self) -> bool {
        match self {
            Node::Root => false,
            Node::PrivateTop => true,
            Node::Dir { private } | Node::File { private } => private,
        }
    }

    fn role(self) -> Role {
        if matches!(self, Node::File { .. }) { Role::File } else { Role::Dir }
    }

    /// Owner and DACL: protected at the root and the private
    /// subdirectories, below them exactly what inheritance from those
    /// yields (`ID` entries), so the tree reads as a normal one.
    fn sddl(self, who: &Principals) -> String {
        let owner = &who.owner;
        let entries = |flags: &str, users: bool| {
            let mut dacl = format!("(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");
            if let Some(sid) = &who.also_trusted {
                dacl.push_str(&format!("(A;{flags};FA;;;{sid})"));
            }
            if users {
                dacl.push_str(&format!("(A;{flags};0x1200a9;;;BU)"));
            }
            dacl
        };
        match self {
            Node::Root => format!("O:{owner}D:PAI{}", entries("OICI", true)),
            Node::PrivateTop => format!("O:{owner}D:PAI{}", entries("OICI", false)),
            Node::Dir { private } => format!("O:{owner}D:AI{}", entries("OICIID", !private)),
            Node::File { private } => format!("O:{owner}D:AI{}", entries("ID", !private)),
        }
    }

    fn protected(self) -> bool {
        matches!(self, Node::Root | Node::PrivateTop)
    }

    /// The same place in the tree for administrators only: what a
    /// rebuilt tree has until it is in place.
    fn staged(self) -> Node {
        match self {
            Node::Root | Node::PrivateTop => Node::PrivateTop,
            Node::Dir { .. } => Node::Dir { private: true },
            Node::File { .. } => Node::File { private: true },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::testutil::LAYOUT;
    use crate::win::SecurityDescriptor;

    #[test]
    fn descriptors_parse_for_every_node() {
        let nodes = [
            Node::Root,
            Node::PrivateTop,
            Node::Dir { private: false },
            Node::Dir { private: true },
            Node::File { private: false },
            Node::File { private: true },
        ];
        for node in nodes {
            SecurityDescriptor::from_sddl(&node.sddl(&Principals::administrators())).unwrap();
            let sddl = node.sddl(&Principals::current_user());
            SecurityDescriptor::from_sddl(&sddl).unwrap();
            assert_eq!(sddl.contains(";BU)"), !node.private(), "{sddl}");
        }
    }

    #[test]
    fn nodes_follow_the_layout() {
        let child = |parent: Node, name: &str, dir: bool| parent.child(OsStr::new(name), dir, &LAYOUT);
        assert_eq!(child(Node::Root, "State", true), Node::PrivateTop);
        assert_eq!(child(Node::Root, "state", false), Node::File { private: false });
        assert_eq!(child(Node::Root, "profiles", true), Node::Dir { private: false });
        assert_eq!(child(Node::PrivateTop, "learned.json", false), Node::File { private: true });
        assert_eq!(child(Node::Dir { private: true }, "x", true), Node::Dir { private: true });
        assert_eq!(child(Node::Root, "Quarantine-20261209-120000", true), Node::PrivateTop);
        assert_eq!(child(Node::Root, "quarantine-", true), Node::Dir { private: false });
    }
}
