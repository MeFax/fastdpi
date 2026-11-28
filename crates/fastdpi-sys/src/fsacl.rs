//! Access control for fastdpi's data directory.
//!
//! The daemon runs elevated and executes Lua plugins and reads profiles from
//! `%ProgramData%\fastdpi`. Standard users must not be able to plant files
//! there, so the root gets a protected DACL: SYSTEM and Administrators full
//! control, Users read & execute, inherited by children
//! (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`).

use std::io;
use std::path::Path;

/// Applies the protected DACL to `dir` (must exist). Requires elevation;
/// no-op returning Ok on non-Windows.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    let _ = dir;
    todo!("fastdpi-sys: fsacl::secure_dir")
}

/// True when the current user can create files in `dir` (probe by creating
/// and deleting a temp file).
pub fn can_write(dir: &Path) -> bool {
    let probe = dir.join(format!(".fastdpi-write-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}
