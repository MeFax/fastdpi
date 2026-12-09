//! The WinDivert driver image the lockdown may find loaded from the tree.

use std::io;
use std::path::Path;

/// Access denied or a mapped section: what replacing an image the
/// system has mapped fails with. Not a sharing violation, which only
/// says that some program holds a handle.
pub(super) fn image_in_use(e: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_USER_MAPPED_FILE: i32 = 1224;
    matches!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED | ERROR_USER_MAPPED_FILE))
}

/// True when the WinDivert driver service is running (or stopping) from
/// the file at `path`.
pub(super) fn is_loaded_driver_image(path: &Path) -> bool {
    use crate::service::{self, ServiceState, WINDIVERT_SERVICE};
    let running = matches!(service::query(WINDIVERT_SERVICE), Ok(ServiceState::Running | ServiceState::StopPending));
    running && service::command_line(WINDIVERT_SERVICE).ok().flatten().is_some_and(|image| same_image(&image, path))
}

/// True when the WinDivert driver service is running (or stopping) from
/// a file below `dir`.
pub(super) fn loaded_driver_inside(dir: &Path) -> bool {
    use crate::service::{self, ServiceState, WINDIVERT_SERVICE};
    let running = matches!(service::query(WINDIVERT_SERVICE), Ok(ServiceState::Running | ServiceState::StopPending));
    running && service::command_line(WINDIVERT_SERVICE).ok().flatten().is_some_and(|image| image_inside(&image, dir))
}

/// A path (or a driver service's image path, `\??\C:\...`, maybe
/// quoted) lower-cased, without NT path prefixes.
fn normalize_image(p: &str) -> String {
    let p = p.trim().trim_matches('"').replace('/', "\\");
    let p = p.strip_prefix(r"\??\").or_else(|| p.strip_prefix(r"\\?\")).unwrap_or(&p);
    p.to_lowercase()
}

fn absolute_text(path: &Path) -> String {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned()
}

/// Compares a driver service's image path with a file path, ignoring
/// case and the NT path prefixes.
fn same_image(image: &str, path: &Path) -> bool {
    normalize_image(image) == normalize_image(&absolute_text(path))
}

/// True when the driver image path lies below the folder `dir`.
fn image_inside(image: &str, dir: &Path) -> bool {
    let dir = normalize_image(&absolute_text(dir));
    normalize_image(image).strip_prefix(dir.trim_end_matches('\\')).is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mapped_images_count_as_in_use() {
        for code in [5, 1224] {
            assert!(image_in_use(&io::Error::from_raw_os_error(code)), "{code}");
        }
        for code in [2, 32] {
            assert!(!image_in_use(&io::Error::from_raw_os_error(code)), "{code}");
        }
        assert!(!image_in_use(&io::Error::other("x")));
    }

    #[test]
    fn driver_image_paths_compare_without_nt_prefixes() {
        let path = Path::new(r"C:\ProgramData\fastdpi\driver\WinDivert64.sys");
        assert!(same_image(r"\??\C:\ProgramData\fastdpi\driver\WinDivert64.sys", path));
        assert!(same_image(r"\\?\c:\programdata\FASTDPI\driver\windivert64.sys", path));
        assert!(same_image(r#""C:\ProgramData\fastdpi\driver\WinDivert64.sys""#, path));
        assert!(!same_image(r"\??\C:\Users\x\WinDivert64.sys", path));
        let root = Path::new(r"C:\ProgramData\fastdpi");
        assert!(image_inside(r"\??\C:\ProgramData\fastdpi\driver\WinDivert64.sys", root));
        assert!(image_inside(r"\??\c:\programdata\FASTDPI\WinDivert64.sys", Path::new(r"C:\ProgramData\fastdpi\")));
        assert!(!image_inside(r"\??\C:\ProgramData\fastdpi-old\WinDivert64.sys", root));
        assert!(!image_inside(r"\??\C:\ProgramData\fastdpi", root));
        // A file in a temporary folder is never the running driver.
        assert!(!is_loaded_driver_image(&std::env::temp_dir().join("WinDivert64.sys")));
    }
}
