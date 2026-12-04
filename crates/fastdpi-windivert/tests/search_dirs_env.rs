//! `$FASTDPI_WINDIVERT_DIR` handling. Kept as the only test in this binary
//! because it mutates the process environment.

use fastdpi_windivert::{WinDivert, driver};
use std::path::{Path, PathBuf};

#[test]
fn env_dir_is_searched_first_and_used_by_locate() {
    let env_dir =
        std::env::temp_dir().join(format!("fastdpi-windivert-env-{}", std::process::id()));
    std::fs::create_dir_all(&env_dir).unwrap();
    // SAFETY: this is the only test in this test binary, so no other thread
    // reads or writes the environment concurrently.
    unsafe { std::env::set_var("FASTDPI_WINDIVERT_DIR", &env_dir) };

    let extra = Path::new("C:/fastdpi/extra");
    let dirs = WinDivert::search_dirs(Some(extra));
    assert_eq!(dirs.first(), Some(&env_dir));
    assert_eq!(dirs.last().map(PathBuf::as_path), Some(extra));
    let exe_dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    assert_eq!(&dirs[1..3], &[exe_dir.clone(), exe_dir.join("driver")]);

    // Not a candidate until both files exist.
    assert_ne!(driver::locate(None).as_ref(), Some(&env_dir));
    std::fs::write(env_dir.join(driver::DLL_NAME), b"MZ").unwrap();
    assert_ne!(driver::locate(None).as_ref(), Some(&env_dir));
    std::fs::write(env_dir.join(driver::SYS_NAME), b"MZ").unwrap();
    assert_eq!(driver::locate(None).as_ref(), Some(&env_dir));

    // Empty value is ignored.
    // SAFETY: as above.
    unsafe { std::env::set_var("FASTDPI_WINDIVERT_DIR", "") };
    assert_eq!(WinDivert::search_dirs(None).first(), Some(&exe_dir));

    // SAFETY: as above.
    unsafe { std::env::remove_var("FASTDPI_WINDIVERT_DIR") };
    let _ = std::fs::remove_dir_all(&env_dir);
}
