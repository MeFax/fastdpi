//! Small helpers shared by the Windows implementations: wide strings, owned
//! kernel handles, events and SDDL security descriptors.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{ACL, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Threading::CreateEventW;

/// `os` as a NUL-terminated UTF-16 string. Fails with `InvalidInput` when
/// the string contains an interior NUL (it would silently truncate the
/// value seen by the API).
pub(crate) fn wide(os: &OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = Vec::with_capacity(os.len() + 1);
    out.extend(os.encode_wide());
    if out.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains an interior NUL character",
        ));
    }
    out.push(0);
    Ok(out)
}

/// [`wide`] for `&str`.
pub(crate) fn wide_str(s: &str) -> io::Result<Vec<u16>> {
    wide(OsStr::new(s))
}

/// The calling thread's last Win32 error code.
pub(crate) fn last_error() -> u32 {
    // SAFETY: GetLastError has no preconditions.
    unsafe { GetLastError() }
}

/// `io::Error` for a raw Win32 error code.
pub(crate) fn os_error(code: u32) -> io::Error {
    // Win32 error codes are DWORDs that `io::Error` stores as i32.
    io::Error::from_raw_os_error(code as i32)
}

/// Takes ownership of a handle returned by an API that reports failure with
/// either NULL or `INVALID_HANDLE_VALUE`. Returns `None` for those values.
///
/// # Safety
/// `handle` must be a valid, open handle owned by the caller (or one of the
/// two failure sentinels) and must not be closed elsewhere.
pub(crate) unsafe fn owned_handle(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        None
    } else {
        // SAFETY: guaranteed by the caller.
        Some(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

/// A new unnamed, manual-reset, initially non-signaled event.
pub(crate) fn manual_reset_event() -> io::Result<OwnedHandle> {
    // SAFETY: all pointer arguments may be NULL.
    let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    // SAFETY: CreateEventW returns a fresh handle we own, or NULL.
    unsafe { owned_handle(handle) }.ok_or_else(io::Error::last_os_error)
}

/// A self-relative security descriptor allocated by
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW`, freed with
/// `LocalFree` on drop.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is an immutable heap block after creation; the APIs
// we hand it to only read it, so sharing it across threads is sound.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: see above.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Parses an SDDL string (`D:(A;;GA;;;SY)...`).
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide_str(sddl)?;
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is NUL-terminated; `sd` is a valid out pointer; the
        // size out pointer may be NULL.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd))
    }

    /// Raw pointer for `SECURITY_ATTRIBUTES::lpSecurityDescriptor`.
    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// The descriptor's DACL (points into the descriptor's own memory).
    pub(crate) fn dacl(&self) -> io::Result<*const ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `self.0` is a valid descriptor; out pointers are valid.
        let ok =
            unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "security descriptor has no DACL",
            ));
        }
        Ok(dacl)
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // with LocalAlloc and owned exclusively by us.
        unsafe { LocalFree(self.0) };
    }
}
