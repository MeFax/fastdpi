//! Small FFI helpers shared by the Windows implementations.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{FALSE, HANDLE, INVALID_HANDLE_VALUE, LocalFree, TRUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::System::Threading::CreateEventW;

/// NUL-terminated UTF-16 copy of `s`, for `PCWSTR` parameters.
pub(crate) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// The calling thread's last Win32 error code.
pub(crate) fn last_error() -> u32 {
    // Reading it through std keeps this module free of an extra unsafe call.
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// `io::Error` for a Win32 error code.
pub(crate) fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// Takes ownership of a handle returned by a Win32 call, treating NULL and
/// `INVALID_HANDLE_VALUE` as failure (reported through `GetLastError`).
///
/// # Safety
///
/// `handle` must be a freshly returned handle that nothing else closes.
pub(crate) unsafe fn owned_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is valid (checked above) and the caller hands over
    // sole ownership, so it is closed exactly once, by `OwnedHandle`.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Creates an unnamed event. Manual-reset events are required for
/// `OVERLAPPED::hEvent`, auto-reset ones would race with
/// `GetOverlappedResult`.
pub(crate) fn event(manual_reset: bool) -> io::Result<OwnedHandle> {
    let manual = if manual_reset { TRUE } else { FALSE };
    // SAFETY: no security attributes and no name; the returned handle is
    // owned by us alone.
    unsafe { owned_handle(CreateEventW(ptr::null(), manual, FALSE, ptr::null())) }
}

/// A self-relative security descriptor parsed from SDDL, freed with
/// `LocalFree`.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is immutable after creation and only ever read (by
// the kernel when it copies it into a new object), so sharing the pointer
// across threads is sound.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: see `Send`; there is no interior mutability.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call; on success
        // `descriptor` receives a LocalAlloc'd buffer that we now own.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// `SECURITY_ATTRIBUTES` pointing at this descriptor (not inheritable).
    /// Valid only while `self` is alive.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: FALSE,
        }
    }

    /// Owner SID (null when the SDDL has no `O:` part). Borrowed from `self`.
    pub(crate) fn owner(&self) -> io::Result<PSID> {
        let mut owner: PSID = ptr::null_mut();
        let mut defaulted = FALSE;
        // SAFETY: `self.0` is a valid descriptor; the out-pointers are valid.
        if unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owner)
    }

    /// DACL (null when the SDDL has no `D:` part). Borrowed from `self`.
    pub(crate) fn dacl(&self) -> io::Result<*const ACL> {
        let mut present = FALSE;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = FALSE;
        // SAFETY: `self.0` is a valid descriptor; the out-pointers are valid.
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(if present == 0 { ptr::null() } else { dacl })
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the buffer was allocated by
        // ConvertStringSecurityDescriptorToSecurityDescriptorW and is freed
        // exactly once.
        unsafe { LocalFree(self.0) };
    }
}
