//! Small FFI helpers shared by the Windows implementations.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, FALSE, HANDLE, INVALID_HANDLE_VALUE, LUID,
    LocalFree, TRUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
    LUID_AND_ATTRIBUTES, LookupAccountSidW, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES, SID_NAME_USE, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::core::PCWSTR;

/// NUL-terminated UTF-16 copy of `s`, for `PCWSTR` parameters.
pub(crate) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Copies a NUL-terminated UTF-16 string.
///
/// # Safety
///
/// `ptr` must be non-null and point at a NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide_ptr(ptr: *const u16) -> OsString {
    let mut len = 0;
    // SAFETY: the caller guarantees a terminating NUL, so every unit up to
    // and including it is readable.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the NUL were just read.
    OsString::from_wide(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// `S-1-5-32-544` form of a SID.
pub(crate) fn sid_string(sid: PSID) -> io::Result<String> {
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: callers pass a valid SID they keep alive for the call; on
    // success `raw` receives a LocalAlloc'd string that is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the API returned a NUL-terminated string.
    let text = unsafe { from_wide_ptr(raw) };
    // SAFETY: allocated by ConvertSidToStringSidW, freed exactly once.
    unsafe { LocalFree(raw.cast()) };
    Ok(text.to_string_lossy().into_owned())
}

/// `DOMAIN\name` of a SID, when it resolves (local accounts, well-known
/// SIDs and cached domain accounts).
pub(crate) fn account_name(sid: PSID) -> Option<String> {
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    loop {
        let mut name_len = name.len() as u32;
        let mut domain_len = domain.len() as u32;
        let mut kind: SID_NAME_USE = 0;
        // SAFETY: both buffers hold the number of units passed; `sid` is a
        // valid SID kept alive by the caller.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            )
        };
        if ok != 0 {
            let name = String::from_utf16_lossy(&name[..name_len as usize]);
            let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
            return Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") });
        }
        // On a short buffer the lengths are set to what is needed.
        if last_error() != ERROR_INSUFFICIENT_BUFFER || name_len as usize > 4096 || domain_len as usize > 4096 {
            return None;
        }
        name.resize((name_len as usize).max(name.len()), 0);
        domain.resize((domain_len as usize).max(domain.len()), 0);
    }
}

/// `DOMAIN\name` of the SID in string form (`S-1-5-21-…`), when it parses
/// and resolves.
pub(crate) fn account_name_of(sid: &str) -> Option<String> {
    let text = wide(sid);
    let mut raw: PSID = ptr::null_mut();
    // SAFETY: NUL-terminated string; on success `raw` receives a SID
    // allocated with LocalAlloc.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut raw) } == 0 {
        return None;
    }
    let name = account_name(raw);
    // SAFETY: allocated by ConvertStringSidToSidW, freed exactly once.
    unsafe { LocalFree(raw.cast()) };
    name
}

/// This process's token, opened for TOKEN_QUERY.
pub(crate) fn process_token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
    // closing; `token` receives a new handle on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded, so `token` is a valid handle that
    // only we hold.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// `(user SID, elevated)` of the process `pid`, when this process may open
/// it and its token for querying.
pub(crate) fn process_identity(pid: u32) -> io::Result<(String, bool)> {
    // SAFETY: plain call; a returned handle is taken over right away (NULL
    // on failure).
    let process = unsafe { owned_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid))? };
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is a valid process handle; `token` receives a new
    // handle on success.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded, so `token` is a valid handle that
    // only we hold.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    Ok((token_user_sid(&token)?, token_elevated(&token)?))
}

/// `(SID, account name)` of the owner of the object behind `handle`, which
/// must have been opened with READ_CONTROL.
pub(crate) fn handle_owner(handle: HANDLE) -> io::Result<(String, Option<String>)> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: valid handle and out-pointers; on success `descriptor` is a
    // LocalAlloc'd buffer that `owner` points into, freed below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(os_error(status));
    }
    let result = if owner.is_null() {
        Err(io::Error::other("the object has no owner"))
    } else {
        sid_string(owner).map(|sid| (sid, account_name(owner)))
    };
    // SAFETY: allocated by GetSecurityInfo, freed exactly once; `owner` is
    // not used afterwards.
    unsafe { LocalFree(descriptor) };
    result
}

/// The user SID of a token opened with TOKEN_QUERY.
pub(crate) fn token_user_sid(token: &OwnedHandle) -> io::Result<String> {
    let mut needed = 0u32;
    // SAFETY: a size query: no buffer, only the out-length is written.
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    // u64 units keep the TOKEN_USER (pointer first) aligned.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
    let len = (buffer.len() * size_of::<u64>()) as u32;
    // SAFETY: the buffer holds `len` bytes, at least `needed`.
    if unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buffer.as_mut_ptr().cast(), len, &mut needed) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID
    // points into the same buffer, which outlives the conversion.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

/// TokenElevation of a token opened with TOKEN_QUERY: true for elevated
/// administrators, SYSTEM and administrators without UAC filtering.
pub(crate) fn token_elevated(token: &OwnedHandle) -> io::Result<bool> {
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION of exactly the size passed.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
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

    /// The descriptor itself. Valid only while `self` is alive.
    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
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

/// Privileges enabled on this process's token for a while; their previous
/// state comes back on drop.
pub(crate) struct EnabledPrivileges {
    token: OwnedHandle,
    previous: Vec<TOKEN_PRIVILEGES>,
}

/// Enables those of `names` (`SE_BACKUP_NAME`, …) that this process's
/// token holds; the others are skipped silently, so a caller without them
/// simply works with its ordinary access.
pub(crate) fn enable_privileges(names: &[PCWSTR]) -> io::Result<EnabledPrivileges> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: pseudo-handle of this process; `token` receives a new handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded, so `token` is a valid handle that
    // only we hold.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut previous = Vec::new();
    for &name in names {
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        // SAFETY: `name` is a NUL-terminated privilege name constant.
        if unsafe { LookupPrivilegeValueW(ptr::null(), name, &mut luid) } == 0 {
            continue;
        }
        let enable = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        let mut before = TOKEN_PRIVILEGES {
            PrivilegeCount: 0,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: LUID { LowPart: 0, HighPart: 0 }, Attributes: 0 }],
        };
        let mut len = 0u32;
        // SAFETY: valid token handle; `enable` and `before` are single-entry
        // TOKEN_PRIVILEGES of the size passed.
        let ok = unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle(),
                FALSE,
                &enable,
                size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut before,
                &mut len,
            )
        };
        // Success with ERROR_NOT_ALL_ASSIGNED: the token does not hold it.
        if ok != 0 && last_error() != ERROR_NOT_ALL_ASSIGNED && before.PrivilegeCount > 0 {
            previous.push(before);
        }
    }
    Ok(EnabledPrivileges { token, previous })
}

impl Drop for EnabledPrivileges {
    fn drop(&mut self) {
        for before in self.previous.iter().rev() {
            // SAFETY: valid token handle; `before` is the state returned when
            // the privilege was enabled. No previous state is requested.
            unsafe {
                AdjustTokenPrivileges(self.token.as_raw_handle(), FALSE, before, 0, ptr::null_mut(), ptr::null_mut())
            };
        }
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
