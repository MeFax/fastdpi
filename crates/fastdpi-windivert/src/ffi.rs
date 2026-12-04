//! Raw WinDivert 2.2 entry points, resolved from `WinDivert.dll` at runtime.
//!
//! The prototypes follow `include/windivert.h` of the 2.2.2 release. The
//! header declares no calling convention, so they are cdecl (`extern "C"`),
//! which is also the only convention on x64. C enums (`WINDIVERT_LAYER`,
//! `WINDIVERT_PARAM`, `WINDIVERT_SHUTDOWN`) are 32-bit.

use crate::{Error, RawAddress};
use libloading::Library;
use std::ffi::{c_char, c_void};
use std::path::Path;

/// Win32 `HANDLE`.
pub(crate) type RawHandle = *mut c_void;
/// Win32 `BOOL`.
pub(crate) type Bool = i32;

pub(crate) type OpenFn =
    unsafe extern "C" fn(filter: *const c_char, layer: u32, priority: i16, flags: u64) -> RawHandle;
pub(crate) type RecvFn = unsafe extern "C" fn(
    handle: RawHandle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut RawAddress,
) -> Bool;
pub(crate) type SendFn = unsafe extern "C" fn(
    handle: RawHandle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const RawAddress,
) -> Bool;
pub(crate) type ShutdownFn = unsafe extern "C" fn(handle: RawHandle, how: u32) -> Bool;
pub(crate) type CloseFn = unsafe extern "C" fn(handle: RawHandle) -> Bool;
pub(crate) type SetParamFn = unsafe extern "C" fn(handle: RawHandle, param: u32, value: u64) -> Bool;
pub(crate) type GetParamFn = unsafe extern "C" fn(handle: RawHandle, param: u32, value: *mut u64) -> Bool;
pub(crate) type CompileFilterFn = unsafe extern "C" fn(
    filter: *const c_char,
    layer: u32,
    object: *mut c_char,
    object_len: u32,
    error: *mut *const c_char,
    error_pos: *mut u32,
) -> Bool;

/// The resolved function table. The pointers are only valid while
/// `_library` keeps the DLL mapped, which is why both live in one struct.
pub(crate) struct Api {
    pub(crate) open: OpenFn,
    pub(crate) recv: RecvFn,
    pub(crate) send: SendFn,
    pub(crate) shutdown: ShutdownFn,
    pub(crate) close: CloseFn,
    pub(crate) set_param: SetParamFn,
    pub(crate) get_param: GetParamFn,
    pub(crate) compile_filter: CompileFilterFn,
    _library: Library,
}

impl Api {
    /// Loads the DLL at `path` (absolute, so the loader does not search for
    /// it). Its own imports are resolved from System32 only, never from the
    /// DLL's or the application's folder.
    pub(crate) fn load(path: &Path) -> Result<Self, Error> {
        #[cfg(windows)]
        // SAFETY: WinDivert.dll's initialisation only allocates a TLS slot;
        // it runs no code that could conflict with this process.
        let library = unsafe {
            libloading::os::windows::Library::load_with_flags(
                path,
                libloading::os::windows::LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map(Library::from);
        #[cfg(not(windows))]
        // SAFETY: as above (never reached: loading is Windows-only).
        let library = unsafe { Library::new(path) };
        let library =
            library.map_err(|err| Error::Load { path: path.display().to_string(), message: err.to_string() })?;
        // SAFETY: each type above matches the prototype of the named export
        // in windivert.h 2.2.
        unsafe {
            Ok(Self {
                open: symbol(&library, "WinDivertOpen")?,
                recv: symbol(&library, "WinDivertRecv")?,
                send: symbol(&library, "WinDivertSend")?,
                shutdown: symbol(&library, "WinDivertShutdown")?,
                close: symbol(&library, "WinDivertClose")?,
                set_param: symbol(&library, "WinDivertSetParam")?,
                get_param: symbol(&library, "WinDivertGetParam")?,
                compile_filter: symbol(&library, "WinDivertHelperCompileFilter")?,
                _library: library,
            })
        }
    }
}

/// Copies an exported function pointer out of `library`.
///
/// # Safety
///
/// `T` must be the exact function pointer type of the export `name`, and the
/// pointer must not be called after `library` is dropped.
unsafe fn symbol<T: Copy>(library: &Library, name: &'static str) -> Result<T, Error> {
    // SAFETY: forwarded to the caller.
    let symbol = unsafe { library.get::<T>(name.as_bytes()) }.map_err(|_| Error::Symbol(name))?;
    Ok(*symbol)
}
