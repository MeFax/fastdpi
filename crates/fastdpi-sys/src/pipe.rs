//! Byte-stream named pipes for the daemon control channel.
//!
//! The server pipe gets a DACL allowing SYSTEM and Administrators full
//! access and interactive users read/write
//! (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`), so a non-elevated
//! `fastdpi on/off/status` can control an elevated daemon. Remote clients
//! are rejected (PIPE_REJECT_REMOTE_CLIENTS).
//!
//! Implementation notes (Windows): handles are opened for overlapped I/O so
//! that [`PipeListener::close`] can cancel a pending `ConnectNamedPipe`
//! deterministically; reads and writes still block the caller exactly like
//! synchronous I/O. The listener always keeps one idle instance listening
//! between `accept` calls, so a client never sees "no server" just because
//! the daemon is busy handing off the previous connection.

use std::fmt;
use std::io;
use std::time::Duration;

/// Default control pipe name.
pub const PIPE_NAME: &str = r"\\.\pipe\fastdpi";

/// Security descriptor of the control pipe (see the module docs).
pub const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// Listening side. Each `accept` creates a fresh pipe instance and waits for
/// one client (ConnectNamedPipe), so a server can loop over `accept` and
/// hand connections to threads.
///
/// `Send + Sync`: several threads may `accept` concurrently, and another
/// thread may `close` the listener to unblock them.
pub struct PipeListener {
    inner: imp::Listener,
}

impl PipeListener {
    /// Fails with `AddrInUse` if another server already owns `name`
    /// (FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance).
    pub fn bind(name: &str) -> io::Result<PipeListener> {
        Self::bind_with_sddl(name, PIPE_SDDL)
    }

    /// [`bind`](Self::bind) with a custom SDDL security descriptor instead of
    /// [`PIPE_SDDL`] (e.g. a per-user pipe).
    pub fn bind_with_sddl(name: &str, sddl: &str) -> io::Result<PipeListener> {
        Ok(PipeListener {
            inner: imp::Listener::bind(name, sddl)?,
        })
    }

    /// Blocks until a client connects.
    ///
    /// After [`close`](Self::close) (also when it races with this call)
    /// returns an error of kind `ConnectionAborted`.
    pub fn accept(&self) -> io::Result<PipeStream> {
        Ok(PipeStream {
            inner: self.inner.accept()?,
        })
    }

    /// Unblocks a pending `accept` (it returns an error) — used on shutdown.
    ///
    /// Idempotent. Every later `accept` fails as well, and the idle instance
    /// is closed so new clients get `NotFound`. Already accepted streams are
    /// not affected.
    pub fn close(&self) {
        self.inner.close();
    }

    /// True once [`close`](Self::close) has been called.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl fmt::Debug for PipeListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

/// A connected pipe (either side). Implements Read + Write; dropping
/// disconnects.
///
/// Writes are not buffered in user space (`flush` is a no-op); data written
/// before the drop stays readable by the peer.
pub struct PipeStream {
    inner: imp::Stream,
}

impl PipeStream {
    /// Connects to a server, waiting up to `timeout` for a free instance.
    /// `NotFound` when no server is running.
    ///
    /// `TimedOut` when the server exists but stays busy for `timeout`. The
    /// client allows only identification-level impersonation, so a rogue
    /// server squatting the name cannot act with the client's identity.
    pub fn connect(name: &str, timeout: Duration) -> io::Result<PipeStream> {
        Ok(PipeStream {
            inner: imp::Stream::connect(name, timeout)?,
        })
    }

    /// PID of the process on the other end (GetNamedPipeClientProcessId /
    /// ServerProcessId).
    pub fn peer_pid(&self) -> Option<u32> {
        self.inner.peer_pid()
    }

    /// Independent handle to the same pipe (DuplicateHandle), for a
    /// reader/writer thread split.
    pub fn try_clone(&self) -> io::Result<PipeStream> {
        Ok(PipeStream {
            inner: self.inner.try_clone()?,
        })
    }
}

impl fmt::Debug for PipeStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl io::Read for PipeStream {
    /// Returns `Ok(0)` (end of stream) once the peer has disconnected.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl io::Write for PipeStream {
    /// `BrokenPipe` once the peer has disconnected.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        // WriteFile hands the bytes to the pipe before returning; there is
        // no user-space buffer to flush.
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use std::fmt;
    use std::io;
    use std::os::windows::io::{AsRawHandle, OwnedHandle};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
        ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
        ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{INFINITE, SetEvent, WaitForMultipleObjects};

    use crate::win::{self, SecurityDescriptor};

    /// Advisory in/out buffer size of each instance.
    const BUFFER_SIZE: u32 = 64 * 1024;
    /// `NMPWAIT_WAIT_FOREVER`.
    const WAIT_FOREVER: u32 = u32::MAX;

    fn closed_error() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionAborted, "pipe listener was closed")
    }

    fn raw(handle: &OwnedHandle) -> HANDLE {
        handle.as_raw_handle()
    }

    /// Outcome of waiting for a client on one instance.
    enum Connect {
        Connected,
        /// A client connected and disconnected before we noticed.
        ClientGone,
    }

    pub(super) struct Listener {
        /// NUL-terminated pipe name.
        name: Vec<u16>,
        display: String,
        sd: SecurityDescriptor,
        /// Idle instance clients can connect to while nobody is in `accept`.
        spare: Mutex<Option<OwnedHandle>>,
        /// Manual-reset event signaled by `close`.
        shutdown: OwnedHandle,
        closed: AtomicBool,
    }

    impl Listener {
        pub(super) fn bind(name: &str, sddl: &str) -> io::Result<Self> {
            let listener = Listener {
                name: win::wide_str(name)?,
                display: name.to_owned(),
                sd: SecurityDescriptor::from_sddl(sddl)?,
                spare: Mutex::new(None),
                shutdown: win::manual_reset_event()?,
                closed: AtomicBool::new(false),
            };
            let first = listener.create_instance(true)?;
            *listener.lock_spare() = Some(first);
            Ok(listener)
        }

        fn lock_spare(&self) -> MutexGuard<'_, Option<OwnedHandle>> {
            // The slot is a plain Option; a panic elsewhere cannot leave it
            // inconsistent, so poisoning is safe to ignore.
            self.spare.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn create_instance(&self, first: bool) -> io::Result<OwnedHandle> {
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd.as_ptr(),
                bInheritHandle: 0,
            };
            let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
            if first {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            // SAFETY: `name` is NUL-terminated; `sa` and the descriptor it
            // points to outlive the call.
            let handle = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    BUFFER_SIZE,
                    BUFFER_SIZE,
                    0,
                    &sa,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                let code = win::last_error();
                // FILE_FLAG_FIRST_PIPE_INSTANCE fails with ACCESS_DENIED when
                // the pipe exists; PIPE_BUSY when its instance limit is hit.
                if first && (code == ERROR_ACCESS_DENIED || code == ERROR_PIPE_BUSY) {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "named pipe {} is already in use by another server",
                            self.display
                        ),
                    ));
                }
                return Err(win::os_error(code));
            }
            // SAFETY: a fresh handle owned by us.
            unsafe { win::owned_handle(handle) }.ok_or_else(io::Error::last_os_error)
        }

        pub(super) fn accept(&self) -> io::Result<Stream> {
            if self.is_closed() {
                return Err(closed_error());
            }
            // Allocate first so a failure cannot discard the idle instance.
            let event = win::manual_reset_event()?;
            let taken = self.lock_spare().take();
            let pipe = match taken {
                Some(pipe) => pipe,
                None => self.create_instance(false)?,
            };
            loop {
                match self.wait_for_client(&pipe, &event)? {
                    Connect::Connected => break,
                    Connect::ClientGone => {
                        // Reset the instance and listen again.
                        // SAFETY: `pipe` is a server instance handle.
                        unsafe { DisconnectNamedPipe(raw(&pipe)) };
                    }
                }
            }
            self.refill_spare();
            // The connect event becomes the stream's I/O event.
            Ok(Stream {
                handle: pipe,
                event,
                server: true,
            })
        }

        /// Puts a fresh idle instance in the spare slot (if empty and open).
        fn refill_spare(&self) {
            let mut spare = self.lock_spare();
            // Checked under the lock: `close` takes the same lock after
            // setting the flag, so a spare can never outlive `close`.
            if spare.is_some() || self.is_closed() {
                return;
            }
            match self.create_instance(false) {
                Ok(pipe) => *spare = Some(pipe),
                Err(err) => {
                    tracing::warn!(pipe = %self.display, %err, "failed to create the next pipe instance");
                }
            }
        }

        fn wait_for_client(&self, pipe: &OwnedHandle, event: &OwnedHandle) -> io::Result<Connect> {
            let mut ov = OVERLAPPED {
                hEvent: raw(event),
                ..Default::default()
            };
            // SAFETY: `ov` stays alive (and is waited for) until the
            // operation has completed or been cancelled below.
            if unsafe { ConnectNamedPipe(raw(pipe), &mut ov) } != 0 {
                return Ok(Connect::Connected);
            }
            match win::last_error() {
                ERROR_PIPE_CONNECTED => return Ok(Connect::Connected),
                ERROR_NO_DATA => return Ok(Connect::ClientGone),
                ERROR_IO_PENDING => {}
                code => return Err(win::os_error(code)),
            }

            let handles = [raw(event), raw(&self.shutdown)];
            // SAFETY: both handles are valid events.
            let woke = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            let wait_error = (woke == WAIT_FAILED).then(io::Error::last_os_error);
            if woke != WAIT_OBJECT_0 {
                // Shutdown (or a failed wait): cancel the pending connect.
                // SAFETY: cancels only the operation identified by `ov`.
                unsafe { CancelIoEx(raw(pipe), &ov) };
            }
            let mut transferred = 0u32;
            // Always wait for completion so `ov` is not released while the
            // kernel may still write to it.
            // SAFETY: `ov` belongs to the operation started above.
            let done = unsafe { GetOverlappedResult(raw(pipe), &ov, &mut transferred, 1) } != 0;
            let code = if done { 0 } else { win::last_error() };
            if let Some(err) = wait_error {
                return Err(err);
            }
            if woke != WAIT_OBJECT_0 {
                return Err(closed_error());
            }
            match (done, code) {
                (true, _) => Ok(Connect::Connected),
                (false, ERROR_PIPE_CONNECTED) => Ok(Connect::Connected),
                (false, ERROR_NO_DATA) => Ok(Connect::ClientGone),
                (false, ERROR_OPERATION_ABORTED) => Err(closed_error()),
                (false, code) => Err(win::os_error(code)),
            }
        }

        pub(super) fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
            // SAFETY: valid event handle. Stays signaled (manual reset), so
            // every pending and future wait wakes up.
            unsafe { SetEvent(raw(&self.shutdown)) };
            drop(self.lock_spare().take());
        }

        pub(super) fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.close();
        }
    }

    impl fmt::Debug for Listener {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PipeListener")
                .field("name", &self.display)
                .field("closed", &self.is_closed())
                .finish_non_exhaustive()
        }
    }

    pub(super) struct Stream {
        handle: OwnedHandle,
        /// Manual-reset event for this stream's overlapped operations. One
        /// per stream (clones get their own), and `&mut self` I/O guarantees
        /// at most one operation per event at a time.
        event: OwnedHandle,
        server: bool,
    }

    impl Stream {
        pub(super) fn connect(name: &str, timeout: Duration) -> io::Result<Self> {
            let wide = win::wide_str(name)?;
            let deadline = Instant::now().checked_add(timeout);
            loop {
                // SAFETY: `wide` is NUL-terminated; other pointers may be NULL.
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    // SAFETY: a fresh handle owned by us.
                    let handle = unsafe { win::owned_handle(handle) }
                        .ok_or_else(io::Error::last_os_error)?;
                    return Ok(Stream {
                        handle,
                        event: win::manual_reset_event()?,
                        server: false,
                    });
                }
                match win::last_error() {
                    ERROR_FILE_NOT_FOUND => return Err(not_found(name)),
                    ERROR_PIPE_BUSY => {}
                    code => return Err(win::os_error(code)),
                }
                // Every instance is busy: wait for one to become free.
                let wait_ms = match deadline {
                    None => WAIT_FOREVER,
                    Some(deadline) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(timed_out(name));
                        }
                        // >= 1: zero would mean "the server's default timeout".
                        u32::try_from(left.as_millis())
                            .unwrap_or(WAIT_FOREVER - 1)
                            .clamp(1, WAIT_FOREVER - 1)
                    }
                };
                // SAFETY: `wide` is NUL-terminated.
                if unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms) } == 0 {
                    match win::last_error() {
                        ERROR_SEM_TIMEOUT => return Err(timed_out(name)),
                        ERROR_FILE_NOT_FOUND => return Err(not_found(name)),
                        // Anything else: re-check with CreateFileW, but do not
                        // spin if the error repeats immediately.
                        _ => std::thread::sleep(Duration::from_millis(1)),
                    }
                }
            }
        }

        pub(super) fn peer_pid(&self) -> Option<u32> {
            let mut pid = 0u32;
            // SAFETY: valid pipe handle; `pid` is a valid out pointer.
            let ok = unsafe {
                if self.server {
                    GetNamedPipeClientProcessId(raw(&self.handle), &mut pid)
                } else {
                    GetNamedPipeServerProcessId(raw(&self.handle), &mut pid)
                }
            };
            (ok != 0 && pid != 0).then_some(pid)
        }

        pub(super) fn try_clone(&self) -> io::Result<Self> {
            Ok(Stream {
                // DuplicateHandle(.., DUPLICATE_SAME_ACCESS) under the hood.
                handle: self.handle.try_clone()?,
                event: win::manual_reset_event()?,
                server: self.server,
            })
        }

        pub(super) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let mut ov = OVERLAPPED {
                hEvent: raw(&self.event),
                ..Default::default()
            };
            // SAFETY: `buf` has `len` writable bytes; buffer and `ov` outlive
            // the operation because `complete` waits for it.
            let ok = unsafe {
                ReadFile(
                    raw(&self.handle),
                    buf.as_mut_ptr(),
                    len,
                    ptr::null_mut(),
                    &mut ov,
                )
            };
            match self.complete(ok, &ov) {
                Ok(n) => Ok(n),
                // The peer closed its end: end of stream.
                Err(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => Ok(0),
                Err(code) => Err(win::os_error(code)),
            }
        }

        pub(super) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let mut ov = OVERLAPPED {
                hEvent: raw(&self.event),
                ..Default::default()
            };
            // SAFETY: as in `read`.
            let ok = unsafe {
                WriteFile(
                    raw(&self.handle),
                    buf.as_ptr(),
                    len,
                    ptr::null_mut(),
                    &mut ov,
                )
            };
            match self.complete(ok, &ov) {
                Ok(n) => Ok(n),
                Err(code @ (ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)) => Err(
                    io::Error::new(io::ErrorKind::BrokenPipe, win::os_error(code)),
                ),
                Err(code) => Err(win::os_error(code)),
            }
        }

        /// Waits for an overlapped operation started with `ov`; returns the
        /// byte count or the Win32 error code.
        fn complete(&self, started: i32, ov: &OVERLAPPED) -> Result<usize, u32> {
            if started == 0 {
                let code = win::last_error();
                if code != ERROR_IO_PENDING {
                    // Failed synchronously: nothing is in flight.
                    return Err(code);
                }
            }
            let mut transferred = 0u32;
            // SAFETY: `ov` identifies the operation just issued on `handle`.
            if unsafe { GetOverlappedResult(raw(&self.handle), ov, &mut transferred, 1) } == 0 {
                return Err(win::last_error());
            }
            Ok(transferred as usize)
        }
    }

    impl fmt::Debug for Stream {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("PipeStream")
                .field("handle", &raw(&self.handle))
                .field("side", &if self.server { "server" } else { "client" })
                .finish()
        }
    }

    fn not_found(name: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no server is listening on {name}"),
        )
    }

    fn timed_out(name: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out waiting for a free instance of {name}"),
        )
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fmt;
    use std::io;
    use std::time::Duration;

    /// Uninhabited: pipes cannot be created off Windows.
    pub(super) enum Listener {}
    /// Uninhabited: pipes cannot be created off Windows.
    pub(super) enum Stream {}

    impl Listener {
        pub(super) fn bind(_name: &str, _sddl: &str) -> io::Result<Self> {
            Err(crate::unsupported())
        }
        pub(super) fn accept(&self) -> io::Result<Stream> {
            match *self {}
        }
        pub(super) fn close(&self) {
            match *self {}
        }
        pub(super) fn is_closed(&self) -> bool {
            match *self {}
        }
    }

    impl fmt::Debug for Listener {
        fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match *self {}
        }
    }

    impl Stream {
        pub(super) fn connect(_name: &str, _timeout: Duration) -> io::Result<Self> {
            Err(crate::unsupported())
        }
        pub(super) fn peer_pid(&self) -> Option<u32> {
            match *self {}
        }
        pub(super) fn try_clone(&self) -> io::Result<Self> {
            match *self {}
        }
        pub(super) fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            match *self {}
        }
        pub(super) fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            match *self {}
        }
    }

    impl fmt::Debug for Stream {
        fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn types_are_thread_safe() {
        assert_send_sync::<PipeListener>();
        assert_send_sync::<PipeStream>();
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_off_windows() {
        assert_eq!(
            PipeListener::bind(PIPE_NAME).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let err = PipeStream::connect(PIPE_NAME, Duration::from_millis(1)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
