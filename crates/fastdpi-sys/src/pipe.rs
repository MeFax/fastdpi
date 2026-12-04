//! Byte-stream named pipes for the daemon control channel.
//!
//! The server pipe gets a DACL allowing SYSTEM and Administrators full
//! access and interactive users read/write
//! (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`), so a non-elevated
//! `fastdpi on/off/status` can control an elevated daemon. Remote clients
//! are rejected (PIPE_REJECT_REMOTE_CLIENTS).
//!
//! The interactive-user grant leaves out `FILE_CREATE_PIPE_INSTANCE` (which
//! `GW` would include), so a standard user cannot add a rogue server
//! instance to the daemon's pipe; the pipe's owner keeps full access so a
//! non-elevated server (tests) can still create its own instances. Clients
//! connect with identification-level impersonation only.
//!
//! All handles use overlapped I/O internally, which is what lets one thread
//! block in `read` while another writes through a [`PipeStream::try_clone`]
//! handle (synchronous I/O on a shared file object is serialized). Every
//! call still blocks the calling thread like a regular stream.
//!
//! Names may be given in full (`\\.\pipe\fastdpi`) or bare (`fastdpi`).

use std::io;
use std::time::Duration;

/// Default control pipe name.
pub const PIPE_NAME: &str = r"\\.\pipe\fastdpi";

/// Listening side. Each `accept` creates a fresh pipe instance and waits for
/// one client (ConnectNamedPipe), so a server can loop over `accept` and
/// hand connections to threads.
///
/// `Send + Sync`: `accept` may run on several threads and `close` can be
/// called from any thread.
pub struct PipeListener {
    inner: imp::Listener,
}

impl PipeListener {
    /// Fails with `AddrInUse` if another server already owns `name`
    /// (FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance).
    pub fn bind(name: &str) -> io::Result<PipeListener> {
        Ok(PipeListener { inner: imp::Listener::bind(&full_name(name))? })
    }

    /// Blocks until a client connects.
    ///
    /// After [`close`](Self::close) returns `ErrorKind::ConnectionAborted`.
    pub fn accept(&self) -> io::Result<PipeStream> {
        Ok(PipeStream { inner: self.inner.accept()? })
    }

    /// Unblocks a pending `accept` (it returns an error) — used on shutdown.
    pub fn close(&self) {
        self.inner.close()
    }
}

/// A connected pipe (either side). Implements Read + Write; dropping
/// disconnects.
///
/// Reads return `Ok(0)` once the peer has closed its end. Writes go straight
/// to the pipe; `flush` is a no-op.
pub struct PipeStream {
    inner: imp::Stream,
}

impl PipeStream {
    /// Connects to a server, waiting up to `timeout` for a free instance.
    /// `NotFound` when no server is running.
    pub fn connect(name: &str, timeout: Duration) -> io::Result<PipeStream> {
        Ok(PipeStream { inner: imp::Stream::connect(&full_name(name), timeout)? })
    }

    /// PID of the process on the other end (GetNamedPipeClientProcessId /
    /// ServerProcessId).
    pub fn peer_pid(&self) -> Option<u32> {
        self.inner.peer_pid()
    }

    /// Independent handle to the same pipe (DuplicateHandle), for a
    /// reader/writer thread split.
    pub fn try_clone(&self) -> io::Result<PipeStream> {
        Ok(PipeStream { inner: self.inner.try_clone()? })
    }
}

impl io::Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl io::Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn full_name(name: &str) -> String {
    if name.starts_with(r"\\") { name.to_owned() } else { format!(r"\\.\pipe\{name}") }
}

#[cfg(windows)]
mod imp {
    use crate::win::{SecurityDescriptor, event, last_error, os_error, owned_handle, wide};
    use std::io;
    use std::os::windows::io::{AsRawHandle, OwnedHandle};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT, FALSE, GENERIC_READ, HANDLE, TRUE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_WRITE_DATA,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
        NMPWAIT_WAIT_FOREVER, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{INFINITE, SetEvent, WaitForMultipleObjects};

    /// `0x12019b` = FILE_GENERIC_READ | FILE_GENERIC_WRITE without
    /// FILE_CREATE_PIPE_INSTANCE (see the module docs).
    const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";
    const BUFFER_SIZE: u32 = 64 * 1024;
    /// What a client needs, and no more: the interactive-user ACE above must
    /// cover it.
    const CLIENT_ACCESS: u32 = GENERIC_READ | FILE_WRITE_DATA;

    fn closed_error() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionAborted, "pipe listener closed")
    }

    pub(crate) struct Listener {
        name: Vec<u16>,
        security: SecurityDescriptor,
        /// Instance created ahead of the next `accept`, so the name never
        /// disappears (clients would see NotFound) between connections.
        /// Also guards `closed` transitions.
        next: Mutex<Option<OwnedHandle>>,
        closed: AtomicBool,
        /// Manual-reset event signalled by `close`; wakes pending accepts.
        shutdown: OwnedHandle,
    }

    impl Listener {
        pub(crate) fn bind(name: &str) -> io::Result<Self> {
            Self::bind_with(name, PIPE_SDDL)
        }

        fn bind_with(name: &str, sddl: &str) -> io::Result<Self> {
            let wide_name = wide(name);
            let security = SecurityDescriptor::from_sddl(sddl)?;
            let first = create_instance(&wide_name, &security, FILE_FLAG_FIRST_PIPE_INSTANCE).map_err(|err| {
                match err.raw_os_error().map(|c| c as u32) {
                    // ACCESS_DENIED is what FIRST_PIPE_INSTANCE reports when
                    // the name exists; PIPE_BUSY when it is out of instances.
                    Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY) => {
                        io::Error::new(io::ErrorKind::AddrInUse, format!("named pipe {name} is already in use"))
                    }
                    _ => err,
                }
            })?;
            Ok(Self {
                name: wide_name,
                security,
                next: Mutex::new(Some(first)),
                closed: AtomicBool::new(false),
                shutdown: event(true)?,
            })
        }

        pub(crate) fn accept(&self) -> io::Result<Stream> {
            let pipe = {
                let mut next = self.lock_next();
                if self.closed.load(Ordering::Acquire) {
                    return Err(closed_error());
                }
                match next.take() {
                    Some(pipe) => pipe,
                    None => create_instance(&self.name, &self.security, 0)?,
                }
            };
            let io_event = event(true)?;
            if !self.wait_for_client(&pipe, &io_event)? {
                return Err(closed_error());
            }
            self.prepare_next();
            Ok(Stream { pipe, io_event, server: true })
        }

        pub(crate) fn close(&self) {
            {
                let mut next = self.lock_next();
                self.closed.store(true, Ordering::Release);
                // Releasing the spare instance frees the name once all
                // connections are gone.
                next.take();
            }
            // SAFETY: `shutdown` is a valid event handle owned by `self`.
            unsafe { SetEvent(self.shutdown.as_raw_handle()) };
        }

        fn lock_next(&self) -> MutexGuard<'_, Option<OwnedHandle>> {
            self.next.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn prepare_next(&self) {
            let mut next = self.lock_next();
            if next.is_some() || self.closed.load(Ordering::Acquire) {
                return;
            }
            match create_instance(&self.name, &self.security, 0) {
                Ok(pipe) => *next = Some(pipe),
                // Not fatal: the next accept creates one itself.
                Err(err) => tracing::warn!("cannot pre-create named pipe instance: {err}"),
            }
        }

        /// Waits until a client is connected to `pipe` (true) or the
        /// listener is closed (false).
        ///
        /// A client that connected and already closed its end still counts,
        /// as with TCP `accept`: the returned stream simply reads EOF.
        fn wait_for_client(&self, pipe: &OwnedHandle, io_event: &OwnedHandle) -> io::Result<bool> {
            let handle = pipe.as_raw_handle();
            let mut overlapped = OVERLAPPED { hEvent: io_event.as_raw_handle(), ..Default::default() };
            // SAFETY: valid overlapped pipe handle; `overlapped` stays in
            // place until the operation has completed, or has been cancelled
            // and waited for (below).
            if unsafe { ConnectNamedPipe(handle, &mut overlapped) } != 0 {
                return Ok(true);
            }
            match last_error() {
                ERROR_PIPE_CONNECTED | ERROR_NO_DATA => return Ok(true),
                ERROR_IO_PENDING => {}
                code => return Err(os_error(code)),
            }

            let events = [io_event.as_raw_handle(), self.shutdown.as_raw_handle()];
            // SAFETY: both handles are valid events.
            let woke = unsafe { WaitForMultipleObjects(2, events.as_ptr(), FALSE, INFINITE) };
            if woke == WAIT_OBJECT_0 {
                let mut transferred = 0;
                // SAFETY: the operation has completed (its event is set).
                if unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, FALSE) } != 0 {
                    return Ok(true);
                }
                return match last_error() {
                    ERROR_NO_DATA | ERROR_BROKEN_PIPE => Ok(true),
                    code => Err(os_error(code)),
                };
            }
            let wait_error = io::Error::last_os_error();
            // SAFETY: cancels the connect started above, then waits for it to
            // finish so `overlapped` is no longer referenced.
            unsafe {
                CancelIoEx(handle, &overlapped);
                let mut transferred = 0;
                GetOverlappedResult(handle, &overlapped, &mut transferred, TRUE);
            }
            if woke == WAIT_OBJECT_0 + 1 { Ok(false) } else { Err(wait_error) }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.close();
        }
    }

    fn create_instance(
        name: &[u16],
        security: &SecurityDescriptor,
        extra_flags: FILE_FLAGS_AND_ATTRIBUTES,
    ) -> io::Result<OwnedHandle> {
        let attributes = security.attributes();
        // SAFETY: `name` is NUL-terminated and `attributes` points at a
        // descriptor kept alive by `security`; the handle is taken over
        // right away.
        unsafe {
            owned_handle(CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | extra_flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER_SIZE,
                BUFFER_SIZE,
                0,
                &attributes,
            ))
        }
    }

    pub(crate) struct Stream {
        pipe: OwnedHandle,
        /// Manual-reset event for this handle's overlapped operations. One is
        /// enough: `&mut self` serializes reads and writes on one `Stream`.
        io_event: OwnedHandle,
        server: bool,
    }

    impl Stream {
        pub(crate) fn connect(name: &str, timeout: Duration) -> io::Result<Self> {
            let wide_name = wide(name);
            let deadline = Instant::now().checked_add(timeout);
            loop {
                // SAFETY: NUL-terminated name; the handle is taken over right
                // away. SECURITY_IDENTIFICATION keeps the server from acting
                // as this client.
                let pipe = unsafe {
                    owned_handle(CreateFileW(
                        wide_name.as_ptr(),
                        CLIENT_ACCESS,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        ptr::null_mut(),
                    ))
                };
                let code = match pipe {
                    Ok(pipe) => return Ok(Self { pipe, io_event: event(true)?, server: false }),
                    Err(err) => err.raw_os_error().unwrap_or(0) as u32,
                };
                match code {
                    ERROR_PIPE_BUSY => {}
                    ERROR_FILE_NOT_FOUND => return Err(not_running(name)),
                    _ => return Err(os_error(code)),
                }
                // Every instance is busy: wait for one to free up.
                let remaining = match deadline {
                    Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                    None => Duration::MAX,
                };
                if remaining.is_zero() {
                    return Err(timed_out(name));
                }
                // 0 would mean "the server's default"; FOREVER is reserved.
                let millis = remaining.as_millis().clamp(1, u128::from(NMPWAIT_WAIT_FOREVER - 1)) as u32;
                // SAFETY: NUL-terminated name.
                if unsafe { WaitNamedPipeW(wide_name.as_ptr(), millis) } == 0 {
                    match last_error() {
                        ERROR_SEM_TIMEOUT => return Err(timed_out(name)),
                        ERROR_FILE_NOT_FOUND => return Err(not_running(name)),
                        code => return Err(os_error(code)),
                    }
                }
                // An instance was free a moment ago; another client may win
                // the race, in which case we wait again.
            }
        }

        pub(crate) fn peer_pid(&self) -> Option<u32> {
            let mut pid = 0;
            let handle = self.pipe.as_raw_handle();
            // SAFETY: valid pipe handle and out-pointer.
            let ok = unsafe {
                if self.server {
                    GetNamedPipeClientProcessId(handle, &mut pid)
                } else {
                    GetNamedPipeServerProcessId(handle, &mut pid)
                }
            };
            (ok != 0).then_some(pid)
        }

        pub(crate) fn try_clone(&self) -> io::Result<Self> {
            Ok(Self { pipe: self.pipe.try_clone()?, io_event: event(true)?, server: self.server })
        }

        pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            loop {
                let result = self.overlapped(|handle, overlapped| {
                    // SAFETY: `buf` has room for `len` bytes and stays
                    // borrowed until `overlapped` has waited for completion.
                    unsafe { ReadFile(handle, buf.as_mut_ptr(), len, ptr::null_mut(), overlapped) }
                });
                match result {
                    // A zero-length message from the peer, not end of stream
                    // (that is always reported as BROKEN_PIPE).
                    Ok(0) => continue,
                    Ok(n) => return Ok(n),
                    Err(err)
                        if matches!(
                            err.raw_os_error().map(|c| c as u32),
                            Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                        ) =>
                    {
                        return Ok(0);
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        pub(crate) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // A zero-length write would reach the reader as an empty message.
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            self.overlapped(|handle, overlapped| {
                // SAFETY: `buf` holds `len` bytes and stays borrowed until
                // `overlapped` has waited for completion.
                unsafe { WriteFile(handle, buf.as_ptr(), len, ptr::null_mut(), overlapped) }
            })
        }

        /// Starts an overlapped operation with `start` and blocks until it
        /// completes. Returns the number of bytes transferred.
        fn overlapped(&self, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> io::Result<usize> {
            let handle = self.pipe.as_raw_handle();
            let mut overlapped = OVERLAPPED { hEvent: self.io_event.as_raw_handle(), ..Default::default() };
            if start(handle, &mut overlapped) == 0 {
                let code = last_error();
                if code != ERROR_IO_PENDING {
                    return Err(os_error(code));
                }
            }
            let mut transferred = 0;
            // SAFETY: `overlapped` is the structure the operation started
            // with; bWait = TRUE returns only after it has completed, so
            // nothing references it (or the caller's buffer) afterwards.
            if unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, TRUE) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(transferred as usize)
        }
    }

    fn not_running(name: &str) -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, format!("no server is listening on {name}"))
    }

    fn timed_out(name: &str) -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, format!("timed out waiting for a free instance of {name}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::thread;

        /// The production DACL with the interactive-user grant moved to
        /// Authenticated Users (always present, unlike INTERACTIVE in CI) and
        /// no owner grant, so the test client gets exactly the access a
        /// standard user gets on an elevated daemon's pipe.
        const STANDARD_USER_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)";

        #[test]
        fn production_descriptor_parses() {
            SecurityDescriptor::from_sddl(PIPE_SDDL).unwrap();
        }

        #[test]
        fn standard_users_can_talk_but_not_serve() {
            if crate::admin::is_elevated() {
                return; // Administrators are granted everything anyway.
            }
            let name = format!("fastdpi-acl-test-{}", std::process::id());
            let name = super::super::full_name(&name);
            let listener = Listener::bind_with(&name, STANDARD_USER_SDDL).unwrap();

            // Adding a server instance needs FILE_CREATE_PIPE_INSTANCE,
            // which the grant leaves out.
            let rogue = create_instance(&wide(&name), &listener.security, 0).expect_err("rogue instance");
            assert_eq!(rogue.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));

            let server = thread::spawn(move || {
                let mut stream = listener.accept().unwrap();
                let mut buf = [0u8; 4];
                let n = stream.read(&mut buf).unwrap();
                stream.write(&buf[..n]).unwrap();
            });
            let mut client = Stream::connect(&name, Duration::from_secs(5)).unwrap();
            assert_eq!(client.peer_pid(), Some(std::process::id()));
            client.write(b"ping").unwrap();
            let mut buf = [0u8; 4];
            assert_eq!(client.read(&mut buf).unwrap(), 4);
            assert_eq!(&buf, b"ping");
            server.join().unwrap();
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::time::Duration;

    /// Uninhabited: no listener can exist on this platform.
    pub(crate) enum Listener {}
    /// Uninhabited: no stream can exist on this platform.
    pub(crate) enum Stream {}

    impl Listener {
        pub(crate) fn bind(_: &str) -> io::Result<Self> {
            Err(crate::unsupported())
        }
        pub(crate) fn accept(&self) -> io::Result<Stream> {
            match *self {}
        }
        pub(crate) fn close(&self) {
            match *self {}
        }
    }

    impl Stream {
        pub(crate) fn connect(_: &str, _: Duration) -> io::Result<Self> {
            Err(crate::unsupported())
        }
        pub(crate) fn peer_pid(&self) -> Option<u32> {
            match *self {}
        }
        pub(crate) fn try_clone(&self) -> io::Result<Self> {
            match *self {}
        }
        pub(crate) fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            match *self {}
        }
        pub(crate) fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_names_get_the_pipe_prefix() {
        assert_eq!(full_name("fastdpi"), PIPE_NAME);
        assert_eq!(full_name(PIPE_NAME), PIPE_NAME);
    }
}
