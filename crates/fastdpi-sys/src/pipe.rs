//! Byte-stream named pipes for the daemon control channel.
//!
//! The server pipe gets a DACL allowing SYSTEM and Administrators full
//! access and interactive users read/write
//! (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`), so a non-elevated
//! `fastdpi on/off/status` can control an elevated daemon. Remote clients
//! are rejected (PIPE_REJECT_REMOTE_CLIENTS).
//!
//! [`PipeListener::bind_restricted`] replaces the interactive-user grant
//! with one for each account it is given: the system refuses everyone else
//! at open time, so they cannot occupy any of the server's connections.
//!
//! The interactive-user grant leaves out `FILE_CREATE_PIPE_INSTANCE` (which
//! `GW` would include), so a standard user cannot add a rogue server
//! instance to the daemon's pipe; the pipe's owner keeps full access so a
//! non-elevated server (tests) can still create its own instances.
//!
//! # Who the client is
//!
//! The server reads the client's account and elevation from the token it
//! may impersonate ([`PipeStream::peer_token`]), and only believes a token
//! at impersonation level. Any program can get identification-level tokens
//! of identities it does not hold: the elevated "linked" token of its own
//! administrator account, or one of any account through an S4U logon. A
//! client that let the server see such a token would pass for an elevated
//! administrator or the engine's controller. Windows refuses that today (a
//! thread impersonating one fails the access check when it opens the pipe,
//! and its writes fail with `ERROR_BAD_IMPERSONATION_LEVEL` under dynamic
//! tracking), but nothing documents it; a token at impersonation level, on
//! the other hand, only programs that already have the rights can raise one
//! to.
//!
//! Clients therefore allow impersonation ([`PipeStream::connect`]), with
//! dynamic tracking: Windows captures the token only when the client first
//! writes, and the server cannot impersonate before it has read something,
//! while clients write nothing before they have verified the server
//! ([`PipeStream::verify_server`]). A verified server runs as SYSTEM, as an
//! elevated administrator or as the client's own account, and gains nothing
//! from acting as the client.
//!
//! # Squatting
//!
//! Pipe names are global and first come, first served: whoever creates a
//! name first owns it. The default name, [`PIPE_NAME`], therefore lives
//! under `\\.\pipe\ProtectedPrefix\Administrators\`, where Windows (the
//! session manager sets the prefix up at boot) lets only SYSTEM and elevated
//! administrators create pipes. A standard user can neither take the name
//! before the engine starts nor answer in its place.
//!
//! Clients still check who they reached before believing anything
//! ([`PipeStream::verify_server`], see [`judge_server`]): the pipe must be
//! owned by SYSTEM or the Administrators group (an elevated server names
//! the group as owner explicitly), and the process serving the instance must
//! be elevated, as far as the client may read its token. That also covers
//! names outside the protected prefix (tests, and `FASTDPI_PIPE` in programs
//! without administrator rights: elevated ones take only a name that
//! [`is_protected_name`] accepts) and Windows versions without it, where a
//! squatter can still block the name but is never trusted.
//!
//! All handles use overlapped I/O internally, which is what lets one thread
//! block in `read` while another writes through a [`PipeStream::try_clone`]
//! handle (synchronous I/O on a shared file object is serialized). Every
//! call still blocks the calling thread like a regular stream, at most for
//! the timeout set on that handle.
//!
//! Names may be given in full (`\\.\pipe\fastdpi`) or bare (`fastdpi`).

use std::io;
use std::time::Duration;

/// Default control pipe name, in the namespace only SYSTEM and elevated
/// administrators can create pipes in (see the module docs).
pub const PIPE_NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\fastdpi";

/// Where only SYSTEM and elevated administrators can create pipes (see the
/// module docs).
pub const PROTECTED_PREFIX: &str = r"\\.\pipe\ProtectedPrefix\Administrators\";

/// `S-1-5-18`.
const SYSTEM_SID: &str = "S-1-5-18";
/// `S-1-5-32-544`.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// The security context of the other end of a pipe: the client a server
/// sees, or the process serving a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerToken {
    /// SID of the account (`S-1-5-21-…`).
    pub user_sid: String,
    /// The token is elevated (TokenElevation): an administrator in an
    /// elevated process, SYSTEM, or an administrator without UAC.
    pub elevated: bool,
}

/// Who serves a pipe, as its client sees it ([`PipeStream::server_identity`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    /// Owner of the pipe: the account that created its first instance, or
    /// the one it named. Only SYSTEM and administrators can name
    /// SYSTEM or the Administrators group.
    pub owner_sid: String,
    /// The owner's name (`BUILTIN\Administrators`), when it resolves.
    pub owner_account: Option<String>,
    /// PID of the process serving this instance.
    pub pid: Option<u32>,
    /// That process's account and elevation, when this process may read its
    /// token (a standard user may not read an elevated process's token).
    pub token: Option<PeerToken>,
}

/// Decides whether `client` may believe the server described by `server`:
///
/// * the pipe is owned by SYSTEM or the Administrators group: nobody else
///   can create a pipe with that owner;
/// * the process serving it, when its token is readable, is elevated (or
///   SYSTEM): no other process can have added an instance.
///
/// A client that is not elevated also accepts a server running as its own
/// account (owner and token): it gains nothing over the client itself.
/// That keeps non-elevated test servers usable without letting another
/// account, or a non-elevated program, speak for an elevated engine.
///
/// The reason is returned when the server is not trusted.
pub fn judge_server(server: &ServerIdentity, client: &PeerToken) -> Result<(), String> {
    let same_account = |sid: &str| !client.elevated && sid.eq_ignore_ascii_case(&client.user_sid);
    let privileged = |sid: &str| [SYSTEM_SID, ADMINISTRATORS_SID].iter().any(|p| p.eq_ignore_ascii_case(sid));
    if !privileged(&server.owner_sid) && !same_account(&server.owner_sid) {
        let who = server.owner_account.as_deref().unwrap_or(&server.owner_sid);
        return Err(format!("the pipe was created by {who}, not by SYSTEM or an administrator"));
    }
    if let Some(token) = &server.token
        && !token.elevated
        && !privileged(&token.user_sid)
        && !same_account(&token.user_sid)
    {
        let pid = server.pid.map_or_else(|| "unknown".to_string(), |pid| pid.to_string());
        return Err(format!("the process serving it (pid {pid}, account {}) is not elevated", token.user_sid));
    }
    Ok(())
}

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
    /// (FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance), and with
    /// `PermissionDenied` when this process may not create pipes there
    /// (a protected prefix without elevation).
    ///
    /// An elevated process makes the Administrators group the pipe's owner,
    /// which clients check ([`judge_server`]).
    pub fn bind(name: &str) -> io::Result<PipeListener> {
        Ok(PipeListener { inner: imp::Listener::bind(&full_name(name), None)? })
    }

    /// [`bind`](Self::bind) for a pipe that only SYSTEM, administrators
    /// (elevated), the pipe's owner and the user accounts `allowed` (SIDs,
    /// see [`is_account_sid`]) can open: the system refuses everyone else
    /// before the server sees them, so they cannot take any of its
    /// connections. `InvalidInput` for anything but an account SID: a group
    /// (Everyone, Users, …) would let its members in.
    pub fn bind_restricted(name: &str, allowed: &[&str]) -> io::Result<PipeListener> {
        if let Some(bad) = allowed.iter().find(|sid| !is_account_sid(sid)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a user account's SID: {bad:?}")));
        }
        Ok(PipeListener { inner: imp::Listener::bind(&full_name(name), Some(allowed))? })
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
    ///
    /// The server may impersonate the client, which it needs to believe who
    /// the client is (see the module docs): verify it with
    /// [`verify_server`](Self::verify_server) before writing anything.
    pub fn connect(name: &str, timeout: Duration) -> io::Result<PipeStream> {
        Ok(PipeStream { inner: imp::Stream::connect(&full_name(name), timeout)? })
    }

    /// [`connect`](Self::connect), letting the server only identify this
    /// client (SECURITY_IDENTIFICATION), not act as it: the server's
    /// [`peer_token`](Self::peer_token) then fails with `PermissionDenied`.
    /// What a client that does not trust the server can do.
    pub fn connect_identify_only(name: &str, timeout: Duration) -> io::Result<PipeStream> {
        Ok(PipeStream { inner: imp::Stream::connect_identify_only(&full_name(name), timeout)? })
    }

    /// PID of the process on the other end (GetNamedPipeClientProcessId /
    /// ServerProcessId).
    ///
    /// Fine for logging, not for access decisions: the client may exit and
    /// its PID be reused by another process. Use [`peer_token`] for those.
    ///
    /// [`peer_token`]: Self::peer_token
    pub fn peer_pid(&self) -> Option<u32> {
        self.inner.peer_pid()
    }

    /// Who the client is: the account and elevation of the token the system
    /// captured for it (so, unlike [`peer_pid`](Self::peer_pid), not fooled
    /// by PID reuse). Server side only (`Unsupported` on a client's stream).
    ///
    /// Only a token the client allowed impersonation with counts
    /// (`PermissionDenied` otherwise): an identification-level token may be
    /// one the client does not hold (see the module docs).
    ///
    /// Windows only lets the server identify the client once something has
    /// been read from the pipe (`ERROR_CANNOT_IMPERSONATE` before). The
    /// calling thread impersonates the client for the duration of the call;
    /// if it cannot revert, the process aborts rather than continue under
    /// the client's identity.
    pub fn peer_token(&self) -> io::Result<PeerToken> {
        self.inner.peer_token()
    }

    /// The account (user SID) of the process that opened the client end, as
    /// far as this process may read that process's token. Known as soon as
    /// the client connects, unlike [`peer_token`](Self::peer_token), but
    /// found through the PID, which the client may have left or which may
    /// be reused by then: fine for counting a client's connections, never
    /// for deciding what it may do. Server side only (`None` otherwise).
    pub fn peer_process_account(&self) -> Option<String> {
        self.inner.peer_process_account()
    }

    /// Who serves this pipe: its owner, and the account and elevation of the
    /// serving process as far as they can be read. Client side only
    /// (`Unsupported` on a server's stream).
    pub fn server_identity(&self) -> io::Result<ServerIdentity> {
        self.inner.server_identity()
    }

    /// [`server_identity`](Self::server_identity), checked with
    /// [`judge_server`] against this process's own token. Fails with
    /// `PermissionDenied` and the reason when the server is not trusted:
    /// nothing it sends may be believed then.
    pub fn verify_server(&self) -> io::Result<ServerIdentity> {
        let server = self.server_identity()?;
        let client = PeerToken { user_sid: crate::admin::current_user_sid()?, elevated: crate::admin::is_elevated() };
        judge_server(&server, &client).map_err(|why| io::Error::new(io::ErrorKind::PermissionDenied, why))?;
        Ok(server)
    }

    /// Bytes that can be read right away without blocking (PeekNamedPipe).
    /// Fails with `BrokenPipe` once the other end has disconnected and no
    /// data is left. Never blocks.
    pub fn available(&self) -> io::Result<usize> {
        self.inner.available()
    }

    /// Limits how long one `read` on this handle may block; it then fails
    /// with `TimedOut` (nothing is consumed). `None` waits forever (the
    /// default). Applies to this handle only, not to clones.
    /// `InvalidInput` for a zero duration.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(check_timeout(timeout)?);
        Ok(())
    }

    /// Limits how long one `write` on this handle may block (the pipe's
    /// buffer is full because the peer does not read); it then fails with
    /// `TimedOut`, and part of the data may have been sent: the connection
    /// should be dropped. `None` waits forever (the default). Applies to
    /// this handle only. `InvalidInput` for a zero duration.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(check_timeout(timeout)?);
        Ok(())
    }

    /// Independent handle to the same pipe (DuplicateHandle), for a
    /// reader/writer thread split. Starts without timeouts.
    pub fn try_clone(&self) -> io::Result<PipeStream> {
        Ok(PipeStream { inner: self.inner.try_clone()? })
    }
}

fn check_timeout(timeout: Option<Duration>) -> io::Result<Option<Duration>> {
    if timeout == Some(Duration::ZERO) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a zero timeout is not allowed"));
    }
    Ok(timeout)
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

#[cfg(feature = "test-support")]
impl PipeStream {
    /// Writes all of `buf` while the calling thread impersonates ANONYMOUS
    /// LOGON (S-1-5-7), as any process may: the client's identity is
    /// tracked as of each write, so the server then finds that account in
    /// the token rather than this process's. For tests that play such a
    /// client.
    pub fn write_all_as_anonymous(&mut self, buf: &[u8]) -> io::Result<()> {
        imp::as_anonymous(|| io::Write::write_all(self, buf))?
    }
}

fn full_name(name: &str) -> String {
    if name.starts_with(r"\\") { name.to_owned() } else { format!(r"\\.\pipe\{name}") }
}

/// True when `name` (full or bare, as everything here takes it) names a
/// pipe right in [`PROTECTED_PREFIX`], which a standard user cannot create
/// first: one plain name after the prefix, nothing that Windows would
/// resolve elsewhere (`..`, a further `\`, a name of dots and spaces only).
pub fn is_protected_name(name: &str) -> bool {
    let full = full_name(name);
    let Some(rest) = full.get(PROTECTED_PREFIX.len()..) else { return false };
    full[..PROTECTED_PREFIX.len()].eq_ignore_ascii_case(PROTECTED_PREFIX)
        && !rest.trim_end_matches(['.', ' ']).is_empty()
        && !rest.contains(['\\', '/'])
        && !rest.chars().any(char::is_control)
}

/// True for the SID of a user account (`S-1-5-21-…` for local and domain
/// accounts, `S-1-12-1-…` for Microsoft Entra ones, and SYSTEM, LOCAL
/// SERVICE and NETWORK SERVICE), written as digits and dashes only, so
/// nothing in it can end an SDDL entry. Groups and other well-known SIDs
/// (Everyone, Users, INTERACTIVE, …) are not accounts.
pub fn is_account_sid(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("S-1-").or_else(|| text.strip_prefix("s-1-")) else { return false };
    let parts: Vec<&str> = rest.split('-').collect();
    let plain =
        parts.iter().all(|part| !part.is_empty() && part.len() <= 20 && part.bytes().all(|b| b.is_ascii_digit()));
    let account = match parts.as_slice() {
        ["5", "18" | "19" | "20"] => true,
        ["5", "21", rest @ ..] | ["12", "1", rest @ ..] => rest.len() >= 2,
        _ => false,
    };
    plain && account
}

#[cfg(windows)]
mod imp {
    use super::{PeerToken, ServerIdentity};
    use crate::win::{
        SecurityDescriptor, event, handle_owner, last_error, os_error, owned_handle, process_identity, token_elevated,
        token_user_sid, wide,
    };
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_INVALID_OWNER, ERROR_IO_PENDING,
        ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
        ERROR_SEM_TIMEOUT, FALSE, GENERIC_READ, HANDLE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, RevertToSelf, SECURITY_IMPERSONATION_LEVEL, SecurityImpersonation, TOKEN_QUERY,
        TokenImpersonationLevel,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_WRITE_DATA,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_CONTEXT_TRACKING, SECURITY_EFFECTIVE_ONLY,
        SECURITY_IDENTIFICATION, SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
        ImpersonateNamedPipeClient, NMPWAIT_WAIT_FOREVER, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, INFINITE, OpenThreadToken, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };

    /// `0x12019b` = FILE_GENERIC_READ | FILE_GENERIC_WRITE without
    /// FILE_CREATE_PIPE_INSTANCE (see the module docs).
    const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";
    /// What a restricted pipe grants everyone it admits besides SYSTEM,
    /// administrators and the owner (`PIPE_SDDL` without interactive users).
    const RESTRICTED_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)";
    const CLIENT_GRANT: &str = "0x12019b";

    /// The DACL of a pipe: every interactive user, or only `allowed` (SIDs
    /// checked by the caller) besides SYSTEM, administrators and the owner.
    pub(super) fn pipe_sddl(allowed: Option<&[&str]>) -> String {
        match allowed {
            None => PIPE_SDDL.to_string(),
            Some(sids) => sids
                .iter()
                .fold(RESTRICTED_SDDL.to_string(), |sddl, sid| sddl + &format!("(A;;{CLIENT_GRANT};;;{sid})")),
        }
    }
    const BUFFER_SIZE: u32 = 64 * 1024;
    /// What a client needs, and no more: the interactive-user ACE above must
    /// cover it.
    const CLIENT_ACCESS: u32 = GENERIC_READ | FILE_WRITE_DATA;
    /// How a client lets the server see it (see the module docs):
    /// impersonation, so its identity can be believed; dynamic tracking, so
    /// the token is captured when the client writes (after verifying the
    /// server), not when it connects; enabled groups and privileges only.
    const CLIENT_QOS: u32 =
        SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION | SECURITY_CONTEXT_TRACKING | SECURITY_EFFECTIVE_ONLY;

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
        pub(crate) fn bind(name: &str, allowed: Option<&[&str]>) -> io::Result<Self> {
            let dacl = pipe_sddl(allowed);
            if crate::admin::is_elevated() {
                // The owner is what clients check (see `judge_server`).
                match Self::bind_with(name, &format!("O:BA{dacl}")) {
                    // A token that cannot name the group as owner.
                    Err(err) if err.raw_os_error() == Some(ERROR_INVALID_OWNER as i32) => {}
                    result => return result,
                }
            }
            Self::bind_with(name, &dacl)
        }

        fn bind_with(name: &str, sddl: &str) -> io::Result<Self> {
            let wide_name = wide(name);
            let security = SecurityDescriptor::from_sddl(sddl)?;
            let first = create_instance(&wide_name, &security, FILE_FLAG_FIRST_PIPE_INSTANCE).map_err(|err| {
                match err.raw_os_error().map(|c| c as u32) {
                    // A protected prefix this process may not create in.
                    Some(ERROR_ACCESS_DENIED) if !pipe_exists(&wide_name) => io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("only administrators can create the named pipe {name}"),
                    ),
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
            Ok(Stream { pipe, io_event, server: true, read_timeout: None, write_timeout: None })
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

    /// True unless the system reports that no pipe called `name` exists
    /// (any other answer, a busy pipe included, counts as existing).
    fn pipe_exists(name: &[u16]) -> bool {
        // SAFETY: `name` is NUL-terminated; the call only waits up to 1 ms.
        if unsafe { WaitNamedPipeW(name.as_ptr(), 1) } != 0 {
            return true;
        }
        last_error() != ERROR_FILE_NOT_FOUND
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

    /// Runs `f` while the calling thread impersonates ANONYMOUS LOGON (see
    /// [`PipeStream::write_all_as_anonymous`](super::PipeStream::write_all_as_anonymous)).
    #[cfg(feature = "test-support")]
    pub(crate) fn as_anonymous<R>(f: impl FnOnce() -> R) -> io::Result<R> {
        use windows_sys::Win32::Security::ImpersonateAnonymousToken;
        // SAFETY: the current thread's pseudo-handle; the impersonation
        // ends below.
        if unsafe { ImpersonateAnonymousToken(GetCurrentThread()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let value = f();
        // SAFETY: plain call; ends the impersonation started above.
        if unsafe { RevertToSelf() } == 0 {
            // Going on would run under the anonymous identity.
            std::process::abort();
        }
        Ok(value)
    }

    pub(crate) struct Stream {
        pipe: OwnedHandle,
        /// Manual-reset event for this handle's overlapped operations. One is
        /// enough: `&mut self` serializes reads and writes on one `Stream`.
        io_event: OwnedHandle,
        server: bool,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    impl Stream {
        fn new(pipe: OwnedHandle, server: bool) -> io::Result<Self> {
            Ok(Self { pipe, io_event: event(true)?, server, read_timeout: None, write_timeout: None })
        }

        pub(crate) fn connect(name: &str, timeout: Duration) -> io::Result<Self> {
            Self::connect_with(name, timeout, CLIENT_QOS)
        }

        pub(crate) fn connect_identify_only(name: &str, timeout: Duration) -> io::Result<Self> {
            Self::connect_with(name, timeout, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        }

        /// [`connect`](Self::connect) with the security quality of service
        /// flags `qos` (tests play clients that allow less).
        fn connect_with(name: &str, timeout: Duration, qos: u32) -> io::Result<Self> {
            let wide_name = wide(name);
            let deadline = Instant::now().checked_add(timeout);
            loop {
                // SAFETY: NUL-terminated name; the handle is taken over right
                // away.
                let pipe = unsafe {
                    owned_handle(CreateFileW(
                        wide_name.as_ptr(),
                        CLIENT_ACCESS,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | qos,
                        ptr::null_mut(),
                    ))
                };
                let code = match pipe {
                    Ok(pipe) => return Self::new(pipe, false),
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

        pub(crate) fn peer_process_account(&self) -> Option<String> {
            if !self.server {
                return None;
            }
            self.peer_pid().and_then(|pid| process_identity(pid).ok()).map(|(sid, _)| sid)
        }

        pub(crate) fn peer_token(&self) -> io::Result<PeerToken> {
            if !self.server {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "only the server can identify its peer"));
            }
            // SAFETY: valid server-side pipe handle. The thread runs with the
            // client's token until RevertToSelf below.
            if unsafe { ImpersonateNamedPipeClient(self.pipe.as_raw_handle()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut token: HANDLE = ptr::null_mut();
            // SAFETY: pseudo-handle of the current thread and a valid
            // out-pointer. OpenAsSelf: the access check uses the process's
            // own token, since an identification-level token cannot open
            // objects itself.
            let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &mut token) };
            let open_error = io::Error::last_os_error();
            // SAFETY: plain call; ends the impersonation started above.
            if unsafe { RevertToSelf() } == 0 {
                // Going on would run server code under the client's identity.
                std::process::abort();
            }
            if opened == 0 {
                return Err(open_error);
            }
            // SAFETY: OpenThreadToken succeeded, so `token` is a valid handle
            // that only we hold.
            let token = unsafe { OwnedHandle::from_raw_handle(token) };
            // A copy at the level the thread impersonated at, which is the
            // level the client allowed and its own token supported.
            if impersonation_level(&token)? < SecurityImpersonation {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the client allowed only identification, so its token may be one it does not hold",
                ));
            }
            Ok(PeerToken { user_sid: token_user_sid(&token)?, elevated: token_elevated(&token)? })
        }

        pub(crate) fn server_identity(&self) -> io::Result<ServerIdentity> {
            if self.server {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "only a client can identify the server"));
            }
            // The pipe's own security descriptor: readable through the
            // client handle (GENERIC_READ includes READ_CONTROL).
            let (owner_sid, owner_account) = handle_owner(self.pipe.as_raw_handle())?;
            let pid = self.peer_pid();
            // Unreadable for a standard user when the server is elevated or
            // another account: the owner alone decides then.
            let token = pid
                .and_then(|pid| process_identity(pid).ok())
                .map(|(user_sid, elevated)| PeerToken { user_sid, elevated });
            Ok(ServerIdentity { owner_sid, owner_account, pid, token })
        }

        pub(crate) fn available(&self) -> io::Result<usize> {
            let mut available = 0u32;
            // SAFETY: valid pipe handle; without a buffer only the byte count
            // is written. PeekNamedPipe never blocks.
            let ok = unsafe {
                PeekNamedPipe(
                    self.pipe.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut available,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                return Ok(available as usize);
            }
            match last_error() {
                ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA => {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "the other end closed the pipe"))
                }
                code => Err(os_error(code)),
            }
        }

        pub(crate) fn set_read_timeout(&mut self, timeout: Option<Duration>) {
            self.read_timeout = timeout;
        }

        pub(crate) fn set_write_timeout(&mut self, timeout: Option<Duration>) {
            self.write_timeout = timeout;
        }

        pub(crate) fn try_clone(&self) -> io::Result<Self> {
            Self::new(self.pipe.try_clone()?, self.server)
        }

        pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // Zero-length messages restart the read; they do not extend the
            // time it may take.
            let deadline = self.read_timeout.and_then(|timeout| Instant::now().checked_add(timeout));
            loop {
                let timeout = match deadline {
                    Some(deadline) => Some(remaining(deadline)?),
                    None => None,
                };
                let result = self.overlapped(timeout, |handle, overlapped| {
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
            self.overlapped(self.write_timeout, |handle, overlapped| {
                // SAFETY: `buf` holds `len` bytes and stays borrowed until
                // `overlapped` has waited for completion.
                unsafe { WriteFile(handle, buf.as_ptr(), len, ptr::null_mut(), overlapped) }
            })
        }

        /// Starts an overlapped operation with `start` and blocks until it
        /// completes, or for at most `timeout`: then the operation is
        /// cancelled and `TimedOut` returned. Returns the number of bytes
        /// transferred.
        fn overlapped(
            &self,
            timeout: Option<Duration>,
            start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
        ) -> io::Result<usize> {
            let handle = self.pipe.as_raw_handle();
            let mut overlapped = OVERLAPPED { hEvent: self.io_event.as_raw_handle(), ..Default::default() };
            if start(handle, &mut overlapped) == 0 {
                let code = last_error();
                if code != ERROR_IO_PENDING {
                    return Err(os_error(code));
                }
                if let Some(timeout) = timeout {
                    // SAFETY: valid event handle, set when the operation ends.
                    let woke = unsafe { WaitForSingleObject(self.io_event.as_raw_handle(), wait_millis(timeout)) };
                    if woke != WAIT_OBJECT_0 {
                        let wait_error = io::Error::last_os_error();
                        // SAFETY: cancels the operation started above; the
                        // wait below returns once it has finished, so nothing
                        // references `overlapped` (or the buffer) afterwards.
                        unsafe { CancelIoEx(handle, &overlapped) };
                        let mut transferred = 0;
                        // SAFETY: see above.
                        if unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, TRUE) } != 0 {
                            // It completed before the cancellation took hold.
                            return Ok(transferred as usize);
                        }
                        return Err(match last_error() {
                            ERROR_OPERATION_ABORTED if woke == WAIT_TIMEOUT => {
                                io::Error::new(io::ErrorKind::TimedOut, "pipe operation timed out")
                            }
                            ERROR_OPERATION_ABORTED => wait_error,
                            code => os_error(code),
                        });
                    }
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

    /// TokenImpersonationLevel of an impersonation token opened with
    /// TOKEN_QUERY.
    fn impersonation_level(token: &OwnedHandle) -> io::Result<SECURITY_IMPERSONATION_LEVEL> {
        let mut level: SECURITY_IMPERSONATION_LEVEL = 0;
        let mut returned = 0u32;
        // SAFETY: the buffer is a SECURITY_IMPERSONATION_LEVEL of exactly the
        // size passed.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenImpersonationLevel,
                (&raw mut level).cast(),
                size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(level)
    }

    /// Time left until `deadline`, or `TimedOut` once it has passed.
    fn remaining(deadline: Instant) -> io::Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe operation timed out"));
        }
        Ok(left)
    }

    /// A non-zero wait in milliseconds, below INFINITE.
    fn wait_millis(timeout: Duration) -> u32 {
        timeout.as_millis().clamp(1, u128::from(INFINITE - 1)) as u32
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
            let restricted = pipe_sddl(Some(&["S-1-5-21-1-2-3-1001", "S-1-5-18"]));
            assert!(!restricted.contains(";IU)"), "{restricted}");
            SecurityDescriptor::from_sddl(&restricted).unwrap();
            SecurityDescriptor::from_sddl(&pipe_sddl(Some(&[]))).unwrap();
        }

        #[test]
        fn restricted_pipes_admit_only_the_accounts_they_name() {
            if crate::admin::is_elevated() {
                return; // Administrators are admitted anyway.
            }
            let me = crate::admin::current_user_sid().unwrap();
            // As on an elevated engine's pipe, whose owner is the
            // Administrators group: this account is not the owner.
            let not_owner = |allowed: &[&str]| pipe_sddl(Some(allowed)).replace("(A;;GA;;;OW)", "");
            let name = super::super::full_name(&format!("fastdpi-restricted-test-{}", std::process::id()));
            let listener = Listener::bind_with(&name, &not_owner(&["S-1-5-21-1-2-3-1001"])).unwrap();
            // Refused by the system: the server never sees it.
            let err = Stream::connect(&name, Duration::from_secs(2)).err().expect("an account outside the list got in");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
            drop(listener);

            let name = super::super::full_name(&format!("fastdpi-restricted-test-me-{}", std::process::id()));
            let listener = Listener::bind_with(&name, &not_owner(&[&me])).unwrap();
            let server = thread::spawn(move || drop(listener.accept().unwrap()));
            Stream::connect(&name, Duration::from_secs(5)).unwrap();
            server.join().unwrap();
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
                // Known before anything is read, from the client's process.
                assert_eq!(stream.peer_process_account(), crate::admin::current_user_sid().ok());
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

        /// The DACL of the object behind `handle` (opened with READ_CONTROL)
        /// as SDDL.
        fn dacl_text(handle: HANDLE) -> String {
            use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
            use windows_sys::Win32::Security::Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
                SE_KERNEL_OBJECT,
            };
            use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: valid handle; only the descriptor is requested, a
            // LocalAlloc'd buffer freed below.
            let status = unsafe {
                GetSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut descriptor,
                )
            };
            assert_eq!(status, ERROR_SUCCESS);
            let mut text: *mut u16 = ptr::null_mut();
            // SAFETY: `descriptor` is valid; `text` receives a LocalAlloc'd
            // string, freed below.
            let ok = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut text,
                    ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0);
            // SAFETY: the API returned a NUL-terminated string.
            let sddl = unsafe { crate::win::from_wide_ptr(text) }.to_string_lossy().into_owned();
            // SAFETY: both were allocated by the APIs above, freed once.
            unsafe {
                LocalFree(text.cast());
                LocalFree(descriptor);
            }
            sddl
        }

        #[test]
        fn restricted_pipes_grant_no_group_of_users() {
            // Through the public constructor, elevated or not.
            let name = super::super::full_name(&format!("fastdpi-restricted-dacl-test-{}", std::process::id()));
            let listener = super::super::PipeListener::bind_restricted(&name, &["S-1-5-21-1-2-3-1001"]).unwrap();
            let server = thread::spawn(move || drop(listener.accept().unwrap()));
            // The owner (this account, or the Administrators group when
            // elevated) may open it.
            let client = Stream::connect(&name, Duration::from_secs(5)).unwrap();
            let sddl = dacl_text(client.pipe.as_raw_handle());
            server.join().unwrap();
            for group in [";IU)", ";AU)", ";WD)", ";BU)"] {
                assert!(!sddl.contains(group), "{sddl}");
            }
            assert!(sddl.contains(";S-1-5-21-1-2-3-1001)"), "{sddl}");
            let main = super::super::full_name(&format!("fastdpi-main-dacl-test-{}", std::process::id()));
            let listener = super::super::PipeListener::bind(&main).unwrap();
            let server = thread::spawn(move || drop(listener.accept().unwrap()));
            let client = Stream::connect(&main, Duration::from_secs(5)).unwrap();
            assert!(dacl_text(client.pipe.as_raw_handle()).contains(";IU)"), "the main pipe admits interactive users");
            server.join().unwrap();
        }

        #[test]
        fn clients_identify_the_server() {
            let name = super::super::full_name(&format!("fastdpi-identity-test-{}", std::process::id()));
            let listener = Listener::bind(&name, None).unwrap();
            let server = thread::spawn(move || {
                let stream = listener.accept().unwrap();
                let err = stream.server_identity().unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            });
            let client = Stream::connect(&name, Duration::from_secs(5)).unwrap();
            let identity = client.server_identity().unwrap();
            let me = crate::admin::current_user_sid().unwrap();
            let elevated = crate::admin::is_elevated();
            // An elevated server names the Administrators group as owner.
            let owner = if elevated { super::super::ADMINISTRATORS_SID } else { me.as_str() };
            assert_eq!(identity.owner_sid, owner);
            assert_eq!(identity.pid, Some(std::process::id()));
            assert_eq!(identity.token, Some(PeerToken { user_sid: me.clone(), elevated }));
            server.join().unwrap();
        }

        /// A server that serves one client: reads a few bytes, then says
        /// who [`Stream::peer_token`] takes the client for.
        fn identify_one(name: &str) -> thread::JoinHandle<io::Result<PeerToken>> {
            let listener = Listener::bind(name, None).unwrap();
            thread::spawn(move || {
                let mut stream = listener.accept()?;
                let mut buf = [0u8; 4];
                stream.read(&mut buf)?;
                stream.peer_token()
            })
        }

        fn pipe_name(tag: &str) -> String {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            super::super::full_name(&format!("fastdpi-{tag}-test-{}-{n}", std::process::id()))
        }

        #[test]
        fn clients_are_identified_by_the_token_they_hold() {
            let name = pipe_name("peer");
            let server = identify_one(&name);
            let mut client = Stream::connect(&name, Duration::from_secs(5)).unwrap();
            client.write(b"ping").unwrap();
            let me = crate::admin::current_user_sid().unwrap();
            assert_eq!(
                server.join().unwrap().unwrap(),
                PeerToken { user_sid: me, elevated: crate::admin::is_elevated() }
            );
        }

        #[test]
        fn clients_that_allow_only_identification_are_not_identified() {
            for qos in [
                SECURITY_SQOS_PRESENT | windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION,
                SECURITY_SQOS_PRESENT
                    | windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION
                    | SECURITY_CONTEXT_TRACKING,
            ] {
                let name = pipe_name("identification");
                let server = identify_one(&name);
                let mut client = Stream::connect_with(&name, Duration::from_secs(5), qos).unwrap();
                client.write(b"ping").unwrap();
                let err = server.join().unwrap().unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{qos:#x}: {err}");
            }
            let name = pipe_name("identification");
            let server = identify_one(&name);
            let mut client = Stream::connect_identify_only(&name, Duration::from_secs(5)).unwrap();
            client.write(b"ping").unwrap();
            assert_eq!(server.join().unwrap().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }

        /// Identification-level tokens any program can get: this process's
        /// own, copied at that level, and the elevated linked token of an
        /// administrator account running without elevation (when there is
        /// one: the attack the server must not fall for).
        fn borrowed_tokens() -> Vec<(&'static str, OwnedHandle)> {
            use windows_sys::Win32::Security::{
                DuplicateTokenEx, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_LINKED_TOKEN,
                TokenImpersonation, TokenLinkedToken,
            };
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
            let mut tokens = Vec::new();
            let mut own: HANDLE = ptr::null_mut();
            // SAFETY: pseudo-handle of this process; `own` receives a handle.
            assert_ne!(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut own) }, 0);
            // SAFETY: the call succeeded, so `own` is a handle only we hold.
            let own = unsafe { OwnedHandle::from_raw_handle(own) };
            let mut copy: HANDLE = ptr::null_mut();
            // SAFETY: valid token handle opened with TOKEN_DUPLICATE; `copy`
            // receives a new handle.
            let ok = unsafe {
                DuplicateTokenEx(
                    own.as_raw_handle(),
                    TOKEN_IMPERSONATE | TOKEN_QUERY,
                    ptr::null(),
                    SecurityIdentification,
                    TokenImpersonation,
                    &mut copy,
                )
            };
            assert_ne!(ok, 0);
            // SAFETY: the call succeeded, so `copy` is a handle only we hold.
            tokens.push(("own token at identification level", unsafe { OwnedHandle::from_raw_handle(copy) }));
            let mut linked = TOKEN_LINKED_TOKEN { LinkedToken: ptr::null_mut() };
            let mut returned = 0u32;
            // SAFETY: the buffer is a TOKEN_LINKED_TOKEN of exactly the size
            // passed; on success it holds a new handle.
            let ok = unsafe {
                GetTokenInformation(
                    own.as_raw_handle(),
                    TokenLinkedToken,
                    (&raw mut linked).cast(),
                    size_of::<TOKEN_LINKED_TOKEN>() as u32,
                    &mut returned,
                )
            };
            if ok != 0 && !linked.LinkedToken.is_null() {
                // SAFETY: the call succeeded, so the handle is ours.
                tokens.push(("linked token", unsafe { OwnedHandle::from_raw_handle(linked.LinkedToken) }));
            }
            tokens
        }

        #[test]
        fn tokens_a_client_only_borrowed_are_not_believed() {
            use windows_sys::Win32::Foundation::ERROR_BAD_IMPERSONATION_LEVEL;
            use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
            use windows_sys::Win32::System::Threading::SetThreadToken;
            for (what, token) in borrowed_tokens() {
                let name = pipe_name("borrowed");
                let server = identify_one(&name);
                // Dynamic tracking: the token the thread impersonates when
                // it writes is the one the server sees.
                let qos = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING;
                let mut client = Stream::connect_with(&name, Duration::from_secs(5), qos).unwrap();
                // SAFETY: the current thread and a valid impersonation token
                // handle; reverted right after the write.
                assert_ne!(unsafe { SetThreadToken(ptr::null(), token.as_raw_handle()) }, 0, "{what}");
                let written = client.write(b"ping");
                // SAFETY: plain call; ends the impersonation started above.
                assert_ne!(unsafe { RevertToSelf() }, 0);
                match written {
                    // Current Windows versions refuse to capture it at all.
                    Err(e) if e.raw_os_error() == Some(ERROR_BAD_IMPERSONATION_LEVEL as i32) => {
                        drop(client);
                        assert!(server.join().unwrap().is_err(), "{what}: nothing was read");
                    }
                    Err(e) => panic!("{what}: {e}"),
                    // Where they do not, the server refuses to believe it.
                    Ok(_) => {
                        let err = server.join().unwrap().expect_err(what);
                        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{what}: {err}");
                    }
                }
            }
        }

        #[test]
        fn standard_users_cannot_create_protected_names() {
            if crate::admin::is_elevated() {
                return; // Administrators may create them.
            }
            let name = format!(r"\\.\pipe\ProtectedPrefix\Administrators\fastdpi-test-{}", std::process::id());
            let err = Listener::bind(&name, None).err().expect("a standard user created a protected pipe");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{PeerToken, ServerIdentity};
    use std::io;
    use std::time::Duration;

    /// Uninhabited: no listener can exist on this platform.
    pub(crate) enum Listener {}
    /// Uninhabited: no stream can exist on this platform.
    pub(crate) enum Stream {}

    #[cfg(feature = "test-support")]
    pub(crate) fn as_anonymous<R>(_: impl FnOnce() -> R) -> io::Result<R> {
        Err(crate::unsupported())
    }

    impl Listener {
        pub(crate) fn bind(_: &str, _: Option<&[&str]>) -> io::Result<Self> {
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
        pub(crate) fn connect_identify_only(_: &str, _: Duration) -> io::Result<Self> {
            Err(crate::unsupported())
        }
        pub(crate) fn peer_pid(&self) -> Option<u32> {
            match *self {}
        }
        pub(crate) fn peer_process_account(&self) -> Option<String> {
            match *self {}
        }
        pub(crate) fn peer_token(&self) -> io::Result<PeerToken> {
            match *self {}
        }
        pub(crate) fn server_identity(&self) -> io::Result<ServerIdentity> {
            match *self {}
        }
        pub(crate) fn available(&self) -> io::Result<usize> {
            match *self {}
        }
        pub(crate) fn set_read_timeout(&mut self, _: Option<Duration>) {
            match *self {}
        }
        pub(crate) fn set_write_timeout(&mut self, _: Option<Duration>) {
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
    fn only_account_sids_are_admitted_to_restricted_pipes() {
        for sid in [
            "S-1-5-18",
            "S-1-5-20",
            "S-1-5-21-1004336348-1177238915-682003330-1001",
            "s-1-5-21-1-2-3-500",
            "S-1-12-1-1234567890-1234567890-1234567890-1234567890",
        ] {
            assert!(is_account_sid(sid), "{sid}");
        }
        for text in [
            "",
            "S-1-",
            "S-1-5--1",
            "S-1-5-x",
            "BA",
            "S-1-5-21)(A;;GA;;;WD",
            "S-1-5-18 ",
            // Groups: their members would all get in.
            "S-1-1-0",
            "S-1-5-4",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-32-544",
            "S-1-5-21-1",
        ] {
            assert!(!is_account_sid(text), "{text}");
        }
        for bad in ["S-1-5-21)(A;;GA;;;WD", "S-1-1-0"] {
            let err = PipeListener::bind_restricted("fastdpi-never-bound", &[bad]).err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
    }

    #[test]
    fn protected_names_stay_in_the_protected_prefix() {
        assert!(PIPE_NAME.starts_with(PROTECTED_PREFIX));
        assert!(is_protected_name(PIPE_NAME));
        assert!(is_protected_name(r"ProtectedPrefix\Administrators\fastdpi-it-1"));
        assert!(is_protected_name(r"\\.\pipe\protectedprefix\ADMINISTRATORS\x.y"));
        for name in [
            "fastdpi",
            r"\\.\pipe\fastdpi",
            r"ProtectedPrefix\Administrators\",
            r"ProtectedPrefix\Administrators\..",
            r"ProtectedPrefix\Administrators\. .",
            r"ProtectedPrefix\Administrators\..\..\fastdpi",
            r"ProtectedPrefix\Administrators\a/../../b",
            r"ProtectedPrefix\Administrators\sub\x",
            "ProtectedPrefix\\Administrators\\x\0y",
            r"\\?\pipe\ProtectedPrefix\Administrators\x",
            r"\\host\pipe\ProtectedPrefix\Administrators\x",
            r"ProtectedPrefix\Administratorsx",
            "ProtectedPrefix\\Administr\u{e9}",
        ] {
            assert!(!is_protected_name(name), "{name}");
        }
    }

    #[test]
    fn bare_names_get_the_pipe_prefix() {
        assert_eq!(full_name("fastdpi"), r"\\.\pipe\fastdpi");
        assert_eq!(full_name(r"ProtectedPrefix\Administrators\fastdpi"), PIPE_NAME);
        assert_eq!(full_name(PIPE_NAME), PIPE_NAME);
    }

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const OTHER: &str = "S-1-5-21-1-2-3-1002";

    fn server(owner: &str, token: Option<(&str, bool)>) -> ServerIdentity {
        ServerIdentity {
            owner_sid: owner.into(),
            owner_account: None,
            pid: Some(42),
            token: token.map(|(sid, elevated)| PeerToken { user_sid: sid.into(), elevated }),
        }
    }

    fn client(sid: &str, elevated: bool) -> PeerToken {
        PeerToken { user_sid: sid.into(), elevated }
    }

    #[test]
    fn servers_owned_by_system_or_administrators_are_trusted() {
        for owner in [ADMINISTRATORS_SID, SYSTEM_SID, "s-1-5-32-544"] {
            for me in [client(USER, false), client(USER, true)] {
                // Unreadable token (the usual case for a standard user).
                assert_eq!(judge_server(&server(owner, None), &me), Ok(()), "{owner} {me:?}");
                assert_eq!(judge_server(&server(owner, Some((USER, true))), &me), Ok(()));
                assert_eq!(judge_server(&server(owner, Some((SYSTEM_SID, false))), &me), Ok(()));
            }
        }
    }

    #[test]
    fn squatters_are_not_trusted() {
        // Another account created the name.
        let err = judge_server(&server(OTHER, None), &client(USER, false)).unwrap_err();
        assert!(err.contains(OTHER), "{err}");
        assert!(judge_server(&server(OTHER, Some((OTHER, false))), &client(USER, true)).is_err());
        // A trusted pipe served by a non-elevated process of someone else.
        let err = judge_server(&server(ADMINISTRATORS_SID, Some((OTHER, false))), &client(USER, false)).unwrap_err();
        assert!(err.contains("pid 42") && err.contains("not elevated"), "{err}");
    }

    #[test]
    fn same_account_servers_only_satisfy_clients_without_elevation() {
        let mine = server(USER, Some((USER, false)));
        assert_eq!(judge_server(&mine, &client(USER, false)), Ok(()));
        assert_eq!(judge_server(&server(USER, None), &client(USER, false)), Ok(()));
        // An elevated client never trusts a non-elevated program, even one
        // running as the same account.
        assert!(judge_server(&mine, &client(USER, true)).is_err());
        assert!(judge_server(&server(ADMINISTRATORS_SID, Some((USER, false))), &client(USER, true)).is_err());
    }
}
