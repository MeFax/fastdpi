//! Byte-stream named pipes for the daemon control channel.
//!
//! The server pipe gets a DACL allowing SYSTEM and Administrators full
//! access and interactive users read/write
//! (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`), so a non-elevated
//! `fastdpi on/off/status` can control an elevated daemon. Remote clients
//! are rejected (PIPE_REJECT_REMOTE_CLIENTS).

use std::io;
use std::time::Duration;

/// Default control pipe name.
pub const PIPE_NAME: &str = r"\\.\pipe\fastdpi";

/// Listening side. Each `accept` creates a fresh pipe instance and waits for
/// one client (ConnectNamedPipe), so a server can loop over `accept` and
/// hand connections to threads.
pub struct PipeListener {
    // implementation-defined
    _private: (),
}

impl PipeListener {
    /// Fails with `AddrInUse` if another server already owns `name`
    /// (FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance).
    pub fn bind(name: &str) -> io::Result<PipeListener> {
        let _ = name;
        todo!("fastdpi-sys: PipeListener::bind")
    }

    /// Blocks until a client connects.
    pub fn accept(&self) -> io::Result<PipeStream> {
        todo!("fastdpi-sys: PipeListener::accept")
    }

    /// Unblocks a pending `accept` (it returns an error) — used on shutdown.
    pub fn close(&self) {
        todo!("fastdpi-sys: PipeListener::close")
    }
}

/// A connected pipe (either side). Implements Read + Write; dropping
/// disconnects.
pub struct PipeStream {
    // implementation-defined
    _private: (),
}

impl PipeStream {
    /// Connects to a server, waiting up to `timeout` for a free instance.
    /// `NotFound` when no server is running.
    pub fn connect(name: &str, timeout: Duration) -> io::Result<PipeStream> {
        let _ = (name, timeout);
        todo!("fastdpi-sys: PipeStream::connect")
    }

    /// PID of the process on the other end (GetNamedPipeClientProcessId /
    /// ServerProcessId).
    pub fn peer_pid(&self) -> Option<u32> {
        todo!("fastdpi-sys: PipeStream::peer_pid")
    }

    /// Independent handle to the same pipe (DuplicateHandle), for a
    /// reader/writer thread split.
    pub fn try_clone(&self) -> io::Result<PipeStream> {
        todo!("fastdpi-sys: PipeStream::try_clone")
    }
}

impl io::Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let _ = buf;
        todo!("fastdpi-sys: PipeStream::read")
    }
}

impl io::Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = buf;
        todo!("fastdpi-sys: PipeStream::write")
    }
    fn flush(&mut self) -> io::Result<()> {
        todo!("fastdpi-sys: PipeStream::flush")
    }
}
