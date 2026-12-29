//! A connection a Receive Location serves in TLS: its session read through
//! the socket's turn ([`super::Timed`]), so a record that comes a byte at a
//! time is cut where a request that does is.

use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::Timed;

/// The session, and whether it holds what no readiness of its socket says.
pub(super) struct Guarded {
    session: tls::GuardedServer<Timed>,
    held: Arc<AtomicBool>,
}

impl std::fmt::Debug for Guarded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guarded")
            .field("socket", &self.session.sock)
            .finish_non_exhaustive()
    }
}

impl Guarded {
    /// `guarded`, its handshake finished, its socket read through `timed`;
    /// `held` is kept saying whether it holds content no read has taken.
    pub(super) fn new(
        guarded: tls::GuardedServer,
        timed: impl FnOnce(TcpStream) -> Timed,
        held: Arc<AtomicBool>,
    ) -> Self {
        let mut made = Self {
            session: tls::guarded_through(guarded, timed),
            held,
        };
        made.told();
        made
    }

    pub(super) const fn timed(&self) -> &Timed {
        &self.session.sock
    }

    /// Whether the client sent any content, left there, waiting for it:
    /// false where it closed.
    pub(super) fn spoken(&mut self) -> io::Result<bool> {
        let spoken = match self.session.fill_buf() {
            Ok(content) => Ok(!content.is_empty()),
            Err(failed) if failed.kind() == ErrorKind::UnexpectedEof => Ok(false),
            Err(failed) => Err(failed),
        };
        self.told();
        spoken
    }

    fn told(&mut self) {
        let held = self.session.conn.process_new_packets();
        let held = held.is_ok_and(|state| state.plaintext_bytes_to_read() > 0);
        self.held.store(held, Ordering::Release);
    }
}

impl Read for Guarded {
    /// A client that closes its socket without closing its session first, as
    /// many do, reads as one that closed: what a Receive Location serves
    /// says itself where an exchange ends.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.session.read(buffer);
        self.told();
        match read {
            Err(failed) if failed.kind() == ErrorKind::UnexpectedEof => Ok(0),
            read => read,
        }
    }
}

impl Write for Guarded {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.session.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.session.flush()
    }
}

impl Drop for Guarded {
    /// The client told the session closed, where its socket takes the word
    /// now: nothing waits on a client that reads nothing.
    fn drop(&mut self) {
        self.session.conn.send_close_notify();
        if self.timed().stream.set_nonblocking(true).is_ok() {
            drop(self.session.flush());
        }
    }
}
