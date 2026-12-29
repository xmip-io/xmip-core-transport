//! A caller's turn on a Receive Location, bounded whole: every read of the
//! turn waits only what is left of one span from when the turn began (open
//! problem 69; ADR-0018, amendment 2026-11-14).
//!
//! A Receive Location takes its callers' turns one after another on one
//! thread ([`crate::serving`]), and until 2026-11-14 only each read of a
//! turn was bounded — by the Location's `timeout`, or not at all where it
//! sets none. A caller that sent half a request head and stopped held the
//! turn for as long as a read waits, for good where it waits as long as it
//! takes, and one that sent a byte inside each read's wait held it as long
//! as it liked; every other caller waited behind it.
//!
//! Now the serving wait hands every connection it accepts to its technology
//! as a [`Within`], and gives it a deadline before each turn: the turn's
//! span from now, the node's `[tuning] receive_turn`, a minute by default
//! ([`crate::serving::TURN`]). A read of the turn waits at most what is left
//! of it, where that is less than the Location's own wait, and a read once
//! the deadline passed, or once a read was cut at it, answers `TimedOut`
//! without reading: the turn ends as
//! any failure of the caller's own does, the caller turned away and the
//! others served ([`crate::turned`]). The Location's own wait still bounds
//! each read; the turn bounds them all together. Between turns the socket
//! waits as the Location says.
//!
//! The cost is one `setsockopt` for each read whose wait the turn shortens
//! — none where the Location's own wait ends a read before the turn would —
//! and one to put the Location's wait back once it was shortened.
//!
//! A connection whose TLS the node's guard terminated is a [`Within`] too:
//! its session is read through the same turn, every read of its socket
//! bounded by it, and its content is what the technology reads.

#[cfg(feature = "tls")]
mod guarded;

use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use xcore::clock::{between, nanos};
use xcore::lock::Locked;
use xcore::{Clock, SystemClock};

use crate::error::{Result, classify};

/// The operating system's clock, for a connection no serving wait handed
/// the node's: it is never given a turn, and a protocol on it counts its
/// own spans on this.
static SYSTEM: LazyLock<Arc<dyn Clock>> = LazyLock::new(|| Arc::new(SystemClock));

/// A connection a Receive Location serves: read within the turn its serving
/// wait gives it, and as its socket says between turns.
#[derive(Debug)]
pub struct Within {
    line: Line,
    /// What its handshake proved of the client, under the names the
    /// identity gates read: nothing for a connection in the clear.
    proved: Vec<(String, String)>,
    held: Held,
}

/// What a connection's content is read from.
#[derive(Debug)]
enum Line {
    Clear(Timed),
    #[cfg(feature = "tls")]
    Guarded(Box<guarded::Guarded>),
}

/// The socket, each read of it within the turn.
#[derive(Debug)]
struct Timed {
    stream: TcpStream,
    deadline: Deadline,
}

/// Whether a connection's session holds content its socket's readiness
/// cannot say is there: read by the serving wait before it waits.
#[derive(Clone, Debug, Default)]
pub(crate) struct Held(Arc<AtomicBool>);

impl Held {
    pub(crate) fn content(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// When the turn a connection is in ends: given by the serving wait before
/// each turn and taken back after it, and read by every read of the
/// connection, wherever in a technology's readers the connection sits. The
/// turn is counted on the monotonic reading of the Clock the serving wait
/// was handed, the node's (ADR-0068, amendment 2026-11-15), so a test steps
/// it past the turn with no sleep.
#[derive(Clone)]
pub(crate) struct Deadline {
    turning: Arc<Mutex<Turning>>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Deadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Deadline").field(&self.turning).finish()
    }
}

#[derive(Debug, Default)]
struct Turning {
    /// When the turn ends, as the clock reads it, and the span it was
    /// given: `None` between turns.
    until: Option<(i128, Duration)>,
    /// The Location's own wait on a read; `None` waits as long as it takes.
    wait: Option<Duration>,
    /// Whether the socket waits less than the Location's own wait now: the
    /// last read was given what was left of its turn.
    shortened: bool,
}

impl Deadline {
    /// A turn of `span` from now, each of its reads waiting at most `wait`,
    /// the Location's own.
    pub(crate) fn begin(&self, span: Duration, wait: Option<Duration>) {
        let until = self.clock.monotonic_nanos().saturating_add(nanos(span));
        let mut turning = self.turning.locked();
        turning.until = Some((until, span));
        turning.wait = wait;
    }

    /// The turn over: a read waits as the Location says again.
    pub(crate) fn end(&self) {
        self.turning.locked().until = None;
    }
}

impl Within {
    /// `stream`, read as its socket says: what a technology accepting one
    /// connection alone, as a far end does, reads it through. No serving
    /// wait gives it a turn; its clock is the operating system's.
    #[must_use]
    pub fn new(stream: TcpStream) -> Self {
        Self::timed_by(stream, &SYSTEM)
    }

    /// `stream`, read as its socket says until a serving wait gives it a
    /// turn, counted on `clock`: what [`crate::serving::Serving`] hands
    /// every connection it accepts, with the Clock it was handed.
    pub(crate) fn timed_by(stream: TcpStream, clock: &Arc<dyn Clock>) -> Self {
        Self {
            line: Line::Clear(Timed::by(stream, clock)),
            proved: Vec::new(),
            held: Held::default(),
        }
    }

    /// The connection `guarded`, whose handshake `proved` who its client
    /// is, as [`Within::timed_by`] reads one in the clear.
    #[cfg(feature = "tls")]
    pub(crate) fn guarded(
        guarded: tls::GuardedServer,
        proved: Vec<(String, String)>,
        clock: &Arc<dyn Clock>,
    ) -> Self {
        let held = Held::default();
        let session =
            guarded::Guarded::new(guarded, |tcp| Timed::by(tcp, clock), Arc::clone(&held.0));
        Self {
            line: Line::Guarded(Box::new(session)),
            proved,
            held,
        }
    }

    fn timed(&self) -> &Timed {
        match &self.line {
            Line::Clear(timed) => timed,
            #[cfg(feature = "tls")]
            Line::Guarded(guarded) => guarded.timed(),
        }
    }

    /// What its handshake proved of the client, under the names the identity
    /// gates read (`context::property`): nothing in the clear.
    #[must_use]
    pub fn proved(&self) -> &[(String, String)] {
        &self.proved
    }

    /// Whether its session holds content no readiness says is there.
    pub(crate) fn held(&self) -> Held {
        self.held.clone()
    }

    /// The socket: its readiness, its peer, a clone an answer is written on.
    #[must_use]
    pub fn socket(&self) -> &TcpStream {
        &self.timed().stream
    }

    /// The deadline its serving wait gives it.
    pub(crate) fn deadline(&self) -> &Deadline {
        &self.timed().deadline
    }

    /// The Clock its turns are counted on, its serving wait's: what a
    /// protocol on the connection counts its own spans on — HTTP/2's frames
    /// in a span.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.deadline().clock
    }

    /// This connection as a buffered reader, read within its turn, and a
    /// writer on a clone of its socket, as `socket::split` splits one.
    ///
    /// # Errors
    /// Where the socket could not be cloned, or the connection is guarded:
    /// what is written past its session would go in the clear.
    pub fn split(self) -> Result<(BufReader<Self>, TcpStream)> {
        #[cfg(feature = "tls")]
        if matches!(self.line, Line::Guarded(_)) {
            return Err(crate::TransportError::permanent(
                "a guarded connection is written through its session alone",
            ));
        }
        let writer = self
            .socket()
            .try_clone()
            .map_err(|e| classify("cloning the connection", &e))?;
        Ok((BufReader::new(self), writer))
    }

    /// Whether the caller said anything, what it said left there, waited for
    /// within the turn as any read is: false where it closed without a word.
    ///
    /// # Errors
    /// As a read: the turn passed, or the socket failed.
    pub fn spoken(&mut self) -> io::Result<bool> {
        match &mut self.line {
            Line::Clear(timed) => timed.spoken(),
            #[cfg(feature = "tls")]
            Line::Guarded(guarded) => guarded.spoken(),
        }
    }
}

impl Timed {
    /// `stream`, its turns counted on `clock`.
    fn by(stream: TcpStream, clock: &Arc<dyn Clock>) -> Self {
        Self {
            stream,
            deadline: Deadline {
                turning: Arc::default(),
                clock: Arc::clone(clock),
            },
        }
    }

    fn spoken(&self) -> io::Result<bool> {
        self.bounded()?;
        let peeked = self.stream.peek(&mut [0u8; 1]).map_err(|e| self.past(e))?;
        Ok(peeked > 0)
    }

    /// The socket's next read given what it may wait: what is left of the
    /// turn where that ends it before the Location's own wait would, the
    /// Location's wait put back where a read before was given less, and
    /// nothing at all once the turn passed.
    fn bounded(&self) -> io::Result<()> {
        let mut turning = self.deadline.turning.locked();
        let wait = turning.wait;
        let shortened = match turning.until {
            Some((until, span)) => {
                let left = between(self.deadline.clock.monotonic_nanos(), until);
                if left.is_zero() {
                    return Err(passed(span));
                }
                // Where the Location's own wait ends the read first, the
                // socket waits as it is.
                wait.is_none_or(|wait| left < wait).then_some(left)
            }
            None => None,
        };
        let put_back = turning.shortened;
        turning.shortened = shortened.is_some();
        drop(turning);
        // Set with the lock let go: a set that fails fails the read, and
        // the caller's connection with it.
        match shortened {
            Some(left) => self.stream.set_read_timeout(Some(left)),
            None if put_back => self.stream.set_read_timeout(wait),
            None => Ok(()),
        }
    }

    /// `error`, said as the turn's end where the read waited out what was
    /// left of its turn, and the turn ended there: the socket's clock may
    /// end a wait a few milliseconds before this one's, and a turn said to
    /// have passed reads nothing more.
    fn past(&self, error: io::Error) -> io::Error {
        if !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
            return error;
        }
        let mut turning = self.deadline.turning.locked();
        let span = match turning.until {
            Some((_, span)) if turning.shortened => {
                turning.until = Some((self.deadline.clock.monotonic_nanos(), span));
                Some(span)
            }
            _ => None,
        };
        drop(turning);
        span.map_or(error, passed)
    }
}

/// A turn of `span` that passed.
fn passed(span: Duration) -> io::Error {
    io::Error::new(
        ErrorKind::TimedOut,
        format!("the caller's turn passed its {} ms", span.as_millis()),
    )
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.bounded()?;
        self.stream.read(buffer).map_err(|e| self.past(e))
    }
}

impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Read for Within {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match &mut self.line {
            Line::Clear(timed) => timed.read(buffer),
            #[cfg(feature = "tls")]
            Line::Guarded(guarded) => guarded.read(buffer),
        }
    }
}

impl Write for Within {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match &mut self.line {
            Line::Clear(timed) => timed.write(buffer),
            #[cfg(feature = "tls")]
            Line::Guarded(guarded) => guarded.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.line {
            Line::Clear(timed) => timed.flush(),
            #[cfg(feature = "tls")]
            Line::Guarded(guarded) => guarded.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use xcore::clock::Stepped;

    use super::*;
    use crate::socket::{accept_tcp, bind_tcp, connect_tcp};

    const WAIT: Option<Duration> = Some(Duration::from_secs(2));

    /// A connection accepted with `wait` on its reads, and its peer.
    fn connected(wait: Option<Duration>) -> (Within, TcpStream) {
        let (listener, address) = bind_tcp("127.0.0.1:0").expect("bound");
        let peer = connect_tcp(&address, WAIT).expect("connected");
        let (stream, _) = accept_tcp(&listener, wait).expect("accepted");
        (Within::new(stream), peer)
    }

    #[test]
    fn a_turn_counts_on_its_clock_its_reads_given_what_is_left_and_none_once_it_passed() {
        let clock = Arc::new(Stepped::default());
        let handed: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let (within, mut peer) = connected(WAIT);
        let mut within =
            Within::timed_by(within.socket().try_clone().expect("its socket"), &handed);
        within.deadline().begin(Duration::from_secs(60), WAIT);
        peer.write_all(b"xy").expect("sent");
        clock.pass(Duration::from_secs(59));
        let mut buffer = [0u8; 1];
        assert_eq!(within.read(&mut buffer).expect("within the turn"), 1);
        // A second of the turn is left: the socket waits that, not its two.
        let given = within.socket().read_timeout().expect("its wait");
        assert_eq!(given, Some(Duration::from_secs(1)));

        clock.pass(Duration::from_secs(1));
        let passed = within.read(&mut buffer).expect_err("the turn passed");
        assert_eq!(passed.kind(), ErrorKind::TimedOut, "{passed}");
        assert!(passed.to_string().contains("60000 ms"), "{passed}");
        // Between turns the byte that waited is read, as the socket says.
        within.deadline().end();
        assert_eq!(within.read(&mut buffer).expect("read"), 1);
        assert_eq!(within.socket().read_timeout().expect("its wait"), WAIT);
    }

    #[test]
    fn a_read_past_the_turn_is_cut_and_the_next_turn_waits_as_the_socket_says() {
        let (mut within, mut peer) = connected(WAIT);
        within.deadline().begin(Duration::from_millis(100), WAIT);
        let began = Instant::now();
        let mut buffer = [0u8; 8];
        let cut = within.read(&mut buffer).expect_err("nothing sent");
        let waited = began.elapsed();
        assert_eq!(cut.kind(), ErrorKind::TimedOut, "{cut}");
        assert!(cut.to_string().contains("turn"), "{cut}");
        assert!(waited >= Duration::from_millis(90), "{waited:?}");
        assert!(waited < Duration::from_millis(1500), "{waited:?}");
        // Past the deadline nothing is read, though something waits.
        peer.write_all(b"x").expect("sent");
        let again = within.read(&mut buffer).expect_err("the turn passed");
        assert_eq!(again.kind(), ErrorKind::TimedOut, "{again}");
        within.deadline().end();
        assert_eq!(within.read(&mut buffer).expect("read"), 1);
        assert_eq!(within.socket().read_timeout().expect("its wait"), WAIT);
    }

    #[test]
    fn a_read_that_waited_out_its_turn_ends_the_turn_though_the_socket_woke_early() {
        let (within, _peer) = connected(WAIT);
        within.deadline().begin(Duration::from_secs(1), WAIT);
        within
            .timed()
            .bounded()
            .expect("a second of the turn is left");
        // The socket's wait ends, as Windows' may, before the turn's clock.
        let cut = within.timed().past(io::Error::from(ErrorKind::TimedOut));
        assert!(cut.to_string().contains("turn"), "{cut}");
        let again = within.timed().bounded().expect_err("the turn passed");
        assert_eq!(again.kind(), ErrorKind::TimedOut, "{again}");
    }

    #[test]
    fn a_turn_the_locations_wait_ends_first_leaves_the_socket_as_it_is() {
        let wait = Some(Duration::from_millis(300));
        let (mut within, mut peer) = connected(wait);
        within.deadline().begin(Duration::from_secs(60), wait);
        peer.write_all(b"x").expect("sent");
        let mut buffer = [0u8; 8];
        assert_eq!(within.read(&mut buffer).expect("read"), 1);
        assert_eq!(within.socket().read_timeout().expect("its wait"), wait);
        assert!(!within.deadline().turning.locked().shortened);
    }

    #[test]
    fn a_location_that_waits_as_long_as_it_takes_is_waited_on_only_its_turn() {
        let (mut within, mut peer) = connected(None);
        within.deadline().begin(Duration::from_secs(60), None);
        peer.write_all(b"xy").expect("sent");
        let mut buffer = [0u8; 1];
        assert!(within.spoken().expect("peeked"));
        assert_eq!(within.read(&mut buffer).expect("read"), 1);
        let given = within.socket().read_timeout().expect("its wait");
        assert!(given.is_some_and(|given| given <= Duration::from_secs(60)));
        within.deadline().end();
        assert_eq!(within.read(&mut buffer).expect("read"), 1);
        assert_eq!(within.socket().read_timeout().expect("its wait"), None);
    }
}
