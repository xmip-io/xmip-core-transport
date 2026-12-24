//! Failure, and the one fact resilience needs from it.

use std::{fmt, io};

xcore::declare_retryable_error!(
    /// A transport failure.
    ///
    /// `retryable` mirrors `XMIP_IS_RETRYABLE`: it is a property **of the
    /// failure**, not of the call site, so `xmip-core-resilience` can decide
    /// what to do without knowing which implementation produced it. The shape
    /// is `xcore::Failure`'s, declared once in `xmip-core`; this crate names
    /// it so its dependencies' errors convert into it, and it converts into
    /// `xcore::Failure` — the failure the guards judge — retryable as it was.
    TransportError
);

pub type Result<T> = std::result::Result<T, TransportError>;

/// Classify an I/O failure.
///
/// A blip is retryable, and so is a refused permission; a missing file is
/// not. Getting this wrong is how a platform either gives up too early or
/// retries forever.
///
/// A refused permission was permanent until 2026-12-08, and a Send Port
/// that met one gave up at its first try whatever retry it declared. It is
/// tried again within the Port's own bounded attempts, as the send ports of
/// the integration platforms Xmip replaces retry every send failure: one
/// that lasts costs those attempts and ends Failed, where an operator's
/// Retry acts on it. On Windows the same refusal, `ERROR_ACCESS_DENIED`, also says a
/// file is pending delete or a folder is held a moment by a scanner, which
/// pass; and a write the operating system refuses is how a run as local
/// processes meets a firewall, the System Tests' strike on a Send Port's
/// folder (ADR-0028, amendment 2026-12-08). No receive asks again at once
/// for it: a listener is bound as its Location opens, where a refusal
/// refuses the node's start (`crate::kept`), a refused accept is that one
/// caller's, and a polled receive that may mend backs off.
///
/// A [`TransportError`] an `io::Error` carries — a body's fetch failed, and
/// its reader handed the failure on as `std::io::Read` must — is judged
/// already, where it was met: it keeps its judgment and its message, said
/// from `context`. Until 2026-11-19 it was judged by its kind, `Other`, so
/// every one came back permanent and its own judgment stayed in its text.
#[must_use]
pub fn classify(context: &str, error: &io::Error) -> TransportError {
    crate::turned::reading();
    if let Some(judged) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TransportError>())
    {
        return judged.clone().at(context);
    }
    crate::refusal::met(error.kind());
    TransportError {
        message: format!("{context}: {}", said(error)),
        retryable: passes(error.kind())
            || error.kind() == io::ErrorKind::PermissionDenied
            || exhausted(error),
    }
}

/// Whether a failure of this kind may pass on a second attempt: a blip, a
/// timeout, a reset, a refusal, a port not yet free, a peer gone — its
/// pipe broken, its socket no longer connected.
///
/// A peer gone is retryable from 2026-11-13: an answer written on the
/// connection of a caller that hung up before its verdict failed with a
/// broken pipe (EPIPE after the peer's reset, `WSAESHUTDOWN`) or not
/// connected, and as a permanent failure it stopped the Receive Location
/// for every other caller, where the caller only sends again.
const fn passes(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::{
        AddrInUse, AddrNotAvailable, BrokenPipe, ConnectionAborted, ConnectionRefused,
        ConnectionReset, Interrupted, NotConnected, TimedOut, WouldBlock,
    };

    matches!(
        kind,
        Interrupted
            | WouldBlock
            | TimedOut
            | ConnectionReset
            | ConnectionAborted
            | ConnectionRefused
            | BrokenPipe
            | NotConnected
            | AddrInUse
            | AddrNotAvailable
    )
}

/// Whether the operating system ran out of what a socket takes — the
/// process's descriptors (`EMFILE`, `WSAEMFILE`), the system's (`ENFILE`),
/// its network buffers (`ENOBUFS`, `WSAENOBUFS`). They come back as other
/// sockets close, so asking again may pass; std names no kind for them, so
/// they are read by their number. Until 2026-11-13 they were permanent, and
/// one accept that met them stopped the Receive Location for good.
fn exhausted(error: &io::Error) -> bool {
    use rustix::io::Errno;

    let Some(errno) = Errno::from_io_error(error) else {
        return false;
    };
    #[cfg(not(windows))]
    if errno == Errno::NFILE {
        return true;
    }
    errno == Errno::MFILE || errno == Errno::NOBUFS
}

/// What an operating system said, in the estate's words where its own are
/// unhelpful.
///
/// One case so far, and it earned itself: Windows answers a machine with no
/// ephemeral port left with *Only one usage of each socket address
/// (protocol/network address/port) is normally permitted*, which names
/// neither the resource nor the wait. It cost a day to read, because the
/// System Tests exhausted the range and the message read as a bind collision
/// (2026-09-21). A raw TCP Stream is one connection (`xmip-core-transport-tcp`
/// README), so a node sending at volume over unframed TCP spends one local
/// port per Stream and the operating system holds it for minutes afterwards.
fn said(error: &io::Error) -> String {
    if error.kind() == io::ErrorKind::AddrInUse {
        return format!(
            "no local port was free — the machine's ephemeral range is spent \
             and ports return as their close-wait expires ({error})"
        );
    }

    error.to_string()
}

/// A connection that could not be guarded: permanent, because a certificate
/// or a trust store does not fix itself between attempts.
#[cfg(feature = "tls")]
impl From<tls::TlsError> for TransportError {
    fn from(error: tls::TlsError) -> Self {
        Self::permanent(error.message)
    }
}

/// Text that is not the encoding it claims: a peer that broke the protocol.
impl From<codec::CodecError> for TransportError {
    fn from(error: codec::CodecError) -> Self {
        Self::permanent(error.message)
    }
}

/// X.690 that is not what it says it is: a peer that broke the protocol.
impl From<asn1::Asn1Error> for TransportError {
    fn from(error: asn1::Asn1Error) -> Self {
        Self::permanent(error.message)
    }
}

/// A network primitive's failure: a connection's judged by its kind as
/// [`classify`] judges one, a refused permission aside, anything else — an
/// answer that is not HTTP, a URL that is not one — permanent. A connect a
/// local firewall rule refuses (`EPERM`, `EACCES`) stays permanent: a
/// broker's receive connects as it waits, and one that may mend is asked
/// again at once (`crate::Waiting::Waits`).
impl From<net::NetError> for TransportError {
    fn from(error: net::NetError) -> Self {
        Self {
            retryable: error.io.is_some_and(passes),
            message: error.message,
        }
    }
}

/// An identity its mechanism's presenter would not present — a secret of
/// another kind, a value the mechanism cannot carry, a clear channel its
/// standard forbids — or a far side that did not prove itself back: the
/// same next time.
impl From<authenticate::AuthenticateError> for TransportError {
    fn from(error: authenticate::AuthenticateError) -> Self {
        Self::permanent(error.message)
    }
}

/// A Location's settings its technology's declaration refused: the
/// configuration's to change, so saying it again will not help.
impl From<xcore::settings::Refused> for TransportError {
    fn from(refused: xcore::settings::Refused) -> Self {
        Self::permanent(refused.to_string())
    }
}

/// A peer that broke the protocol. Saying it again will not help.
#[must_use]
pub fn protocol_error(message: impl Into<String>) -> TransportError {
    TransportError::permanent(message)
}

/// `number` in the narrower type a frame or a field holds it in — a
/// length in its prefix, a count, an offset, a size this machine
/// addresses. One that does not fit is a [`protocol_error`] naming `what`
/// and the number: never cut, never saturated, since a prefix that
/// disagrees with the bytes after it is a broken frame.
///
/// # Errors
/// Where `number` does not fit `T`.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the number did not fit; the error names the \
              number and what it is"
)]
pub fn fitting<T, N>(number: N, what: impl fmt::Display) -> Result<T>
where
    T: TryFrom<N>,
    N: Copy + fmt::Display,
{
    T::try_from(number).map_err(|_| protocol_error(format!("{what}: {number}")))
}

/// A thread that panicked, as the failure of what it did: `context` and
/// what its panic said — the text a `panic!` carries, a literal or a
/// format — where it said one. Permanent: the same code panics again.
#[must_use]
pub fn panicked(context: &str, payload: &(dyn std::any::Any + Send)) -> TransportError {
    let said = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a panic that said nothing in text");
    TransportError::permanent(format!("{context} panicked: {said}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_error(kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, "under test")
    }

    #[test]
    fn a_malformed_x690_element_is_a_permanent_protocol_error() {
        let read_one = |bytes: &[u8]| -> Result<u8> { Ok(asn1::read(bytes)?.0) };
        let error = read_one(&[0x04, 0x05, 1]).expect_err("past the end");
        assert!(!error.retryable);
        assert!(error.message.contains("says 5 bytes"), "{}", error.message);
    }

    #[test]
    fn a_number_that_does_not_fit_is_refused_for_good_and_named() {
        let fits: u16 = fitting(65_535usize, "a frame").expect("fits");
        assert_eq!(fits, u16::MAX);
        let refused =
            fitting::<u16, _>(65_536usize, "a frame over its two-byte length").expect_err("over");
        assert!(!refused.retryable);
        assert_eq!(refused.message, "a frame over its two-byte length: 65536");
    }

    #[test]
    fn a_guard_judges_a_transport_failure_as_retryable_as_it_was() {
        let blip = xcore::Failure::from(TransportError::retryable("reset"));
        let refused = xcore::Failure::from(TransportError::permanent("403"));
        assert!(blip.retryable);
        assert_eq!(blip.message, "reset");
        assert!(!refused.retryable);
    }

    #[test]
    fn a_missing_file_is_not_retryable() {
        assert!(!classify("reading", &io_error(io::ErrorKind::NotFound)).retryable);
    }

    #[test]
    fn a_refused_permission_is_retryable_and_a_missing_file_is_not() {
        // Permanent until 2026-12-08: a Send Port whose folder refused its
        // write gave up at its first try, whatever retry it declared.
        let refused = classify(
            "writing the sent file",
            &io_error(io::ErrorKind::PermissionDenied),
        );
        assert!(refused.retryable, "{refused}");
        let missing = classify("writing the sent file", &io_error(io::ErrorKind::NotFound));
        assert!(!missing.retryable, "{missing}");
        // As the operating system says it: EACCES, and Windows' access denied.
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(classify("creating", &denied).retryable);
        // A network primitive's refused permission is a connect, which a
        // waiting receive would ask again at once: it stays permanent.
        let connect = net::NetError::from_io("connecting", &denied);
        assert!(!TransportError::from(connect).retryable);
    }

    #[test]
    fn a_refused_connection_is_retryable() {
        assert!(classify("connecting", &io_error(io::ErrorKind::ConnectionRefused)).retryable);
    }

    #[test]
    fn a_peer_gone_before_its_answer_is_retryable() {
        // Permanent until 2026-11-13: the answer to a caller that hung up
        // before its verdict stopped the Receive Location for every other caller.
        for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::NotConnected] {
            assert!(
                classify("writing the answer", &io_error(kind)).retryable,
                "{kind}"
            );
        }
    }

    #[test]
    fn a_socket_written_after_its_peer_hung_up_fails_retryable() {
        let (listener, address) = crate::socket::bind_tcp("127.0.0.1:0").expect("bound");
        let peer = std::net::TcpStream::connect(&address).expect("connected");
        let (this, _) = listener.accept().expect("accepted");
        drop(peer);
        // The first write may land before the peer's reset; one after it,
        // or after this side shut its writing, fails as a peer gone.
        this.shutdown(std::net::Shutdown::Write).expect("shut");
        let written = io::Write::write_all(&mut &this, b"the verdict")
            .map_err(|e| classify("writing the answer", &e));
        let failed = written.expect_err("its writing was shut");
        assert!(failed.retryable, "{failed}");
    }

    #[test]
    fn a_machine_out_of_descriptors_or_buffers_is_retryable() {
        use rustix::io::Errno;
        for errno in [Errno::MFILE, Errno::NOBUFS] {
            let met = io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(classify("accepting a connection", &met).retryable, "{met}");
        }
        let other = io::Error::from_raw_os_error(Errno::INVAL.raw_os_error());
        assert!(!classify("binding", &other).retryable, "{other}");
    }

    #[test]
    fn a_machine_out_of_ports_is_retryable_and_says_so_in_words() {
        // It was permanent until 2026-09-21, which is backwards: a spent
        // ephemeral range is the most retryable condition there is, since the
        // ports come back on their own. And Windows' own words for it name
        // neither the resource nor the wait, which cost a day of reading it
        // as a bind collision.
        let met = classify(
            "connecting to the peer",
            &io_error(io::ErrorKind::AddrInUse),
        );

        assert!(met.retryable, "the ports come back");
        assert!(
            met.message.contains("no local port was free"),
            "an operator is told what ran out: {met}"
        );
    }

    #[test]
    fn a_network_failure_is_judged_by_its_kind_and_a_malformed_answer_never_retried() {
        let refused =
            net::NetError::from_io("connecting", &io_error(io::ErrorKind::ConnectionRefused));
        let missing = net::NetError::from_io("reading", &io_error(io::ErrorKind::NotFound));

        assert!(TransportError::from(refused).retryable);
        assert!(!TransportError::from(missing).retryable);
        assert!(!TransportError::from(net::NetError::new("not an HTTP answer")).retryable);
    }

    #[test]
    fn a_transport_failure_read_through_a_body_keeps_its_judgment() {
        // A body's fetch fails as a TransportError and its reader hands it
        // on as an io::Error. Until 2026-11-19 it was judged by that kind,
        // Other: every one came back permanent, its own judgment in its text.
        let changed = io::Error::other(TransportError::retryable("changed since it was listed"));
        assert_eq!(
            classify("reading what arrived", &changed),
            TransportError::retryable("reading what arrived: changed since it was listed")
        );
        let refused = io::Error::other(TransportError::permanent("403 AuthenticationFailed"));
        assert_eq!(
            classify("reading", &refused).to_string(),
            "reading: 403 AuthenticationFailed (not retryable)"
        );
    }

    #[test]
    fn a_broken_protocol_is_never_retryable() {
        assert!(!protocol_error("nonsense on the wire").retryable);
    }

    #[test]
    fn a_panic_says_what_it_said_in_either_form() {
        let literal: Box<dyn std::any::Any + Send> = Box::new("bound twice");
        let formatted: Box<dyn std::any::Any + Send> = Box::new(format!("round {}", 3));
        let other: Box<dyn std::any::Any + Send> = Box::new(7_u8);
        let said = [literal, formatted, other].map(|payload| panicked("serving", &*payload));
        assert_eq!(said[0].message, "serving panicked: bound twice");
        assert_eq!(said[1].message, "serving panicked: round 3");
        assert_eq!(
            said[2].message,
            "serving panicked: a panic that said nothing in text"
        );
        assert!(said.iter().all(|error| !error.retryable));
    }

    #[test]
    fn the_judgment_is_visible_in_the_message() {
        // An operator reads this in a log without the struct around it.
        assert_eq!(
            TransportError::retryable("the peer hung up").to_string(),
            "the peer hung up (retryable)"
        );
    }
}
