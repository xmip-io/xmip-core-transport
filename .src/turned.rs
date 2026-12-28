//! The callers a Receive Location turned away at their own connection, and
//! the artifacts it left where they lie because nothing can claim them there,
//! kept until the runtime asks ([`crate::Transport::turned_away`]), which
//! audits each as a refusal of that caller or that artifact (ADR-0013
//! clause 1) while the Location goes on serving the others.
//!
//! A failure that belongs to one connection — its own I/O, a head or frame
//! past its bound, bytes that are not the protocol, a read past the
//! Location's timeout, a connection that could not be readied — ends that
//! connection and nothing more ([`crate::serving`]). Until 2026-11-13 it was the
//! receive's failure, and one asking again would not mend stopped the
//! Location for every other caller: one broken or hostile caller took it down.

use std::net::SocketAddr;

use crate::error::TransportError;

/// The most callers kept between two asks; any more are counted only, so a
/// flood of broken callers holds bounded memory however long one receive
/// waits.
pub const MOST_HELD: usize = 64;

/// One caller turned away: where it called from, and what its connection
/// did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnedAway {
    pub peer: SocketAddr,
    pub why: TransportError,
}

/// One artifact left where it lies because nothing can claim it there, and
/// why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unclaimed {
    pub name: String,
    pub why: TransportError,
}

/// The callers turned away and the artifacts left unclaimed since the
/// runtime last asked: the first [`MOST_HELD`] of each, and how many came
/// beyond those.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Turned {
    pub callers: Vec<TurnedAway>,
    pub artifacts: Vec<Unclaimed>,
    pub beyond: usize,
}

impl Turned {
    /// Nobody turned away.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            callers: Vec::new(),
            artifacts: Vec::new(),
            beyond: 0,
        }
    }

    /// `peer` turned away, for `why`: kept, or counted past [`MOST_HELD`].
    pub fn away(&mut self, peer: SocketAddr, why: TransportError) {
        if self.callers.len() < MOST_HELD {
            self.callers.push(TurnedAway { peer, why });
        } else {
            // A count to read, never a length: past its most it stays there.
            self.beyond = self.beyond.saturating_add(1);
        }
    }

    /// The artifact `name` left unclaimed, for `why`: kept, or counted past
    /// [`MOST_HELD`].
    pub fn unclaimed(&mut self, name: String, why: TransportError) {
        if self.artifacts.len() < MOST_HELD {
            self.artifacts.push(Unclaimed { name, why });
        } else {
            self.beyond = self.beyond.saturating_add(1);
        }
    }

    /// Whether nobody was turned away and nothing left unclaimed, those only
    /// counted among them: a device's malformed frame has no peer to keep.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.callers.is_empty() && self.artifacts.is_empty() && self.beyond == 0
    }
}

// One receive turn on the calling thread, like refusal::watched on send.
// Mark input only after a successful read. Never turn a bind or I/O error
// into a malformed packet, or let a previous turn mask a later failure.
#[derive(Clone, Copy, Default)]
enum Input {
    #[default]
    None,
    Datagram(SocketAddr),
    Frame,
    Quiet,
    Stalled(Option<SocketAddr>),
}

thread_local! {
    static INPUT: std::cell::Cell<Input> = const { std::cell::Cell::new(Input::None) };
}

pub(crate) fn reading() {
    INPUT.set(Input::None);
}

pub(crate) fn datagram(peer: SocketAddr) {
    INPUT.set(Input::Datagram(peer));
}

/// `error`, a receive's own wait that ran out with nobody there: marked, so
/// the runtime reads the receive as one that found nothing and asks again at
/// once, where a failure rests the Location's backoff ([`receive`]).
#[must_use]
pub fn ran_out(error: TransportError) -> TransportError {
    INPUT.set(Input::Quiet);
    error
}

/// `error`, what one peer did to its own delivery — hung up as it was taken,
/// went quiet part way through — `peer` where it has an address: marked, so
/// that peer is turned away and the next is asked for at once, never behind a
/// rest one peer's failure would cost them all.
#[must_use]
pub fn stalled(peer: Option<SocketAddr>, error: TransportError) -> TransportError {
    INPUT.set(Input::Stalled(peer));
    error
}

/// `error`, what a receive's own wait ended with, said from `context` and
/// judged as [`classify`](crate::error::classify) judges it: one that ran out
/// with nobody there is marked so, and is no failure to [`receive`].
#[must_use]
pub fn waited(context: &str, error: &std::io::Error) -> TransportError {
    let judged = crate::error::classify(context, error);
    if net::timed_out(error) {
        ran_out(judged)
    } else {
        judged
    }
}

/// Mark a failed decode of a frame that has already left the device.
///
/// # Errors
/// Returns the original decoder error unchanged.
pub fn frame<T>(decoded: crate::error::Result<T>) -> crate::error::Result<T> {
    // One asking again may mend is no malformed frame: it keeps its own mark.
    if decoded.as_ref().is_err_and(|why| !why.retryable) {
        INPUT.set(Input::Frame);
    }
    decoded
}

/// Separate a consumed packet's rejection, and a wait that ran out, from the
/// Location's own failures: a wait that ran out found nothing.
/// Only the outer receive loop consumes this evidence. Direct protocol calls
/// still return their original errors.
///
/// # Errors
/// A receive failed before consuming input, or reported an I/O failure.
pub fn receive<T>(
    turn: impl FnOnce() -> crate::error::Result<Vec<T>>,
    turned: &mut Turned,
) -> crate::error::Result<Vec<T>> {
    let before = INPUT.replace(Input::None);
    let result = turn();
    let input = INPUT.replace(before);
    let why = match result {
        Ok(taken) => return Ok(taken),
        Err(why) => why,
    };
    match input {
        Input::Quiet if why.retryable => {}
        Input::Stalled(Some(peer)) => turned.away(peer, why),
        Input::Datagram(peer) if !why.retryable => turned.away(peer, why),
        Input::Stalled(None) => turned.beyond = turned.beyond.saturating_add(1),
        Input::Frame if !why.retryable => turned.beyond = turned.beyond.saturating_add(1),
        _ => return Err(why),
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_malformed_datagram_does_not_stop_the_next_delivery() {
        use crate::{error::protocol_error, socket};
        let (listener, at) =
            socket::bind_udp("127.0.0.1:0", Some(std::time::Duration::from_secs(2)))
                .expect("listen");
        let (sender, _) = socket::bind_udp("127.0.0.1:0", None).expect("send");
        let mut turned = Turned::new();
        let read = || {
            let mut buffer = [0; 8];
            let (bytes, _) = socket::receive_datagram(&listener, &mut buffer)?;
            if bytes.len() < 2 {
                return Err(protocol_error("short"));
            }
            Ok(bytes.to_vec())
        };
        sender.send_to(b"x", &at).expect("first");
        assert_eq!(receive(read, &mut turned).expect("discard"), [] as [u8; 0]);
        assert_eq!(turned.callers[0].peer, sender.local_addr().expect("peer"));
        sender.send_to(b"ok", &at).expect("second");
        assert_eq!(receive(read, &mut turned).expect("intact"), b"ok");
        assert_eq!(
            receive::<u8>(|| frame(Err(protocol_error("bad frame"))), &mut turned)
                .expect("discard"),
            [] as [u8; 0]
        );
        assert_eq!(turned.beyond, 1);
        assert!(
            receive::<u8>(
                || Err(TransportError::permanent("bad settings")),
                &mut turned
            )
            .is_err()
        );
    }

    #[test]
    fn a_wait_that_ran_out_found_nothing_and_a_refused_connection_failed() {
        use crate::socket;
        use std::time::Duration;
        let mut turned = Turned::new();
        let wait = Some(Duration::from_millis(1));
        let (silent, _) = socket::bind_udp("127.0.0.1:0", wait).expect("listen");
        let datagram = || socket::receive_datagram(&silent, &mut [0; 8]).map(|_| vec![1_u8]);
        assert_eq!(
            receive(datagram, &mut turned).expect("quiet"),
            [] as [u8; 0]
        );
        let (listener, _) = socket::bind_tcp("127.0.0.1:0").expect("listen");
        let accept = || socket::accept_tcp(&listener, wait).map(|_| vec![1_u8]);
        assert_eq!(receive(accept, &mut turned).expect("quiet"), [] as [u8; 0]);
        let nobody = net::fixture::unheld().to_string();
        let refused = || socket::connect_tcp(&nobody, wait).map(|_| vec![1_u8]);
        let failed = receive(refused, &mut turned).expect_err("nobody listens there");
        assert!(failed.retryable, "{failed}");
        assert!(turned.is_empty());
    }

    #[test]
    fn a_peer_that_stalls_is_turned_away_and_fails_no_receive() {
        let mut turned = Turned::new();
        let peer: SocketAddr = "192.0.2.10:4711".parse().expect("an address");
        for from in [Some(peer), None] {
            let quiet = || Err(stalled(from, TransportError::retryable("it went quiet")));
            let received = receive::<u8>(quiet, &mut turned).expect("the next is asked for");
            assert_eq!(received, [] as [u8; 0]);
        }
        assert_eq!((turned.callers[0].peer, turned.beyond), (peer, 1));
        // A wait that ran out inside what a decoder is handed stays one.
        let waited = || frame(Err(ran_out(TransportError::retryable("no frame"))));
        assert_eq!(
            receive::<u8>(waited, &mut turned).expect("quiet"),
            [] as [u8; 0]
        );
        assert_eq!(turned.beyond, 1);
    }

    #[test]
    fn a_malformed_frame_alone_is_something_turned_away() {
        let mut turned = Turned::new();
        let bad = || frame(Err(crate::error::protocol_error("bad frame")));
        let received = receive::<u8>(bad, &mut turned).expect("the Location goes on");
        assert_eq!(received, [] as [u8; 0]);
        assert!(turned.callers.is_empty() && turned.artifacts.is_empty());
        assert!(!turned.is_empty(), "counted, so the runtime audits it");
    }

    #[test]
    fn callers_past_the_most_held_are_counted_not_kept() {
        let peer: SocketAddr = "192.0.2.10:4711".parse().expect("an address");
        let mut turned = Turned::default();
        assert!(turned.is_empty());
        for _ in 0..MOST_HELD + 3 {
            turned.away(peer, TransportError::permanent("a head past its bound"));
        }
        assert_eq!((turned.callers.len(), turned.beyond), (MOST_HELD, 3));
        assert_eq!(turned.callers[0].peer, peer);
        assert!(!turned.is_empty());
    }
}
