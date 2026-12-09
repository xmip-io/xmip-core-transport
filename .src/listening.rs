//! A bound listener waiting for its one connection: the far end of every
//! TCP technology's loopback round (ADR-0051).
//!
//! Thirty-three technologies each declared this struct, its address and
//! the `far_end` that boxes it before 2026-09-14, and eighteen more still
//! wrote their own until 2026-09-24 — a `Serving` over a vendor's session, a
//! `Collecting` maildrop, an SSH `Inbox` — and what two technologies both
//! need is shared through the capability (ADR-0044). What differs between
//! them is what happens once the connection is accepted — a session served
//! to its one INSERT, a STOMP client seen to its DISCONNECT — and that is
//! [`Accepting::take_one`], which the technology keeps: on its transport
//! type, or as a closure over the session it serves.

use std::fmt;
use std::net::TcpListener;

use crate::error::{Result, protocol_error};
use crate::loopback::FarEnd;
use crate::socket;
use crate::taken::Taken;

/// What a technology does with the one exchange its far end accepts.
///
/// Implemented by a technology on its transport type, or by any closure
/// that takes the listener: a far end is stood up for one exchange, so the
/// taking consumes what took.
pub trait Accepting: Send {
    /// Accept on `listener`, see the exchange through, and hand back what
    /// arrived.
    ///
    /// # Errors
    /// Where the connection could not be accepted, nothing arrived before
    /// the timeout, or the exchange was not the one the protocol expects.
    fn take_one(self, listener: &TcpListener) -> Result<Taken>;
}

impl<F> Accepting for F
where
    F: FnOnce(&TcpListener) -> Result<Taken> + Send,
{
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        self(listener)
    }
}

/// A bound listener waiting for its one connection.
pub struct Listening<T> {
    taking: T,
    listener: TcpListener,
    address: String,
}

impl<T> Listening<T> {
    /// `bound`, the listener and the address it is bound at — what
    /// [`socket::bind_tcp`] and every technology's `bind` hand back —
    /// waiting for `taking` to take what connects.
    #[must_use]
    pub fn new(taking: T, bound: (TcpListener, String)) -> Self {
        let (listener, address) = bound;
        Self {
            taking,
            listener,
            address,
        }
    }

    /// Bind at `bind` and wait there.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bound(taking: T, bind: &str) -> Result<Self> {
        Ok(Self::new(taking, socket::bind_tcp(bind)?))
    }
}

impl<T> fmt::Debug for Listening<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listening")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl<T: Accepting> FarEnd for Listening<T> {
    fn address(&self) -> &str {
        &self.address
    }

    fn take_one(self: Box<Self>) -> Result<Taken> {
        let Self {
            taking, listener, ..
        } = *self;
        taking.take_one(&listener)
    }
}

/// What one request a far end served came to, for a far end that serves
/// request after request until one carries the exchange
/// ([`serving_until_taken`]).
#[derive(Debug)]
pub enum Served {
    /// The exchange arrived: the far end is done.
    Taken(Taken),
    /// The session refused the request, for the reason given: the round
    /// fails.
    Refused(String),
    /// Anything else — a listing, a probe, a head — served, and the next
    /// request awaited.
    Next,
}

/// A far end on `bound` that serves request after request with `serve`
/// until one carries the exchange: what an HTTP API's loopback stands up,
/// its client opening a connection per call, a probe or a listing before
/// the store. A refusal fails the round, naming the session's reason.
/// Amazon S3 and Google Cloud Storage each wrote this loop until
/// 2026-12-09.
#[must_use]
pub fn serving_until_taken(
    bound: (TcpListener, String),
    mut serve: impl FnMut(&TcpListener) -> Result<Served> + Send + 'static,
) -> Box<dyn FarEnd> {
    let taking = move |listener: &TcpListener| loop {
        // bounded: each serve accepts within its session's timeout
        match serve(listener)? {
            Served::Taken(taken) => return Ok(taken),
            Served::Refused(why) => {
                return Err(protocol_error(format!("the session refused: {why}")));
            }
            Served::Next => {}
        }
    };
    Box::new(Listening::new(taking, bound))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    /// A protocol that is one connection read to its end.
    struct Whole;

    impl Accepting for Whole {
        fn take_one(self, listener: &TcpListener) -> Result<Taken> {
            let (mut stream, peer) = socket::accept_tcp(listener, Some(Duration::from_secs(2)))?;
            let mut bytes = Vec::new();
            stream
                .read_to_end(&mut bytes)
                .map_err(|e| crate::error::classify("reading", &e))?;
            Ok(Taken::new(format!("whole://{peer}"), bytes))
        }
    }

    fn sent(address: String, bytes: &'static [u8]) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(&address).expect("connect");
            stream.write_all(bytes).expect("write");
        })
    }

    #[test]
    fn a_bound_listener_reports_its_address_and_takes_one_connection() {
        let far: Box<dyn FarEnd> = Box::new(Listening::bound(Whole, "127.0.0.1:0").expect("bind"));
        let address = far.address().to_string();
        assert!(address.starts_with("127.0.0.1:") && !address.ends_with(":0"));
        let sending = sent(address, b"one exchange");
        let arrived = far.take_one().expect("take");
        sending.join().expect("thread");
        assert_eq!(arrived.bytes, b"one exchange");
        assert!(arrived.origin_uri.starts_with("whole://127.0.0.1:"));
    }

    #[test]
    fn a_closure_takes_the_one_connection_and_owns_what_it_serves() {
        let mut served = Vec::new();
        let taking = move |listener: &TcpListener| {
            let (mut stream, _) = socket::accept_tcp(listener, Some(Duration::from_secs(2)))?;
            stream
                .read_to_end(&mut served)
                .map_err(|e| crate::error::classify("reading", &e))?;
            Ok(Taken::new("served://one", served))
        };
        let far = Box::new(Listening::bound(taking, "127.0.0.1:0").expect("bind"));
        let sending = sent(far.address().to_string(), b"by closure");
        let arrived = far.take_one().expect("take");
        sending.join().expect("thread");
        assert_eq!(arrived, Taken::new("served://one", b"by closure".to_vec()));
    }

    /// A far end serving `script` one request at a time, each a connection
    /// read to its end and answered by the next of `script`.
    fn scripted(script: Vec<Served>) -> Box<dyn FarEnd> {
        let mut script = script.into_iter();
        serving_until_taken(
            socket::bind_tcp("127.0.0.1:0").expect("bind"),
            move |listener| {
                let (mut stream, _) = socket::accept_tcp(listener, Some(Duration::from_secs(2)))?;
                let mut request = Vec::new();
                stream
                    .read_to_end(&mut request)
                    .map_err(|e| crate::error::classify("reading", &e))?;
                Ok(script.next().unwrap_or(Served::Next))
            },
        )
    }

    /// `requests` sent to `far`, each a connection of its own.
    fn requested(far: &dyn FarEnd, requests: usize) -> std::thread::JoinHandle<()> {
        let address = far.address().to_string();
        std::thread::spawn(move || {
            for _ in 0..requests {
                let mut stream = TcpStream::connect(&address).expect("connect");
                stream.write_all(b"GET").expect("write");
            }
        })
    }

    #[test]
    fn a_far_end_serves_until_a_request_carries_the_exchange_or_is_refused() {
        let taken = Taken::new("served://third", b"PUT".to_vec());
        let far = scripted(vec![
            Served::Next,
            Served::Next,
            Served::Taken(taken.clone()),
        ]);
        let sending = requested(&*far, 3);
        assert_eq!(far.take_one().expect("taken on the third"), taken);
        sending.join().expect("thread");
        let far = scripted(vec![Served::Next, Served::Refused("AccessDenied".into())]);
        let sending = requested(&*far, 2);
        let refused = far.take_one().expect_err("refused");
        sending.join().expect("thread");
        assert_eq!(refused.message, "the session refused: AccessDenied");
        assert!(!refused.retryable);
    }
}
