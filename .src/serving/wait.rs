//! One receive's wait over a kept listener and the connections kept open on
//! it ([`super::Serving::next`]): one readiness wait over all of them, the
//! listener's new peer accepted and kept, and the first kept connection
//! that spoke handed back for its turn.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fd::AsFd;
use xcore::Clock;
use xcore::lock::Locked;

use super::{Connection, MOST_KEPT, Open, owing};
use crate::answer::Freed;
use crate::deadline::Within;
use crate::error::{Result, TransportError, classify};
use crate::socket;
use crate::turned::Turned;

/// One receive's wait: the listener, what a freed connection tells, where
/// a caller turned away is kept, the Clock a new connection's turns are
/// counted on, and how long the receive may wait.
pub(super) struct Wait<'a> {
    listener: &'a TcpListener,
    freed: &'a Freed,
    turned: &'a Mutex<Turned>,
    clock: &'a Arc<dyn Clock>,
    deadline: Option<Instant>,
    timeout: Option<Duration>,
    /// What the listener's callers are answered in TLS by, where they are.
    #[cfg(feature = "tls")]
    guarding: Option<&'a super::Guarding>,
}

impl<'a> Wait<'a> {
    /// A wait on `listener` and the connections kept on it, ending within
    /// `timeout` from now (`None` waits as long as it takes), a new
    /// connection's turns counted on `clock`.
    pub(super) fn new(
        listener: &'a TcpListener,
        freed: &'a Freed,
        turned: &'a Mutex<Turned>,
        clock: &'a Arc<dyn Clock>,
        timeout: Option<Duration>,
    ) -> Self {
        Self {
            listener,
            freed,
            turned,
            clock,
            // A timeout past what the clock holds waits as long as it takes.
            deadline: timeout.and_then(|timeout| Instant::now().checked_add(timeout)),
            timeout,
            #[cfg(feature = "tls")]
            guarding: None,
        }
    }

    /// Each new peer answered by `guarding` before it is kept.
    #[cfg(feature = "tls")]
    pub(super) const fn guarded_by(mut self, guarding: Option<&'a super::Guarding>) -> Self {
        self.guarding = guarding;
        self
    }

    /// Wait until the deadline for the listener or an open connection: the
    /// first connection that spoke, if one did. A new peer is accepted and
    /// kept whenever the listener is ready, so busy connections never keep
    /// one waiting; the one quiet longest is let go where too many are
    /// kept. A connection freed meanwhile ends the wait with none, so the
    /// next waits on it too. A new peer is handed to `opened` as the
    /// [`Within`] its reads go through, its deadline kept beside it for
    /// each turn; one whose connection could not be readied or opened is
    /// turned away.
    pub(super) fn spoken<C: Open>(
        &self,
        open: &mut Vec<Connection<C>>,
        opened: &mut impl FnMut(Within, SocketAddr) -> Result<C>,
    ) -> Result<Option<usize>> {
        let left = self
            .deadline
            .map(|at| at.saturating_duration_since(Instant::now()));
        if left.is_some_and(|left| left.is_zero()) {
            return Err(nothing_within(self.timeout));
        }
        let ready = self.ready(open, left)?;
        if ready.freed {
            self.freed.heard();
        }
        let mut spoke = ready.open.iter().position(|spoke| *spoke);
        if ready.listener {
            let nobody = socket::NOTHING_CONNECTED;
            let accepted = socket::accept_within(self.listener, self.timeout, nobody)?;
            self.accepted(accepted, (open, &mut spoke), opened);
        }
        #[cfg(feature = "tls")]
        for (peer, shaken) in self.guarding.map_or_default(|by| by.shaking.finished()) {
            let made = shaken.and_then(|(guarded, proved)| {
                kept(Within::guarded(guarded, proved, self.clock), peer, opened)
            });
            self.keep(peer, made, (open, &mut spoke));
        }
        Ok(spoke)
    }

    /// A peer just accepted: kept once it is opened, or, where the listener
    /// is guarded, its handshake begun, which is kept once it finished.
    fn accepted<C: Open>(
        &self,
        (mut stream, peer): (TcpStream, SocketAddr),
        into: (&mut Vec<Connection<C>>, &mut Option<usize>),
        opened: &mut impl FnMut(Within, SocketAddr) -> Result<C>,
    ) {
        #[cfg(feature = "tls")]
        if let Some(by) = self.guarding {
            let begun = by
                .shaking
                .begin(&by.guard, (stream, peer), self.timeout, self.freed);
            if let Err(why) = begun {
                self.turned.locked().away(peer, why);
            }
            return;
        }
        // The far end the connection is for, where a trusted proxy in
        // front says so (`net::fronted`; ADR-0079).
        let made = socket::accepted(&stream, self.timeout)
            .and_then(|()| Ok(net::fronted(&mut stream, peer)?))
            .and_then(|fronted| kept(Within::timed_by(stream, self.clock), fronted, opened));
        self.keep(peer, made, into);
    }

    /// `made` kept, the one quiet longest let go where too many are; one
    /// that could not be made is `peer` turned away.
    fn keep<C>(
        &self,
        peer: SocketAddr,
        made: Result<Connection<C>>,
        (open, spoke): (&mut Vec<Connection<C>>, &mut Option<usize>),
    ) {
        match made {
            Ok(made) => {
                if open.len() == MOST_KEPT {
                    open.remove(0);
                    *spoke = spoke.and_then(|at| at.checked_sub(1));
                }
                open.push(made);
            }
            Err(why) => self.turned.locked().away(peer, why),
        }
    }

    /// Which of the listener, the freed connections' word and the open
    /// connections is ready.
    fn ready<C: Open>(&self, open: &[Connection<C>], within: Option<Duration>) -> Result<Ready> {
        // A busy connection is not waited on: it answers nothing until its
        // exchange is, so it is reported quiet.
        // Judged once: a connection freed meanwhile stays as it was asked.
        let idle: Vec<bool> = open.iter().map(|kept| !owing(&kept.open)).collect();
        let mut sources = vec![self.listener.as_fd(), self.freed.socket().as_fd()];
        sources.extend(
            open.iter()
                .zip(&idle)
                .filter(|&(_, &idle)| idle)
                .map(|(kept, _)| kept.open.socket().as_fd()),
        );
        loop {
            match socket::ready(&sources, within) {
                Ok(said) => {
                    // `said` answers `sources` in their order: the listener,
                    // the freed word, then each idle connection in its place.
                    let mut said = said.into_iter();
                    let listener = said.next().unwrap_or_default();
                    let freed = said.next().unwrap_or_default();
                    let open = idle
                        .iter()
                        .map(|&idle| idle && said.next().unwrap_or_default())
                        .collect();
                    return Ok(Ready {
                        listener,
                        freed,
                        open,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(classify("waiting for a peer", &error)),
            }
        }
    }
}

/// `within`, from `peer`, opened by its technology, its deadline and what its
/// session holds kept beside it.
fn kept<C>(
    within: Within,
    peer: SocketAddr,
    opened: &mut impl FnMut(Within, SocketAddr) -> Result<C>,
) -> Result<Connection<C>> {
    let (deadline, held) = (within.deadline().clone(), within.held());
    opened(within, peer).map(|open| Connection {
        open,
        peer,
        deadline,
        held,
    })
}

/// What one wait found ready.
struct Ready {
    listener: bool,
    freed: bool,
    open: Vec<bool>,
}

pub(crate) fn nothing_within(timeout: Option<Duration>) -> TransportError {
    let within = timeout.unwrap_or_default().as_millis();
    crate::turned::ran_out(
        TransportError::retryable(format!("nothing arrived within {within} ms"))
            .at("waiting for a peer"),
    )
}
