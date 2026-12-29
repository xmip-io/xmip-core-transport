//! The handshakes of one listener's callers, each on a thread of its own,
//! so a caller that connects and says nothing, or sends a byte at a time,
//! holds that thread until the guard's deadline and no other caller: what a
//! kept listener ([`crate::serving`]) and a technology that takes one
//! connection a Stream ([`Shaking::next`]) both answer TLS through.
//!
//! At most [`HANDSHAKES`] are in progress at once, and [`CONNECTIONS`]
//! counted with those finished and not yet taken: one more is closed as it
//! was accepted and turned away. A finished one is told to the wait
//! ([`Freed`]), which takes it. Let go of, it ends every handshake still in
//! progress.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use net::accepting::{Counted, Counts, Limits, Taken};
use net::reads::{Cuts, Reads};
use rustix::fd::AsFd;
use xcore::lock::Locked;

use super::Guard;
use crate::answer::Freed;
use crate::error::{Result, TransportError, classify};
use crate::serving::nothing_within;
use crate::socket;
use crate::turned::Turned;

/// The most handshakes in progress at once on one listener, a node's
/// operate listener's.
const HANDSHAKES: usize = 32;

/// The most connections in their handshake or waiting to be taken at once
/// on one listener: twice the handshakes.
const CONNECTIONS: usize = 64;

/// A connection whose handshake finished: the session, and what it proved
/// of the client, under the names the identity gates read.
pub type Shaken = (tls::GuardedServer, Vec<(String, String)>);

/// One caller's handshake, finished or not: counted until it is taken.
struct Handshake {
    peer: SocketAddr,
    shaken: Result<Shaken>,
    _counted: Counted,
}

/// What the handshakes' threads share with the wait.
#[derive(Default)]
struct Shared {
    finished: Mutex<VecDeque<Handshake>>,
    cuts: Cuts,
}

/// The handshakes of one listener's callers.
pub struct Shaking {
    shared: Arc<Shared>,
    counts: Counts,
    /// What a finished handshake tells, for a listener that waits here
    /// ([`Shaking::next`]), and the callers that wait turned away.
    freed: OnceLock<Freed>,
    turned: Mutex<Turned>,
}

impl Default for Shaking {
    fn default() -> Self {
        Self {
            shared: Arc::default(),
            counts: Counts::new(Limits {
                connections: CONNECTIONS,
                handshakes: HANDSHAKES,
                handshake_within: super::HANDSHAKE,
            }),
            freed: OnceLock::new(),
            turned: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for Shaking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shaking")
            .field("finished", &self.shared.finished.locked().len())
            .finish_non_exhaustive()
    }
}

/// A copy of a transport shakes hands with its own callers.
impl Clone for Shaking {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl Drop for Shaking {
    fn drop(&mut self) {
        self.shared.cuts.end();
    }
}

impl Shaking {
    /// `tcp`, just accepted from `peer`, answered by `guard` on a thread of
    /// its own, its content then read under `timeout`; `freed` is told once
    /// it finished.
    ///
    /// # Errors
    /// Where the listener has its most in progress, or the thread did not
    /// start: the connection is closed.
    pub(crate) fn begin(
        &self,
        guard: &Guard,
        (tcp, peer): (TcpStream, SocketAddr),
        timeout: Option<Duration>,
        freed: &Freed,
    ) -> Result<()> {
        let taken = self.counts.take().map_err(|refused| {
            TransportError::retryable(format!(
                "the listener has {} {} in progress, its most",
                refused.most, refused.bound
            ))
        })?;
        let (guard, shared, freed) = (guard.clone(), Arc::clone(&self.shared), freed.clone());
        let answered = move || {
            let Taken {
                connection,
                handshake,
                ..
            } = taken;
            let (peer, shaken) = shaken(&guard, tcp, peer, timeout, &shared.cuts);
            drop(handshake);
            shared.finished.locked().push_back(Handshake {
                peer,
                shaken,
                _counted: connection,
            });
            freed.tell();
        };
        std::thread::Builder::new()
            .name("xmip-receive-handshake".to_string())
            .spawn(answered)
            .map(drop)
            .map_err(|e| classify("starting a handshake's thread", &e))
    }

    /// Every handshake finished since this was last asked, taken.
    pub(crate) fn finished(&self) -> Vec<(SocketAddr, Result<Shaken>)> {
        let mut finished = self.shared.finished.locked();
        finished
            .drain(..)
            .map(|one| (one.peer, one.shaken))
            .collect()
    }

    /// The next caller of `listener` whose handshake finished within
    /// `timeout` (`None` waits as long as it takes), each answered by
    /// `guard`; one whose handshake did not finish, or that was past the
    /// most at once, is turned away ([`Shaking::turned_away`]) and the wait
    /// goes on.
    ///
    /// # Errors
    /// Where the listener could not be waited on or accepted from, or no
    /// caller finished within `timeout` (retryable).
    pub fn next(
        &self,
        guard: &Guard,
        listener: &TcpListener,
        timeout: Option<Duration>,
    ) -> Result<(SocketAddr, Shaken)> {
        let freed = self.freed()?;
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        loop {
            while let Some(one) = self.first() {
                match one.shaken {
                    Ok(shaken) => return Ok((one.peer, shaken)),
                    Err(why) => self.turned.locked().away(one.peer, why),
                }
            }
            let left = deadline.map(|at| at.saturating_duration_since(Instant::now()));
            if left.is_some_and(|left| left.is_zero()) {
                return Err(nothing_within(timeout));
            }
            let sources = [listener.as_fd(), freed.socket().as_fd()];
            let ready = match socket::ready(&sources, left) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                waited => waited.map_err(|e| classify("waiting for a peer", &e))?,
            };
            if ready.get(1) == Some(&true) {
                freed.heard();
            }
            if ready.first() == Some(&true) {
                let nobody = socket::NOTHING_CONNECTED;
                let accepted = socket::accept_within(listener, timeout, nobody)?;
                let peer = accepted.1;
                if let Err(why) = self.begin(guard, accepted, timeout, freed) {
                    self.turned.locked().away(peer, why);
                }
            }
        }
    }

    /// The callers [`Shaking::next`] turned away since this was last asked,
    /// taken.
    #[must_use]
    pub fn turned_away(&self) -> Turned {
        std::mem::take(&mut *self.turned.locked())
    }

    fn first(&self) -> Option<Handshake> {
        self.shared.finished.locked().pop_front()
    }

    fn freed(&self) -> Result<&Freed> {
        if let Some(freed) = self.freed.get() {
            return Ok(freed);
        }
        let made = Freed::new()?;
        Ok(self.freed.get_or_init(|| made))
    }
}

/// `tcp`, from `peer`, answered by `guard` where it stands, its reads ended
/// by `cuts`: the far end it is for, where a trusted proxy in front says so
/// (`net::fronted`; ADR-0079), and the session or why there is none.
fn shaken(
    guard: &Guard,
    mut tcp: TcpStream,
    peer: SocketAddr,
    timeout: Option<Duration>,
    cuts: &Cuts,
) -> (SocketAddr, Result<Shaken>) {
    let taken = socket::accepted(&tcp, timeout)
        .and_then(|()| Reads::of(&tcp).map_err(|e| classify("holding the connection", &e)));
    let reads = match taken {
        Ok(reads) => reads,
        Err(why) => return (peer, Err(why)),
    };
    cuts.take(&reads);
    let shaken = match net::fronted(&mut tcp, peer) {
        Ok(fronted) => (fronted, guard.answer_within(tcp, &reads)),
        Err(why) => (peer, Err(why.into())),
    };
    cuts.release(&reads);
    shaken
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    const WAIT: Option<Duration> = Some(Duration::from_secs(30));

    /// A guard presenting a certificate for `localhost`, and what a client
    /// trusts it by.
    fn guard() -> (Guard, String) {
        let (anchor, secret) = tls::fixture::signed("localhost");
        let served = tls::server_config(secret.as_bytes(), secret.as_bytes());
        let guard = Guard::new(Arc::new(served.expect("a configuration")));
        (guard, anchor)
    }

    /// A client trusting `anchor` says `word` to `address`, and hears its
    /// end.
    fn saying(
        address: &str,
        anchor: &str,
        word: &'static [u8],
    ) -> std::thread::JoinHandle<Vec<u8>> {
        let tcp = TcpStream::connect(address).expect("connected");
        let config = Arc::new(tls::trusting(anchor.as_bytes()).expect("trusting"));
        std::thread::spawn(move || {
            let mut stream = tls::client_with("localhost", tcp, config).expect("a client");
            stream.write_all(word).expect("said");
            stream.flush().expect("sent");
            let mut heard = Vec::new();
            stream
                .read_to_end(&mut heard)
                .expect("closed as TLS closes");
            heard
        })
    }

    #[test]
    fn a_caller_that_says_nothing_holds_no_other() {
        let (guard, anchor) = guard();
        let guard = guard.handshaking_within(Duration::from_hours(1));
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bound");
        let shaking = Shaking::default();
        let silent = TcpStream::connect(&address).expect("connected");
        let mut partial = TcpStream::connect(&address).expect("connected");
        partial
            .write_all(&[0x16, 0x03])
            .expect("two bytes of a record");
        let client = saying(&address, &anchor, b"order");
        let (_, (mut session, _)) = shaking.next(&guard, &listener, WAIT).expect("the client");
        let mut word = [0u8; 5];
        session.read_exact(&mut word).expect("read");
        assert_eq!(&word, b"order");
        session.conn.send_close_notify();
        session.flush().expect("closed");
        assert_eq!(client.join().expect("the client"), b"");
        drop((silent, partial));
    }

    #[test]
    fn a_handshake_is_cut_past_its_bound_in_all_and_its_caller_turned_away() {
        let (guard, _) = guard();
        let guard = guard.handshaking_within(Duration::from_millis(50));
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bound");
        let shaking = Shaking::default();
        let silent = TcpStream::connect(&address).expect("connected");
        let mut turned = Vec::new();
        while turned.is_empty() {
            let quiet = shaking.next(&guard, &listener, Some(Duration::from_millis(100)));
            assert!(quiet.expect_err("no one finished").retryable);
            turned = shaking.turned_away().callers;
        }
        assert_eq!(turned.len(), 1, "{turned:?}");
        assert!(turned[0].why.message.contains("handshake"), "{turned:?}");
        drop(silent);
    }

    #[test]
    fn a_caller_past_the_most_at_once_is_turned_away_and_letting_go_ends_the_rest() {
        let (guard, _) = guard();
        let guard = guard.handshaking_within(Duration::from_hours(1));
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bound");
        let shaking = Shaking::default();
        let mut silent: Vec<TcpStream> = (0..=HANDSHAKES)
            .map(|_| TcpStream::connect(&address).expect("connected"))
            .collect();
        let quiet = shaking.next(&guard, &listener, Some(Duration::from_millis(200)));
        assert!(quiet.expect_err("no one finished").retryable);
        let turned = shaking.turned_away();
        assert_eq!(turned.callers.len(), 1, "{turned:?}");
        assert!(
            turned.callers[0].why.message.contains("its most"),
            "{turned:?}"
        );

        // Every handshake still waiting ends as the listener is let go of,
        // long before its hour.
        drop(shaking);
        for held in &mut silent {
            drop(held.read(&mut [0u8; 1]));
        }
    }
}
