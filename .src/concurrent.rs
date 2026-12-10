//! A far end that serves every client a listener accepts, each on a thread
//! of its own, until it is let go.
//!
//! A loopback's far end serves its one client for one round (`listening.rs`);
//! a far end several near ends reach at once — the receiving nodes of a
//! cluster racing for the same files at one server (ADR-0024, amendment
//! 2026-10-13; the System Tests' drop box, ADR-0028, amendment 2026-10-13) —
//! serves them all, together. FTP and SFTP both stand one up; the accepting
//! is written here once.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use crate::error::{Result, classify, panicked};

/// A listener serving its clients. [`Concurrent::stop`] stops the accepting
/// and waits for it; dropped, it is told to stop and not waited on. Each
/// client's session ends as the client leaves or its reads time out.
#[derive(Debug)]
pub struct Concurrent {
    address: String,
    stopped: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

impl Concurrent {
    /// Serve every connection `listener` accepts with `serve`, on a thread
    /// named `name` each.
    ///
    /// # Errors
    /// Where the listener's address could not be read, or no thread
    /// started.
    pub fn start(
        listener: TcpListener,
        name: &str,
        serve: impl Fn(TcpStream) + Send + Sync + 'static,
    ) -> Result<Self> {
        let address = listener
            .local_addr()
            .map(reached)
            .map_err(|e| classify("reading the listener's address", &e))?
            .to_string();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let serve = Arc::new(serve);
        let named = name.to_string();
        let accepting = std::thread::Builder::new()
            .name(format!("{name}-accepting"))
            .spawn(move || {
                for accepted in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = accepted else {
                        continue;
                    };
                    let serve = Arc::clone(&serve);
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "each client's thread runs on its own until the client leaves; \
                                  one that could not start drops its client's connection, and \
                                  the others are served"
                    )]
                    let _ = std::thread::Builder::new()
                        .name(named.clone())
                        .spawn(move || serve(stream));
                }
            })
            .map_err(|e| classify("starting a far end", &e))?;
        Ok(Self {
            address,
            stopped,
            accepting: Some(accepting),
        })
    }

    /// Where clients connect: the loopback, where the listener is on every
    /// address.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Stop accepting, and wait for the accepting thread to end: what an
    /// owner shutting down calls, so a far end's port is free when it
    /// returns.
    ///
    /// # Errors
    /// Where the accepting thread panicked.
    pub fn stop(mut self) -> Result<()> {
        self.signal().map_or(Ok(()), |accepting| {
            accepting
                .join()
                .map_err(|payload| panicked("the accepting thread", &*payload))
        })
    }

    /// Tell the accepting thread to stop, and hand it back once.
    fn signal(&mut self) -> Option<JoinHandle<()>> {
        let accepting = self.accepting.take()?;
        self.stopped.store(true, Ordering::SeqCst);
        // The accept waits for a client: one more, through the bounded
        // throwaway connect, lets it see the stop, so a stop never waits on
        // the operating system's own schedule.
        crate::loopback::poke(&self.address);
        Some(accepting)
    }
}

/// Where a client on this machine reaches a listener bound at `local`: the
/// loopback of its family where it listens on every address. The stop's
/// wake connects there, as Windows refuses a connect to the unspecified
/// address (Winsock `connect`, `WSAEADDRNOTAVAIL`), and a stop that could
/// not wake the accepting would wait on it for good.
fn reached(local: SocketAddr) -> SocketAddr {
    let mut reached = local;
    if local.ip().is_unspecified() {
        reached.set_ip(if local.is_ipv4() {
            Ipv4Addr::LOCALHOST.into()
        } else {
            Ipv6Addr::LOCALHOST.into()
        });
    }
    reached
}

/// Dropped without [`Concurrent::stop`]: told to stop, never waited on, as
/// a drop neither blocks nor fails. The accepting thread ends at the wake
/// the stop sends it, on its own.
impl Drop for Concurrent {
    fn drop(&mut self) {
        drop(self.signal());
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn every_client_is_served_at_once_and_a_stop_ends_the_accepting() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let far = Concurrent::start(listener, "echo", |mut stream| {
            let mut byte = [0];
            if stream.read_exact(&mut byte).is_ok() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a client gone before its echo fails its own read, as the test asserts"
                )]
                let _ = stream.write_all(&byte);
            }
        })
        .expect("serving");
        // Both connected before either speaks: served together.
        let mut clients: Vec<TcpStream> = (0..2)
            .map(|_| TcpStream::connect(far.address()).expect("connected"))
            .collect();
        for (client, at) in clients.iter_mut().zip([0u8, 1]).rev() {
            client.write_all(&[at]).expect("asked");
            let mut back = [9];
            client.read_exact(&mut back).expect("answered");
            assert_eq!(back[0], at);
        }
        far.stop().expect("the accepting thread ended");
    }

    #[test]
    fn a_listener_on_every_address_is_reached_on_the_loopback() {
        let reached_at = |local: &str| reached(local.parse().expect("an address")).to_string();
        assert_eq!(reached_at("0.0.0.0:7"), "127.0.0.1:7");
        assert_eq!(reached_at("[::]:7"), "[::1]:7");
        assert_eq!(reached_at("192.0.2.4:7"), "192.0.2.4:7");
    }
}
