//! Sending datagrams from a socket bound once per address family, and
//! keeping it: the UDP technologies' side of [`crate::socket`].

use std::io::ErrorKind;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use xcore::lock::Locked;

use crate::error::{Result, TransportError, classify};

/// The datagram socket a transport sends from: bound the first time a
/// target of its address family is sent to, IPv4 or IPv6, and kept for
/// every send after, by this transport and every clone of it.
///
/// Nine UDP technologies bound a new IPv4 socket for every datagram until
/// 2026-09-27, so each send paid a bind and an ephemeral port, and an IPv6
/// target could not be reached at all.
#[derive(Clone, Debug, Default)]
pub struct Sender {
    v4: Arc<Mutex<Option<UdpSocket>>>,
    v6: Arc<Mutex<Option<UdpSocket>>>,
    broadcast: bool,
    bound: Arc<AtomicUsize>,
}

impl Sender {
    /// A sender with nothing bound yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permitted to send to a broadcast address, as `SO_BROADCAST` says.
    #[must_use]
    pub fn broadcasting(mut self) -> Self {
        self.broadcast = true;
        self
    }

    /// Send `bytes` to `target`, `host:port`, as one datagram.
    ///
    /// # Errors
    /// Where `target` does not resolve, the socket cannot be bound, or the
    /// datagram could not be sent.
    pub fn send_to(&self, bytes: &[u8], target: &str) -> Result<()> {
        let peer = resolve(target)?;
        self.socket(peer, |socket| {
            socket
                .send_to(bytes, peer)
                .map_err(|e| classify("sending the datagram", &e))?;
            Ok(())
        })
    }

    /// Run `exchange` — a request and the answer to it — on the socket for
    /// `target`'s family, held for it alone, with nothing waiting on it
    /// from before: an answer that came after its own request gave up is
    /// not taken for the answer to the next. `exchange` is handed the
    /// address `target` resolved to.
    ///
    /// # Errors
    /// Where `target` does not resolve, the socket cannot be bound, or as
    /// `exchange` fails.
    pub fn exchange<T>(
        &self,
        target: &str,
        exchange: impl FnOnce(&UdpSocket, SocketAddr) -> Result<T>,
    ) -> Result<T> {
        let peer = resolve(target)?;
        self.socket(peer, |socket| {
            drain(socket)?;
            exchange(socket, peer)
        })
    }

    /// How many sockets this sender has bound: one per address family it
    /// has sent to, however many datagrams.
    #[must_use]
    pub fn bound(&self) -> usize {
        self.bound.load(Ordering::Relaxed)
    }

    /// `using` run on the socket for `peer`'s family, held for it alone,
    /// and bound now where it is not yet.
    fn socket<T>(
        &self,
        peer: SocketAddr,
        using: impl FnOnce(&UdpSocket) -> Result<T>,
    ) -> Result<T> {
        let (kept, any) = if peer.is_ipv4() {
            (&self.v4, "0.0.0.0:0")
        } else {
            (&self.v6, "[::]:0")
        };
        let mut held = kept.locked();
        let socket = if let Some(socket) = held.take() {
            socket
        } else {
            let socket =
                UdpSocket::bind(any).map_err(|e| classify("binding the sending socket", &e))?;
            if self.broadcast {
                socket
                    .set_broadcast(true)
                    .map_err(|e| classify("enabling broadcast", &e))?;
            }
            self.bound.fetch_add(1, Ordering::Relaxed);
            socket
        };
        using(held.insert(socket))
    }
}

/// The first address `target` resolves to.
fn resolve(target: &str) -> Result<SocketAddr> {
    target
        .to_socket_addrs()
        .map_err(|e| classify("resolving the peer", &e))?
        .next()
        .ok_or_else(|| {
            TransportError::permanent(format!("{target} names no address")).at("sending")
        })
}

/// Everything waiting on `socket`, read and dropped: late answers, and on
/// Windows the port-unreachable a send before provoked. Bounded, so a
/// flood cannot hold a send.
fn drain(socket: &UdpSocket) -> Result<()> {
    const MOST: usize = 64;
    socket
        .set_nonblocking(true)
        .map_err(|e| classify("clearing the socket", &e))?;
    let mut buffer = [0u8; 1];
    for _ in 0..MOST {
        // A datagram longer than the buffer is an error on Windows, and
        // gone all the same; only an empty socket ends the reading.
        if let Err(error) = socket.recv_from(&mut buffer)
            && error.kind() == ErrorKind::WouldBlock
        {
            break;
        }
    }
    socket
        .set_nonblocking(false)
        .map_err(|e| classify("clearing the socket", &e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn receiver(at: &str) -> Option<(UdpSocket, String)> {
        let socket = UdpSocket::bind(at).ok()?;
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let address = socket.local_addr().expect("address").to_string();
        Some((socket, address))
    }

    #[test]
    fn a_hundred_datagrams_leave_from_one_socket_bound_once() {
        let (far, address) = receiver("127.0.0.1:0").expect("bind");
        let sender = Sender::new();
        let clone = sender.clone();
        let mut from = Vec::new();
        for n in 0..100u8 {
            let sending = if n % 2 == 0 { &sender } else { &clone };
            sending.send_to(&[n], &address).expect("sent");
            let mut buffer = [0u8; 4];
            let (read, peer) = far.recv_from(&mut buffer).expect("arrived");
            assert_eq!(&buffer[..read], &[n]);
            from.push(peer);
        }
        from.dedup();
        assert_eq!(from.len(), 1, "one source port for every datagram");
        assert_eq!(sender.bound(), 1);
    }

    #[test]
    fn an_ipv6_target_is_sent_to_from_a_socket_of_its_own_family() {
        // A machine with IPv6 switched off has no [::1] to receive on.
        let Some((far, address)) = receiver("[::1]:0") else {
            return;
        };
        let sender = Sender::new();
        sender.send_to(b"six", &address).expect("sent");
        let mut buffer = [0u8; 4];
        let (read, peer) = far.recv_from(&mut buffer).expect("arrived");
        assert_eq!((&buffer[..read], peer.is_ipv6()), (&b"six"[..], true));
        let (_, four) = receiver("127.0.0.1:0").expect("bind");
        sender.send_to(b"four", &four).expect("sent");
        assert_eq!(sender.bound(), 2, "one per family");
    }

    #[test]
    fn an_answer_that_came_late_is_not_taken_for_the_next_one() {
        let (far, address) = receiver("127.0.0.1:0").expect("bind");
        let sender = Sender::new();
        // The far end answers inside the exchange, on this thread, between
        // the question and the read: a far end on a thread of its own was
        // first scheduled up to 172 ms after the question under load, and
        // a full estate run once saw the asker's whole wait spent before
        // it answered (2026-11-04).
        let ask = |question: &[u8], late: bool| {
            sender.exchange(&address, |socket, peer| {
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|e| classify("timeout", &e))?;
                socket
                    .send_to(question, peer)
                    .map_err(|e| classify("send", &e))?;
                let mut heard = [0u8; 8];
                let (read, asker) = far.recv_from(&mut heard).expect("asked");
                if late {
                    far.send_to(b"late", asker).expect("late");
                }
                far.send_to(&heard[..read], asker).expect("answered");
                let mut buffer = [0u8; 8];
                let read = socket.recv(&mut buffer).map_err(|e| classify("recv", &e))?;
                Ok(buffer[..read].to_vec())
            })
        };
        // The first answer read was "late"; "one" is still waiting.
        assert_eq!(ask(b"one", true).expect("first"), b"late");
        assert_eq!(ask(b"two", false).expect("second"), b"two");
    }
}
