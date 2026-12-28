//! Datagram sockets the way every UDP technology opens and reads them: bind
//! with the receive timeout applied, hold a burst, join a multicast group,
//! and take one datagram with its sender. Ten technologies each wrote the
//! receive before 2026-12-09; it is here once.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use super::unbound;
use crate::error::{Result, TransportError, classify};

/// Bind a datagram socket at `bind` with `timeout` on its receives, and
/// report the address actually assigned.
///
/// # Errors
/// Where the address is taken, malformed, or not permitted.
pub fn bind_udp(bind: &str, timeout: Option<Duration>) -> Result<(UdpSocket, String)> {
    let socket = UdpSocket::bind(bind).map_err(|e| unbound("the socket", bind, &e))?;
    if let Some(timeout) = timeout {
        socket
            .set_read_timeout(Some(timeout))
            .map_err(|e| classify("setting the receive timeout", &e))?;
    }
    let local = socket
        .local_addr()
        .map_err(|e| classify("reading the bound address", &e))?;
    Ok((socket, local.to_string()))
}

/// Have `socket` hold `bytes` of datagrams before the operating system
/// drops the next: a datagram arriving at a full receive buffer is lost
/// without a word. Windows gives a socket 64 KiB, one large datagram, so a
/// protocol that writes a burst of them — a DDS sample in fragments — lost
/// one whenever its reader was not scheduled in time (2026-10-06). Linux
/// caps what is asked at `net.core.rmem_max`.
///
/// # Errors
/// Where the operating system refuses the option.
pub fn hold(socket: &UdpSocket, bytes: usize) -> Result<()> {
    rustix::net::sockopt::set_socket_recv_buffer_size(socket, bytes)
        .map_err(|e| classify("setting the receive buffer", &e.into()))
}

/// The group and the `0.0.0.0:port` to bind for it, where `bind` is a
/// multicast address; `None` where it is a unicast one.
#[must_use]
pub fn multicast_group(bind: &str) -> Option<(Ipv4Addr, String)> {
    let address: SocketAddrV4 = bind.parse().ok()?;
    address
        .ip()
        .is_multicast()
        .then(|| (*address.ip(), format!("0.0.0.0:{}", address.port())))
}

/// Bind a datagram socket at `bind` with `timeout` on its receives, and
/// where `bind` is a multicast address bind its port on every interface
/// and join the group. mDNS and SSDP both live on a group and both wrote
/// this before 2026-09-14 (ADR-0044); a test binds `127.0.0.1:0` and
/// never joins.
///
/// # Errors
/// Where the address is taken, malformed, or not permitted, or the group
/// could not be joined.
pub fn bind_multicast(bind: &str, timeout: Option<Duration>) -> Result<(UdpSocket, String)> {
    let Some((group, port)) = multicast_group(bind) else {
        return bind_udp(bind, timeout);
    };
    let (socket, local) = bind_udp(&port, timeout)?;
    socket
        .join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)
        .map_err(|e| classify("joining the group", &e))?;
    Ok((socket, local))
}

/// Take one datagram on `socket` into `buffer`, within the socket's receive
/// timeout: what arrived, as the part of `buffer` it filled, and who sent
/// it. A datagram longer than `buffer` is cut to it, as the operating
/// system cuts one; the technology sizes `buffer` to the largest its
/// protocol sends (`net::MAX_DATAGRAM` for any).
///
/// # Errors
/// Where nothing arrived within the timeout (retryable), or the receive
/// failed.
pub fn receive_datagram<'b>(
    socket: &UdpSocket,
    buffer: &'b mut [u8],
) -> Result<(&'b [u8], SocketAddr)> {
    crate::turned::reading();
    let (read, peer) = socket
        .recv_from(buffer)
        .map_err(|e| crate::turned::waited("receiving a datagram", &e))?;
    let room = buffer.len();
    let taken = buffer.get(..read).ok_or_else(|| {
        TransportError::permanent(format!(
            "the operating system said it filled {read} bytes of a {room}-byte buffer"
        ))
    })?;
    crate::turned::datagram(peer);
    Ok((taken, peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multicast_group_is_known_and_a_unicast_bind_joins_nothing() {
        let (group, port) = multicast_group("224.0.0.251:5353").expect("multicast");
        assert_eq!(group, Ipv4Addr::new(224, 0, 0, 251));
        assert_eq!(port, "0.0.0.0:5353");
        assert!(multicast_group("127.0.0.1:5353").is_none());
        assert!(multicast_group("nonsense").is_none());
        let (_, address) = bind_multicast("127.0.0.1:0", None).expect("unicast");
        assert!(address.starts_with("127.0.0.1:") && !address.ends_with(":0"));
    }

    #[test]
    fn a_datagram_is_taken_with_its_sender_and_a_silent_socket_times_out() {
        let wait = Some(Duration::from_secs(2));
        let (receiving, address) = bind_udp("127.0.0.1:0", wait).expect("bound");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bound");
        sender.send_to(b"ping", &address).expect("sent");
        let mut buffer = [0u8; 16];
        let (bytes, peer) = receive_datagram(&receiving, &mut buffer).expect("taken");
        assert_eq!(bytes, b"ping");
        assert_eq!(peer, sender.local_addr().expect("its address"));
        let (silent, _) = bind_udp("127.0.0.1:0", Some(Duration::from_millis(50))).expect("bound");
        let error = receive_datagram(&silent, &mut buffer).expect_err("nothing came");
        assert!(error.retryable, "{error}");
        assert!(
            error.message.starts_with("receiving a datagram: "),
            "{error}"
        );
    }
}
