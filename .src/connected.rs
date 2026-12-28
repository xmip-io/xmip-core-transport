//! A connection a technology made to its far end, in the clear or in Xmip's
//! TLS, as a buffered reader and a writer: what a client reads and writes
//! without knowing which.
//!
//! A Location asks for TLS by [`TLS`](crate::configured::TLS), and
//! [`client_tls`](crate::configured::client_tls) reads what it asked. The
//! far end's certificate is checked before [`connect`] returns, so nothing a
//! client says, a password least of all, is said before it.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub use tls::ClientSettings;

use crate::error::{Result, classify, protocol_error};
use crate::socket;

/// What a client connection is read from: its socket, or its TLS over it.
pub struct Reading(Source);

/// Where [`Reading`] reads.
enum Source {
    /// The socket.
    Clear(TcpStream),
    /// The socket, past what was read ahead of where the client began.
    Ahead(BufReader<TcpStream>),
    /// The TLS over it.
    Secured(Box<dyn Secured>),
}

/// The reading side of a TLS connection, and the socket it reads.
trait Secured: Read + Send {
    fn socket(&self) -> &TcpStream;
}

impl<C: Send> Secured for tls::duplex::Reading<C>
where
    Self: Read,
{
    fn socket(&self) -> &TcpStream {
        self.socket()
    }
}

/// What a client connection is written to: its socket, or its TLS over it.
pub struct Writing {
    socket: TcpStream,
    secured: Option<Box<dyn Write + Send>>,
}

/// The socket, and whether it is in TLS: a session's keys are not shown.
impl std::fmt::Debug for Reading {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reading")
            .field("socket", self.socket())
            .field("secured", &matches!(self.0, Source::Secured(_)))
            .finish()
    }
}

/// As [`Reading`]'s.
impl std::fmt::Debug for Writing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writing")
            .field("socket", &self.socket)
            .field("secured", &self.secured.is_some())
            .finish()
    }
}

impl Reading {
    /// The socket beneath, the one it reads: its timeouts are read and set
    /// here.
    #[must_use]
    pub fn socket(&self) -> &TcpStream {
        match &self.0 {
            Source::Clear(socket) => socket,
            Source::Ahead(reader) => reader.get_ref(),
            Source::Secured(secured) => secured.socket(),
        }
    }
}

/// A connection whose reads can be looked at without waiting: the socket
/// they are made on.
pub trait ReadOn: Read {
    /// The socket each read is made on.
    fn read_on(&self) -> &TcpStream;
}

impl ReadOn for Reading {
    fn read_on(&self) -> &TcpStream {
        self.socket()
    }
}

impl ReadOn for TcpStream {
    fn read_on(&self) -> &TcpStream {
        self
    }
}

/// Whether the far end has said more than `reader` handed over: looked for
/// without waiting, and kept for the next read. A connection that ended or
/// broke says so at its next read, which waits for nothing, so that counts.
pub fn come<R: ReadOn>(reader: &mut BufReader<R>) -> bool {
    if !reader.buffer().is_empty() {
        return true;
    }
    if reader.get_ref().read_on().set_nonblocking(true).is_err() {
        return true;
    }
    let quiet = reader
        .fill_buf()
        .is_err_and(|error| error.kind() == ErrorKind::WouldBlock);
    let waits_again = reader.get_ref().read_on().set_nonblocking(false);
    waits_again.is_err() || !quiet
}

/// The reads `reader` makes, for a stop to end the one that waits.
///
/// # Errors
/// Where the system gives no second handle to the socket.
pub fn reads<R: ReadOn>(reader: &BufReader<R>) -> Result<net::reads::Reads> {
    net::reads::Reads::of(reader.get_ref().read_on())
        .map_err(|error| classify("keeping the socket", &error))
}

impl Writing {
    /// The socket beneath: what [`alive`](crate::pool::alive) asks after.
    #[must_use]
    pub const fn socket(&self) -> &TcpStream {
        &self.socket
    }
}

impl Read for Reading {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.0 {
            Source::Clear(socket) => socket.read(buffer),
            Source::Ahead(reader) => reader.read(buffer),
            Source::Secured(secured) => secured.read(buffer),
        }
    }
}

impl Write for Writing {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match &mut self.secured {
            Some(secured) => secured.write(bytes),
            None => self.socket.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.secured {
            Some(secured) => secured.flush(),
            None => self.socket.flush(),
        }
    }
}

/// Connect to `server`, `host:port`, within `timeout`, in TLS as `guard`
/// says where there is one.
///
/// # Errors
/// As [`socket::connect_tcp`], and as [`over`].
pub fn connect(
    server: &str,
    timeout: Option<Duration>,
    guard: Option<&ClientSettings>,
) -> Result<(BufReader<Reading>, Writing)> {
    over(socket::connect_tcp(server, timeout)?, server, guard)
}

/// The connection `tcp` made to `server`, `host:port`, taken into TLS as
/// `guard` says where there is one: from its first byte, or from where a
/// protocol that opens in the clear has come to.
///
/// # Errors
/// Where the socket could not be shared, the far end speaks no TLS, or its
/// certificate is not trusted or not for the name checked.
pub fn over(
    tcp: TcpStream,
    server: &str,
    guard: Option<&ClientSettings>,
) -> Result<(BufReader<Reading>, Writing)> {
    let (opening, socket) = socket::split(tcp)?;
    onward(opening, socket, server, guard)
}

/// As [`over`], from where `opening` has read a protocol's words in the clear
/// to: what it has read ahead is kept where the connection stays in the
/// clear, and refused before TLS, where it would be no one's word.
///
/// # Errors
/// As [`over`], and where the far end said more before TLS than was read.
pub fn onward(
    opening: BufReader<TcpStream>,
    socket: TcpStream,
    server: &str,
    guard: Option<&ClientSettings>,
) -> Result<(BufReader<Reading>, Writing)> {
    let Some(guard) = guard else {
        let reading = Reading(if opening.buffer().is_empty() {
            Source::Clear(opening.into_inner())
        } else {
            Source::Ahead(opening)
        });
        let writing = Writing {
            socket,
            secured: None,
        };
        return Ok((BufReader::new(reading), writing));
    };
    nothing_ahead(&opening)?;
    let tcp = opening.into_inner();
    let host = net::authority::host_of(server);
    let split = tls::duplex::split(guard.client(host, tcp)?)?;
    let reading = Reading(Source::Secured(Box::new(split.reading)));
    let writing = Writing {
        socket,
        secured: Some(Box::new(split.writing)),
    };
    Ok((BufReader::new(reading), writing))
}

/// Whether `opening` holds nothing read ahead, asked as a connection that
/// opened in the clear turns to TLS: what is held there TLS would never read
/// — the start of its handshake, lost — or somebody on the path wrote, to be
/// taken for a word said inside TLS. Either end asks.
///
/// # Errors
/// Where the far end said more in the clear than it may.
pub fn nothing_ahead(opening: &BufReader<impl Read>) -> Result<()> {
    opening
        .buffer()
        .is_empty()
        .ok_or_else(|| protocol_error("the far end said more before TLS than it may"))
}

/// A far end in TLS before a plain one at `address`, for a technology's
/// tests: the address to connect to, and the trust that takes its
/// certificate. The first `lines` lines the plain end says are passed on in
/// the clear, for a protocol that greets before its TLS starts. It serves
/// every client for as long as the test's process lives.
///
/// # Errors
/// Where its certificate or its listener cannot be made.
#[cfg(any(test, feature = "test-support"))]
pub fn behind_tls(address: &str, lines: usize) -> Result<(String, ClientSettings)> {
    let (certificate, identity) = tls::fixture::signed("localhost");
    let config = tls::server_config(identity.as_bytes(), identity.as_bytes())?;
    let config = std::sync::Arc::new(config);
    let failed = |error: std::io::Error| classify("standing the far end", &error);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(failed)?;
    let guarded = listener.local_addr().map_err(failed)?.to_string();
    let plain = address.to_string();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let (config, plain) = (std::sync::Arc::clone(&config), plain.clone());
            // A client that ends mid-way ends its own connection alone.
            std::thread::spawn(move || relay(client, &plain, lines, config));
        }
    });
    let trust = ClientSettings::anchored(certificate.as_bytes())?.named("localhost");
    Ok((guarded, trust))
}

/// Carry one client's bytes to the plain end at `address` and back.
#[cfg(any(test, feature = "test-support"))]
fn relay(
    mut client: TcpStream,
    address: &str,
    lines: usize,
    config: std::sync::Arc<tls::ServerConfig>,
) -> Result<()> {
    let failed = |error: std::io::Error| classify("relaying", &error);
    let mut plain = socket::connect_tcp(address, Some(crate::loopback::LOOPBACK_TIMEOUT))?;
    let mut said = 0;
    while said < lines {
        let mut byte = [0; 1];
        plain.read_exact(&mut byte).map_err(failed)?;
        client.write_all(&byte).map_err(failed)?;
        said = said.saturating_add(usize::from(byte == *b"\n"));
    }
    let mut split = tls::duplex::split(tls::server(client, config)?)?;
    let mut answers = plain.try_clone().map_err(failed)?;
    std::thread::spawn(move || {
        // The client reads the end where either side ended.
        drop(std::io::copy(&mut answers, &mut split.writing));
        split.writing.close();
    });
    let carried = std::io::copy(&mut split.reading, &mut plain).map_err(failed);
    plain.shutdown(std::net::Shutdown::Both).map_err(failed)?;
    carried.map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    const PATIENCE: Option<Duration> = Some(Duration::from_secs(5));

    /// A far end that greets with a line and echoes the next.
    fn echoing() -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("it should bind");
        let address = listener.local_addr().expect("an address").to_string();
        let far = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a client should come");
            let (mut reader, mut writer) = socket::split(stream).expect("split");
            writer.write_all(b"hello\n").expect("greeted");
            let mut line = String::new();
            reader.read_line(&mut line).expect("a line");
            writer.write_all(line.as_bytes()).expect("echoed");
        });
        (address, far)
    }

    fn line(reader: &mut BufReader<Reading>) -> String {
        let mut line = String::new();
        reader.read_line(&mut line).expect("a line should come");
        line
    }

    #[test]
    fn a_line_goes_and_comes_in_the_clear_and_in_tls() {
        for guarded in [false, true] {
            let (plain, far) = echoing();
            let (address, trust) = if guarded {
                let (address, trust) = behind_tls(&plain, 0).expect("a far end in TLS");
                (address, Some(trust))
            } else {
                (plain, None)
            };
            let (mut reader, mut writer) =
                connect(&address, PATIENCE, trust.as_ref()).expect("connected");
            assert_eq!(line(&mut reader), "hello\n");
            writer.write_all(b"again\n").expect("written");
            assert_eq!(line(&mut reader), "again\n");
            far.join().expect("the far end should not panic");
        }
    }

    #[test]
    fn what_has_come_is_told_without_waiting_and_the_next_read_waits_again() {
        for guarded in [false, true] {
            let (plain, far) = echoing();
            let (address, trust) = if guarded {
                let (address, trust) = behind_tls(&plain, 0).expect("a far end in TLS");
                (address, Some(trust))
            } else {
                (plain, None)
            };
            let (mut reader, mut writer) =
                connect(&address, PATIENCE, trust.as_ref()).expect("connected");
            let mut first = [0; 1];
            reader.read_exact(&mut first).expect("the greeting");
            assert!(come(&mut reader), "the rest of the line");
            assert_eq!(line(&mut reader), "ello\n");
            assert!(!come(&mut reader), "the far end waits for a line");
            writer.write_all(b"again\n").expect("written");
            assert_eq!(line(&mut reader), "again\n", "a read that waits");
            far.join().expect("the far end should not panic");
        }
    }

    #[test]
    fn a_far_end_whose_certificate_is_not_trusted_is_told_nothing() {
        let (plain, _far) = echoing();
        let (address, trust) = behind_tls(&plain, 0).expect("a far end in TLS");
        let (_, stranger) = behind_tls(&plain, 0).expect("a far end in TLS");
        assert!(connect(&address, PATIENCE, Some(&stranger)).is_err());
        let renamed = trust.named("other.example");
        assert!(connect(&address, PATIENCE, Some(&renamed)).is_err());
    }

    #[test]
    fn what_is_read_ahead_is_kept_in_the_clear_and_refused_before_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("it should bind");
        let address = listener.local_addr().expect("an address").to_string();
        let opened = || {
            let near = socket::connect_tcp(&address, PATIENCE).expect("connected");
            let (mut far, _) = listener.accept().expect("a client should come");
            far.write_all(b"hello\nmore\n").expect("said");
            let (mut opening, socket) = socket::split(near).expect("split");
            let mut greeting = String::new();
            opening.read_line(&mut greeting).expect("greeted");
            assert_eq!(opening.buffer(), b"more\n", "read ahead");
            (opening, socket, far)
        };
        let (opening, socket, far) = opened();
        let (mut reader, _writer) = onward(opening, socket, &address, None).expect("clear");
        assert_eq!(line(&mut reader), "more\n");
        drop(far);
        let (opening, socket, _far) = opened();
        let trust = ClientSettings::native();
        let Err(refused) = onward(opening, socket, &address, Some(&trust)) else {
            panic!("what was said before TLS is no one's word");
        };
        assert!(refused.message.contains("before TLS"), "{refused}");
    }
}
