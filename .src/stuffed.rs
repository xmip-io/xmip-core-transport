//! The dot-stuffed block mail speaks: SMTP's DATA (RFC 5321 section 4.5.2)
//! and POP3's multi-line response (RFC 1939 section 3) are the same shape —
//! bytes, a period doubled where one starts a line, ended by a line that is
//! one period.
//!
//! Standard mail keeps the CRLF of the last data line. Only a negotiated
//! Xmip octet block adds and removes a separate framing CRLF, preserving
//! empty, unterminated and already terminated Streams without guessing.
//!
//! **A bare LF is a line's end to a mail server that is not Xmip**, whatever
//! RFC 5321 section 2.3.8 says: a period after one is doubled as after a
//! CRLF, so no body ends its own block there and has the rest read as
//! commands on Xmip's session. A server that takes CRLF alone keeps that
//! period doubled. An octet block needs none of it: both peers agreed that
//! CRLF alone ends a line, and its bytes come back as they were.
//!
//! **Stuffed as it is written** ([`Stuffing`]): a block is stuffed a piece
//! at a time as its body is read, a line that straddles two pieces — its
//! CR in one, its LF in the next, or a period opening a line at the start
//! of a piece — carried across them, so SMTP sends a Message of any size
//! holding a piece of it (open problem 38, 2026-12-02). [`stuff`] is the
//! same writer over bytes held in memory: one code path.
//!
//! A block comes from a Party, so it is read with checked arithmetic and
//! checked indexing (learn-rust-design.md, rule 13), as the whole crate is.

use std::io::{self, BufRead, Write};

use crate::error::{Result, protocol_error};

/// A peer must advertise this capability and the client must select
/// its dedicated command. Ordinary DATA and RETR always use mail lines.
pub const OCTETS: &str = "X-XMIP-OCTETS";

const DOT: &[u8] = b".\r\n";
const WITH_BREAK: &[u8] = b"\r\n.\r\n";

/// The meaning of the break before the final dot line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Framing {
    /// Finish an incomplete last line. An empty block has no lines.
    #[default]
    Mail,
    /// Both peers explicitly agreed to separate the bytes from the dot line.
    Octets,
}

/// Size a standard mail client retrieves, before byte stuffing.
#[must_use]
pub fn mail_size(bytes: &[u8]) -> usize {
    if bytes.is_empty() || bytes.ends_with(b"\r\n") {
        bytes.len()
    } else {
        bytes.len().saturating_add(2)
    }
}

/// `bytes` as the block goes on the wire: a period doubled at the start and
/// after every line's end, then the terminator.
#[must_use]
pub fn stuff(bytes: &[u8]) -> Vec<u8> {
    Framing::Mail.encode(bytes)
}

impl Framing {
    /// Frame an in-memory block with the same writer used for streaming.
    #[must_use]
    pub fn encode(self, bytes: &[u8]) -> Vec<u8> {
        let mut stuffing = Stuffing::new(Vec::with_capacity(bytes.len().saturating_add(8)), self);
        // Bytes held in memory take every write: nothing here fails.
        stuffing
            .write_all(bytes)
            .and_then(|()| stuffing.end())
            .unwrap_or_default()
    }
}

/// A writer that dot-stuffs what is written through it into `W`, a piece
/// at a time: a period doubled where one starts a line — at the block's
/// start and after every CRLF, the CR and the LF in one piece or two, and
/// as [`Framing::Mail`] after a bare LF too — every other byte as it is,
/// and the terminator once the block ends ([`Stuffing::end`]).
#[derive(Debug)]
pub struct Stuffing<W: Write> {
    inner: W,
    /// The framing agreed before the first byte.
    framing: Framing,
    /// Whether nothing was written yet, or a CRLF last: where the
    /// terminator needs no break of its own.
    broken: bool,
    /// Whether a period written next is doubled.
    at_line_start: bool,
    /// Whether the last byte written was a CR.
    after_cr: bool,
}

impl<W: Write> Stuffing<W> {
    /// A block about to be written into `inner`, framed as `framing`.
    #[must_use]
    pub const fn new(inner: W, framing: Framing) -> Self {
        Self {
            inner,
            framing,
            broken: true,
            at_line_start: true,
            after_cr: false,
        }
    }

    /// The terminator written after what was written: the block ended, and
    /// what it was written into.
    ///
    /// # Errors
    /// Where `W` refused the terminator.
    pub fn end(mut self) -> io::Result<W> {
        let marker = if self.broken && self.framing == Framing::Mail {
            DOT
        } else {
            WITH_BREAK
        };
        self.inner.write_all(marker)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for Stuffing<W> {
    /// Every byte of `bytes`, written in the runs between the periods that
    /// open a line, each of those doubled.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut run = 0;
        for (at, &byte) in bytes.iter().enumerate() {
            if self.at_line_start && byte == b'.' {
                self.inner
                    .write_all(bytes.get(run..at).unwrap_or_default())?;
                self.inner.write_all(b".")?;
                run = at;
            }
            self.broken = byte == b'\n' && self.after_cr;
            self.at_line_start = self.broken || (byte == b'\n' && self.framing == Framing::Mail);
            self.after_cr = byte == b'\r';
        }
        self.inner.write_all(bytes.get(run..).unwrap_or_default())?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The bytes a block on the wire carried: everything before the first
/// terminator, the doubled periods undone.
///
/// Never holds more than `max` and the terminator: each line is read by
/// `net::read::until` under what is left.
///
/// # Errors
/// The connection closed before the terminator, or the block passed `max`.
pub fn read_stuffed(reader: &mut impl BufRead, max: usize) -> Result<Vec<u8>> {
    Framing::Mail.read(reader, max)
}

impl Framing {
    /// Read one block, charging the limit to decoded bytes. Remove a stuffed
    /// period before reading another line so a dot-heavy block fits too.
    ///
    /// # Errors
    /// An incomplete block, a read failure or more than `max` bytes.
    pub fn read(self, reader: &mut impl BufRead, max: usize) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        let limit = match self {
            Self::Mail => max,
            Self::Octets => max.saturating_add(2),
        };
        loop {
            let start = body.len();
            let line_start = body.is_empty() || body.ends_with(b"\r\n");
            if net::read::until(reader, b'\n', limit.saturating_add(DOT.len()), &mut body)? == 0 {
                return Err(protocol_error("a block that ended before its terminator"));
            }
            if line_start && let Some(line) = body.get_mut(start..) {
                if line == DOT {
                    body.truncate(start);
                    if self == Self::Octets {
                        if !body.ends_with(b"\r\n") {
                            return Err(protocol_error("missing octet block separator"));
                        }
                        body.truncate(start.saturating_sub(2));
                    }
                    return Ok(body);
                }
                if line.starts_with(b"..") {
                    line.rotate_left(1);
                    body.truncate(body.len().saturating_sub(1));
                }
            }
            if body.len() > limit {
                return Err(protocol_error("mail block exceeds the body limit"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(bytes: &[u8]) -> Vec<u8> {
        Framing::Octets
            .read(&mut Framing::Octets.encode(bytes).as_slice(), 1 << 20)
            .expect("read")
    }

    #[test]
    fn text_goes_on_the_wire_as_it_always_did() {
        assert_eq!(stuff(b"one\r\ntwo"), b"one\r\ntwo\r\n.\r\n");
        assert_eq!(stuff(b".hidden\r\n..x"), b"..hidden\r\n...x\r\n.\r\n");
        assert_eq!(stuff(b""), b".\r\n");
    }

    /// A server that takes a bare LF for a line's end reads no end of the
    /// block in a body, nor the command after it: open problem 348.
    #[test]
    fn a_body_ends_no_block_behind_a_bare_lf_and_an_octet_block_keeps_its_bytes() {
        let hostile = b"hi\n.\r\nMAIL FROM:<x@y>\r\n";
        assert_eq!(stuff(hostile), b"hi\n..\r\nMAIL FROM:<x@y>\r\n.\r\n");
        assert_eq!(stuff(b"a\n.\n"), b"a\n..\n\r\n.\r\n", "ended by a CRLF");
        assert!(Framing::Octets.encode(hostile).starts_with(hostile));
        assert_eq!(round(hostile), hostile);
    }

    #[test]
    fn every_shape_of_bytes_comes_back_whole() {
        for bytes in [
            &b""[..],
            b".",
            b"a",
            b"a\r\n",
            b"a\r\n\r\n",
            b"a\nb",
            b"\r\n.\r\n",
            b".\r\n.\r\n.",
            b"\n.",
            b"\r",
            b"\x00\xff\r\n\xfe",
        ] {
            assert_eq!(round(bytes), bytes, "{bytes:?}");
        }
        let every: Vec<u8> = (0..=255).collect();
        assert_eq!(round(&every), every);
        let storm = b"\r\n".repeat(400);
        assert_eq!(round(&storm), storm);
    }

    /// `pieces` written one after another through one [`Stuffing`].
    fn stuffed_in(pieces: &[&[u8]]) -> Vec<u8> {
        let mut stuffing = Stuffing::new(Vec::new(), Framing::Mail);
        for piece in pieces {
            stuffing.write_all(piece).expect("written");
        }
        stuffing.end().expect("ended")
    }

    #[test]
    fn a_line_straddling_two_pieces_is_stuffed_as_one() {
        // Open problem 38, 2026-12-02: a block stuffed as its body is read
        // carries the line across the pieces it is read in.
        let cases: [(&[&[u8]], &[u8]); 5] = [
            (&[b"a\r", b"\n.b"], b"a\r\n..b\r\n.\r\n"),
            (&[b"a\r\n", b".b"], b"a\r\n..b\r\n.\r\n"),
            (&[b".", b"."], b"...\r\n.\r\n"),
            (&[b"a\r", b"x\n", b".b"], b"a\rx\n..b\r\n.\r\n"),
            (&[b"", b".a", b""], b"..a\r\n.\r\n"),
        ];
        for (pieces, wire) in cases {
            assert_eq!(stuffed_in(pieces), wire, "{pieces:?}");
        }
    }

    #[test]
    fn written_in_pieces_of_any_size_a_block_is_the_block_written_whole() {
        let mut bytes = b".lead\r\n..two\r\n\r\n.\r\nx\r".repeat(37);
        bytes.extend((0..=255).cycle().take(4099));
        for size in [1, 2, 3, 5, 7, 64, 4096] {
            let pieces: Vec<&[u8]> = bytes.chunks(size).collect();
            assert_eq!(stuffed_in(&pieces), stuff(&bytes), "pieces of {size}");
        }
        assert_eq!(round(&bytes), bytes);
    }

    #[test]
    fn each_mode_ends_at_the_dot_line_even_with_single_byte_reads() {
        for framing in [Framing::Mail, Framing::Octets] {
            for body in [b"".as_slice(), b".\r\n.\r\n", b"a\r\n\r\n", b".one", b"x\r"] {
                let mut wire = framing.encode(body);
                wire.extend_from_slice(b"NEXT\r\n");
                let mut expected = body.to_vec();
                if framing == Framing::Mail && mail_size(body) > body.len() {
                    expected.extend_from_slice(b"\r\n");
                }
                let mut reader = io::BufReader::with_capacity(1, wire.as_slice());
                assert_eq!(
                    framing.read(&mut reader, expected.len()).expect("read"),
                    expected
                );
                assert_eq!(reader.into_inner(), b"NEXT\r\n");
                if !expected.is_empty() {
                    assert!(
                        framing
                            .read(&mut wire.as_slice(), expected.len() - 1)
                            .is_err()
                    );
                }
            }
        }
        assert!(Framing::Octets.read(&mut &b".\r\n"[..], 0).is_err());
    }

    #[test]
    fn a_standard_sender_reads_and_a_cut_block_refuses() {
        assert_eq!(
            read_stuffed(&mut &b"one\r\ntwo\r\n.\r\n"[..], 1 << 20).expect("read"),
            b"one\r\ntwo\r\n"
        );
        assert_eq!(
            read_stuffed(&mut &b".\r\n"[..], 1 << 20).expect("read"),
            b""
        );
        assert!(read_stuffed(&mut &b"never ends\r\n"[..], 1 << 20).is_err());
        assert!(read_stuffed(&mut &b"too long\r\n.\r\n"[..], 3).is_err());
        let endless = vec![b'x'; 64];
        assert!(
            read_stuffed(&mut endless.as_slice(), 8).is_err(),
            "a line that never ends is refused at the ceiling, not held"
        );
    }
}
