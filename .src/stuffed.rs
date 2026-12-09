//! The dot-stuffed block mail speaks: SMTP's DATA (RFC 5321 section 4.5.2)
//! and POP3's multi-line response (RFC 1939 section 3) are the same shape —
//! bytes, a period doubled where one starts a line, ended by a line that is
//! one period.
//!
//! Until 2026-09-10 both technologies cut the bytes into lines, wrote each
//! with CRLF and joined them back with CRLF: a bare LF came back as CRLF and
//! a trailing CRLF was lost, which the System Tests' edge payloads found. This
//! writes the bytes as they are — a period doubled at the start and after
//! every CRLF, the terminator after — and reads them back to the first
//! `CRLF . CRLF`, so what was sent is what arrives. Text mail is on the wire
//! exactly as before; only bytes that were never lines survive now too. A
//! peer that reads by lines and canonicalises a bare LF is doing what the
//! RFCs allow; between two Xmip ends nothing is canonicalised.
//!
//! **Stuffed as it is written** ([`Stuffing`]): a block is stuffed a piece
//! at a time as its body is read, a line that straddles two pieces — its
//! CR in one, its LF in the next, or a period opening a line at the start
//! of a piece — carried across them, so SMTP sends a Message of any size
//! holding a piece of it (open problem 38, 2026-12-02). [`stuff`] is the
//! same writer over bytes held in memory: one code path.
//!
//! A block comes from a Party, so it is read with checked arithmetic and
//! checked indexing (learn-rust-design.md, rule 13).
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io::{self, BufRead, Write};

use crate::error::{Result, protocol_error};

/// The sequence that ends a block: the writer's own CRLF, a period, CRLF.
const TERMINATOR: &[u8] = b"\r\n.\r\n";

/// `bytes` as the block goes on the wire: a period doubled at the start and
/// after every CRLF, then the terminator.
#[must_use]
pub fn stuff(bytes: &[u8]) -> Vec<u8> {
    let mut stuffing = Stuffing::new(Vec::with_capacity(bytes.len().saturating_add(8)));
    // Bytes held in memory take every write: nothing here fails.
    stuffing
        .write_all(bytes)
        .and_then(|()| stuffing.end())
        .unwrap_or_default()
}

/// A writer that dot-stuffs what is written through it into `W`, a piece
/// at a time: a period doubled where one starts a line — at the block's
/// start and after every CRLF, the CR and the LF in one piece or two —
/// every other byte as it is, and the terminator once the block ends
/// ([`Stuffing::end`]).
#[derive(Debug)]
pub struct Stuffing<W: Write> {
    inner: W,
    /// Whether the next byte opens a line.
    at_line_start: bool,
    /// Whether the last byte written was a CR.
    after_cr: bool,
}

impl<W: Write> Stuffing<W> {
    /// A block about to be written into `inner`.
    #[must_use]
    pub const fn new(inner: W) -> Self {
        Self {
            inner,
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
        self.inner.write_all(TERMINATOR)?;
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
            self.at_line_start = byte == b'\n' && self.after_cr;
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
    let mut wire = Vec::new();
    loop {
        let most = max.saturating_add(TERMINATOR.len());
        if net::read::until(reader, b'\n', most, &mut wire)? == 0 {
            return Err(protocol_error("a block that ended before its terminator"));
        }
        if wire == b".\r\n" {
            return Ok(Vec::new());
        }
        if let Some(body) = wire.strip_suffix(TERMINATOR) {
            return Ok(unstuff(body));
        }
    }
}

/// A doubled period at the start of a line back to one.
fn unstuff(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut at_line_start = true;
    let mut after_cr = false;
    let mut skip = false;
    for (index, &byte) in body.iter().enumerate() {
        if skip {
            skip = false;
        } else if at_line_start
            && byte == b'.'
            // An index is below the slice's length, so the next never wraps.
            && body.get(index.wrapping_add(1)) == Some(&b'.')
        {
            skip = true;
            continue;
        }
        out.push(byte);
        at_line_start = byte == b'\n' && after_cr;
        after_cr = byte == b'\r';
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(bytes: &[u8]) -> Vec<u8> {
        read_stuffed(&mut stuff(bytes).as_slice(), 1 << 20).expect("read")
    }

    #[test]
    fn text_goes_on_the_wire_as_it_always_did() {
        assert_eq!(stuff(b"one\r\ntwo"), b"one\r\ntwo\r\n.\r\n");
        assert_eq!(stuff(b".hidden\r\n..x"), b"..hidden\r\n...x\r\n.\r\n");
        assert_eq!(stuff(b""), b"\r\n.\r\n");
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
        let mut stuffing = Stuffing::new(Vec::new());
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
            (&[b"a\r", b"x\n.b"], b"a\rx\n.b\r\n.\r\n"),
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
    fn a_standard_sender_reads_and_a_cut_block_refuses() {
        assert_eq!(
            read_stuffed(&mut &b"one\r\ntwo\r\n.\r\n"[..], 1 << 20).expect("read"),
            b"one\r\ntwo"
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
