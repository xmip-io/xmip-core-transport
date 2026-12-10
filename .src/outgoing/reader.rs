//! A send's body read from its start, held to its length
//! ([`super::Outgoing::reader`]), and what a failed read of it is.

use std::fmt;
use std::io::{self, Read};

use crate::error::{Result, TransportError};

/// A body read from its start, held to its length: it ends where the
/// length does, and says so in words where the body ends sooner or runs on.
pub struct Reader<'a> {
    /// The body, what is left of its length the `Take`'s limit: the `Take`
    /// cuts each read to it and counts it off, so no offset is counted here.
    body: io::Take<Box<dyn Read + 'a>>,
    length: u64,
}

impl<'a> Reader<'a> {
    /// `body`, opened from its start, held to `length`.
    pub(super) fn new(body: Box<dyn Read + 'a>, length: u64) -> Self {
        Self {
            body: body.take(length),
            length,
        }
    }
}

impl Read for Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let left = self.body.limit();
        if left == 0 {
            // Asked past its length: the body must end here too.
            let mut probe = [0u8; 1];
            return match self.body.get_mut().read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the body runs on past its {} bytes", self.length),
                )),
            };
        }
        match self.body.read(out)? {
            0 => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the body ended {left} bytes short of its {} bytes",
                    self.length
                ),
            )),
            taken => Ok(taken),
        }
    }
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("length", &self.length)
            .field("left", &self.body.limit())
            .finish_non_exhaustive()
    }
}

/// As much of `reader` as fills `piece`, and the part of it filled: shorter
/// only at the body's end.
///
/// # Errors
/// Where the body cannot be read or is not of its length, as [`unread`]
/// judges it.
pub(super) fn fill<'p>(reader: &mut Reader<'_>, piece: &'p mut [u8]) -> Result<&'p [u8]> {
    let mut filled = 0usize;
    while let Some(rest) = piece.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) => break,
            Ok(taken) => filled = filled.checked_add(taken).ok_or_else(overrun)?,
            Err(failed) if failed.kind() == io::ErrorKind::Interrupted => {}
            Err(failed) => return Err(unread(&failed)),
        }
    }
    // A read that says it took more than it was handed leaves `filled` past
    // the piece: refused, never cut.
    piece.get(..filled).ok_or_else(overrun)
}

/// A body whose read said it took more than it was handed.
fn overrun() -> TransportError {
    unread(&io::Error::new(
        io::ErrorKind::InvalidData,
        "a read took more than it was handed",
    ))
}

/// A body's read that failed: permanent where its bytes are not the ones
/// kept, retryable where they could not be reached — Xmip Storage not
/// answering is no verdict on the Message.
pub(super) fn unread(failed: &io::Error) -> TransportError {
    let message = format!("the Message could not be read: {failed}");
    if failed.kind() == io::ErrorKind::InvalidData {
        TransportError::permanent(message)
    } else {
        TransportError::retryable(message)
    }
}
