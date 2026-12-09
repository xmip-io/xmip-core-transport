//! A send's body read from its start, held to its length
//! ([`super::Outgoing::reader`]), and what a failed read of it is.

use std::fmt;
use std::io::{self, Read};

use crate::error::{Result, TransportError};

/// A body read from its start, held to its length: it ends where the
/// length does, and says so in words where the body ends sooner or runs on.
pub struct Reader<'a> {
    body: Box<dyn Read + 'a>,
    length: u64,
    read: u64,
}

impl<'a> Reader<'a> {
    /// `body`, opened from its start, held to `length`.
    pub(super) fn new(body: Box<dyn Read + 'a>, length: u64) -> Self {
        Self {
            body,
            length,
            read: 0,
        }
    }
}

impl Read for Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let left = self.length - self.read;
        if left == 0 {
            // Asked past its length: the body must end here too.
            let mut probe = [0u8; 1];
            return match self.body.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the body runs on past its {} bytes", self.length),
                )),
            };
        }
        let most = out.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let taken = self.body.read(&mut out[..most])?;
        if taken == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the body ended after {} of its {} bytes",
                    self.read, self.length
                ),
            ));
        }
        self.read += taken as u64;
        Ok(taken)
    }
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("length", &self.length)
            .field("read", &self.read)
            .finish_non_exhaustive()
    }
}

/// As much of `reader` as fills `piece`: less only at its end.
pub(super) fn fill(reader: &mut Reader<'_>, piece: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < piece.len() {
        match reader.read(&mut piece[filled..]) {
            Ok(0) => break,
            Ok(taken) => filled += taken,
            Err(failed) if failed.kind() == io::ErrorKind::Interrupted => {}
            Err(failed) => return Err(unread(&failed)),
        }
    }
    Ok(filled)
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
