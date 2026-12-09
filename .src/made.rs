//! A Message far larger than a chunk, made as it is read and never held,
//! and the digest a far end keeps of what it took, a piece at a time: what
//! a test of a streaming send hands its transport and checks at its far
//! end, so that what the send holds is counted apart from the Message
//! (open problem 38, 2026-12-02). Compiled for this crate's own tests and
//! for a technology that asks for the `test-support` feature from its
//! dev-dependencies, as [`crate::payload`] is.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

use codec::digest::Sha256;

use crate::Outgoing;

/// `length` bytes in [`crate::payload::patterned`]'s pattern, made as they
/// are read: a truncation, a reorder or a duplicate shows in their digest.
#[derive(Clone, Copy, Debug)]
pub struct Made {
    at: u64,
    length: u64,
}

impl Made {
    /// `length` bytes from the first.
    #[must_use]
    pub const fn of(length: u64) -> Self {
        Self { at: 0, length }
    }

    /// The Message a send is handed: `length` made bytes, made again from
    /// the first by every read of it, each opening counted in `opens`.
    #[must_use]
    pub fn outgoing(length: u64, opens: &AtomicUsize) -> Outgoing<'_> {
        Outgoing::new(length, move || {
            opens.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Self::of(length)))
        })
    }

    /// What a far end that took `length` made bytes whole digests: their
    /// length and SHA-256.
    ///
    /// # Panics
    ///
    /// Never: made bytes are read and digested in memory, which fails
    /// nothing.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "made bytes are read in memory, which fails nothing"
    )]
    pub fn digest(length: u64) -> (u64, [u8; 32]) {
        let mut digested = Digested::default();
        io::copy(&mut Self::of(length), &mut digested).expect("made bytes are read whole");
        digested.finish()
    }
}

/// The byte at `at` in the pattern [`crate::payload::patterned`] makes.
#[must_use]
pub fn byte(at: u64) -> u8 {
    // Wrapped, the sum is the same modulo 256, which divides 2^64: one
    // pattern for every offset.
    u8::try_from(at.wrapping_mul(31).wrapping_add(at / 251) % 256).unwrap_or(0)
}

impl Read for Made {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // What is left, as much of it as `out` holds: `at` never passes
        // `length`.
        let left = self.length.saturating_sub(self.at);
        let taken = out.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        for (slot, at) in out.iter_mut().zip(self.at..self.length) {
            *slot = byte(at);
        }
        self.at = self.at.checked_add(taken as u64).unwrap_or(self.length);
        Ok(taken)
    }
}

/// A sink that keeps the length and SHA-256 of what is written to it and
/// nothing else: what a far end that must not hold a body writes it into.
#[derive(Debug, Default)]
pub struct Digested {
    hash: Sha256,
    length: u64,
}

impl Digested {
    /// The length and SHA-256 of everything written.
    #[must_use]
    pub fn finish(self) -> (u64, [u8; 32]) {
        (self.length, self.hash.finish())
    }
}

impl Write for Digested {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.length = self
            .length
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("more than 2^64 bytes written"))?;
        self.hash.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_bytes_are_the_patterned_payload_and_digest_as_it_does() {
        let opens = AtomicUsize::new(0);
        let outgoing = Made::outgoing(70_001, &opens);
        let mut sink = Vec::new();
        outgoing.write_to(&mut sink).expect("written");
        assert!(sink == crate::payload::patterned(70_001), "the pattern");
        let mut digested = Digested::default();
        outgoing.write_to(&mut digested).expect("written again");
        assert_eq!(digested.finish(), Made::digest(70_001));
        assert_eq!(
            opens.load(Ordering::Relaxed),
            2,
            "opened from its start each time"
        );
    }
}
