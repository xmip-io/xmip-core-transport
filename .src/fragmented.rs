//! A Stream longer than a technology's frame, cut into fragments and put back
//! together where it arrives, for the technologies whose own frames say
//! neither which part they carry nor how much there is: `KNX`, `LoRaWAN` and
//! `HART`.
//!
//! Each fragment opens with [`HEADER`] octets, big-endian: how many bytes the
//! Stream holds, the CRC-32C of them, and which fragment this is, counted
//! from zero. The first two name the Stream, so a fragment of another is told
//! apart, and what is put together is checked against both: a Stream is
//! handed on whole or not at all. A receiver keeps one [`Reassembly`] for
//! each sender.

use codec::crc::CRC_32_ISCSI;
use net::{MAX_BODY, ceiling};

use crate::error::{Result, TransportError, fitting, protocol_error};

/// What a fragment opens with, before its part of the Stream.
pub const HEADER: usize = 12;

/// A Stream as its fragments name it: how many bytes it holds, and their
/// CRC-32C. The default names the empty Stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Named {
    length: u32,
    sum: u32,
}

impl Named {
    /// The name of the Stream `bytes`.
    ///
    /// # Errors
    /// More bytes than a fragment's 32-bit length says.
    pub fn of(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            length: fitting(bytes.len(), "a Stream over what a fragment's length holds")?,
            sum: CRC_32_ISCSI.checksum(bytes),
        })
    }

    /// Fragment `index` of `bytes`, the Stream this names, at most `room`
    /// octets with its header, or `None` past the last. The empty Stream is
    /// one fragment. Room for no byte of the Stream is taken as room for one.
    #[must_use]
    pub fn fragment(self, bytes: &[u8], room: usize, index: u32) -> Option<Vec<u8>> {
        let size = room.saturating_sub(HEADER).max(1);
        let at = usize::try_from(index).ok()?.checked_mul(size)?;
        if at >= bytes.len() && index > 0 {
            return None;
        }
        let rest = bytes.get(at..)?;
        let part = rest.get(..size).unwrap_or(rest);
        let mut fragment = Vec::with_capacity(HEADER.saturating_add(part.len()));
        for field in [self.length, self.sum, index] {
            fragment.extend_from_slice(&field.to_be_bytes());
        }
        fragment.extend_from_slice(part);
        Some(fragment)
    }
}

/// `bytes` as the fragments that carry it, each at most `room` octets with
/// its header and made as it is asked for.
///
/// # Errors
/// As [`Named::of`].
pub fn fragments(bytes: &[u8], room: usize) -> Result<impl Iterator<Item = Vec<u8>>> {
    let named = Named::of(bytes)?;
    Ok((0..=u32::MAX).map_while(move |index| named.fragment(bytes, room, index)))
}

/// What one sender's fragments made so far.
#[derive(Debug, Default)]
pub struct Reassembly {
    under_way: Option<UnderWay>,
}

/// A Stream whose fragments are arriving.
#[derive(Debug)]
struct UnderWay {
    named: Named,
    /// The fragment that is due.
    next: u32,
    bytes: Vec<u8>,
}

impl Reassembly {
    /// Nothing arrived yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { under_way: None }
    }

    /// The Stream where `fragment` completes it, and `None` while more are
    /// due. A first fragment begins anew, whatever was under way.
    ///
    /// # Errors
    /// A fragment cut inside its header, one that is not the one due — its
    /// predecessor lost, itself repeated, or of another Stream — a Stream
    /// that is not the one its fragments name, or one they name over
    /// [`MAX_BODY`]. What was under way is let go,
    /// and nothing of it is handed on.
    pub fn take(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>> {
        let due = self.under_way.take();
        let (named, index, part) = opened(fragment)
            .ok_or_else(|| protocol_error("a fragment cut off inside its header"))?;
        let mut stream = if index == 0 {
            let length: usize = fitting(named.length, "a Stream over what this machine addresses")?;
            ceiling::within(length, MAX_BODY, "Xmip reads in one Stream of fragments")?;
            UnderWay {
                named,
                next: 0,
                bytes: Vec::new(),
            }
        } else {
            due.filter(|due| due.named == named && due.next == index)
                .ok_or_else(|| out_of_place(index))?
        };
        stream.bytes.extend_from_slice(part);
        let length: usize = fitting(named.length, "a Stream over what this machine addresses")?;
        if stream.bytes.len() < length {
            stream.next = index.checked_add(1).ok_or_else(|| out_of_place(index))?;
            self.under_way = Some(stream);
            return Ok(None);
        }
        if Named::of(&stream.bytes)? != named {
            return Err(protocol_error(
                "the fragments put together are not the Stream they name",
            ));
        }
        Ok(Some(stream.bytes))
    }
}

/// The Stream a fragment names, which fragment it is, and what it carries.
fn opened(fragment: &[u8]) -> Option<(Named, u32, &[u8])> {
    let (length, rest) = fragment.split_first_chunk::<4>()?;
    let (sum, rest) = rest.split_first_chunk::<4>()?;
    let (index, part) = rest.split_first_chunk::<4>()?;
    let named = Named {
        length: u32::from_be_bytes(*length),
        sum: u32::from_be_bytes(*sum),
    };
    Some((named, u32::from_be_bytes(*index), part))
}

fn out_of_place(index: u32) -> TransportError {
    protocol_error(format!(
        "fragment {index} is not the one due: one was lost or repeated, or it is another Stream's"
    ))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::payload::patterned;

    fn cut(bytes: &[u8]) -> Vec<Vec<u8>> {
        fragments(bytes, HEADER + 10).expect("named").collect()
    }

    #[test]
    fn a_stream_named_over_the_ceiling_is_refused_at_its_first_fragment() {
        let named = Named {
            length: u32::try_from(MAX_BODY + 1).expect("a length"),
            sum: 0,
        };
        let first = named.fragment(b"part", HEADER + 4, 0).expect("the first");
        let mut reassembly = Reassembly::new();
        let refused = reassembly.take(&first).expect_err("over the ceiling");
        assert!(!refused.retryable, "{refused}");
        assert_matches!(reassembly.under_way, None, "nothing is held");
    }

    #[test]
    fn a_stream_comes_back_whole_and_the_empty_one_is_one_fragment() {
        assert_eq!(Named::of(b"").expect("named"), Named::default());
        for (length, count) in [(0, 1), (1, 1), (10, 1), (11, 2), (35, 4)] {
            let stream = patterned(length);
            let cut = cut(&stream);
            assert_eq!(cut.len(), count, "{length} bytes");
            let mut reassembly = Reassembly::new();
            let mut whole = None;
            for fragment in &cut {
                assert_matches!(whole, None, "whole only at the last");
                whole = reassembly.take(fragment).expect("in its place");
            }
            assert_eq!(whole, Some(stream));
        }
    }

    #[test]
    fn a_lost_a_repeated_and_another_streams_fragment_are_never_a_whole_stream() {
        let (one, other) = (cut(&patterned(30)), cut(&[7; 30]));
        let after = |came: [&Vec<u8>; 3]| {
            let mut reassembly = Reassembly::new();
            let results = came.map(|fragment| reassembly.take(fragment));
            (results, reassembly.under_way.is_some())
        };
        let ([_, lost, _], _) = after([&one[0], &one[2], &one[2]]);
        assert_matches!(lost, Err(_), "the middle lost");
        let ([_, _, repeated], _) = after([&one[0], &one[1], &one[1]]);
        assert_matches!(repeated, Err(_), "repeated");
        let ([_, _, foreign], under_way) = after([&one[0], &one[1], &other[2]]);
        assert_matches!(foreign, Err(_), "another's end");
        assert!(!under_way, "what was under way is let go");
        assert_matches!(Reassembly::new().take(&one[1]), Err(_), "no beginning");
        assert_matches!(Reassembly::new().take(&one[0][..11]), Err(_), "cut");
        let mut changed = cut(b"short").remove(0);
        changed[HEADER] ^= 1;
        assert_matches!(Reassembly::new().take(&changed), Err(_), "changed");
    }
}
