//! A sent file not yet in place: the name it is written under beside its
//! target, the send that puts it in place, and its removal once the node
//! that wrote it starts again.
//!
//! Every technology of the file family writes a sent file whole before it
//! is there — the file transport, SFTP, FTP, SMB and NFS, each through
//! [`Claimant::place`] — beside its target under a name no listing takes,
//! then renames it over the target, so a reader at the far end, Xmip's
//! receive or a Party's own poller, finds the target as it was or whole,
//! never in between (ADR-0024 clause 5). Until 2026-12-05 an SFTP, FTP, SMB
//! or NFS send wrote straight to its target name (open problems 276 and
//! 297). A process that dies between the two leaves that file behind. The owner, 2026-10-19
//! (`open-problems.md` problem 39; ADR-0024, amendment 2026-10-19): **the
//! name carries the node's identity, not the process's, and at its start
//! the node removes its own leftovers while it recovers its claims. It
//! removes no other node's file.**
//!
//! The name is the target's, the mark `.xmip-sending.`, the claimant — the
//! node's location percent-encoded and which start of it sends, as a
//! claimed name carries them ([`Claimant::of`]) — a count of this process's
//! sends, so two at once never share one, and the time in nanoseconds since
//! the Unix epoch:
//!
//! ```text
//! order.edi.xmip-sending.xmip%3A%2F%2F%2F<cluster>%2Fnode%2F<node>~<start>.7.1790000000123456789
//! ```
//!
//! **A send in flight is never removed.** A node builds a Location's
//! transport, and so recovers, while its other Locations may be sending
//! into the same directory: a removal takes only what an earlier start of
//! the node left ([`Claimant::is_earlier_start`]; ADR-0024, amendment
//! 2026-11-22). And every name is held in this process's set of sends in
//! flight from before its file is created until the send has renamed or
//! removed it ([`Unfinished`]), and a removal passes over every name the set
//! holds, so a start's send still writing as its node starts again in the
//! same process is left too.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use xcore::lock::Locked;
use xcore::{Clock, SystemClock};

use crate::error::Result;

use super::claimant::Claimant;
use super::site::ClaimSite;

/// What a sent file not yet in place carries between its target's name
/// and the claimant.
pub const SENDING: &str = ".xmip-sending.";

/// Sends named by this process so far.
static SENDS: AtomicU64 = AtomicU64::new(0);

/// The names this process's sends are writing now.
static IN_FLIGHT: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn in_flight() -> MutexGuard<'static, BTreeSet<String>> {
    IN_FLIGHT.locked()
}

/// The name one send writes under before it is renamed into place, held
/// as in flight until it is dropped: a send keeps it until its file is
/// renamed over the target or removed.
#[derive(Debug)]
pub struct Unfinished(String);

impl Unfinished {
    /// The name, beside the target.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        in_flight().remove(&self.0);
    }
}

/// Where a technology of the file family puts a sent file in place, each
/// step in its own words; the sequence is [`Claimant::place`]'s.
pub trait Placing {
    /// The body written whole under `written`, a new file beside the
    /// target.
    ///
    /// # Errors
    /// Where the body could not be read, or the far end refused the write.
    fn write(&mut self, written: &str) -> Result<()>;

    /// `written` renamed over `target`, replacing what lies there: at once
    /// where the far end can, else the target removed first, a moment with
    /// no file under its name.
    ///
    /// # Errors
    /// Where the far end refused the rename.
    fn replace(&mut self, written: &str, target: &str) -> Result<()>;

    /// `written` removed, its send having failed. Where the far end cannot
    /// be reached it stays, under the mark no receive takes, and the node's
    /// Receive Location over its directory removes it as the node starts
    /// again ([`Claimant::recover`]).
    fn discard(&mut self, written: &str);
}

impl Claimant {
    /// `target` sent whole or not at all: written beside it under the name
    /// [`Self::sending`] gives, renamed over it once `kept` returns — a
    /// Message durable in the Ledger, so the write overlaps its sync and no
    /// reader finds a file the Ledger could lose (`Transport::holds_back`;
    /// ADR-0018, amendment 2026-10-20) — and, where any step fails,
    /// removed, the target left as it was.
    ///
    /// # Errors
    /// As the write, `kept` or the rename failed.
    pub fn place(
        &self,
        target: &str,
        placing: &mut impl Placing,
        kept: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // In flight from before the file is created until it is renamed or
        // removed: a node starting meanwhile passes over it.
        let unfinished = self.sending(target);
        let written = unfinished.name();
        let placed = placing
            .write(written)
            .and_then(|()| kept())
            .and_then(|()| placing.replace(written, target));
        if placed.is_err() {
            placing.discard(written);
        }
        placed
    }

    /// The name a send to `target`, a name in its directory, writes under
    /// before it is renamed into place; in flight until it is dropped.
    #[must_use]
    pub fn sending(&self, target: &str) -> Unfinished {
        let count = SENDS.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemClock.unix_timestamp_nanos().max(0);
        let name = format!("{target}{SENDING}{}.{count}.{nanos}", self.as_str());
        in_flight().insert(name.clone());
        Unfinished(name)
    }

    /// Of `names`, the names lying at `site`, every sent file an earlier
    /// start of this claimant's node left unfinished is removed — never
    /// another node's, never this start's, and never one a send of this
    /// process is still writing. How many were removed.
    ///
    /// # Errors
    /// Where the far end refused a removal.
    pub fn remove_unfinished<P: ClaimSite + ?Sized>(
        &self,
        site: &P,
        names: impl IntoIterator<Item = String>,
    ) -> Result<usize> {
        let mut left: Vec<String> = names
            .into_iter()
            .filter(|name| sender_of(name).is_some_and(|sender| self.is_earlier_start(sender)))
            .collect();
        // A name lying there and in flight is one a send is writing; one
        // not in flight now never will be, since no two sends share a name.
        {
            let writing = in_flight();
            left.retain(|name| !writing.contains(name));
        }
        for name in &left {
            site.delete(name)?;
        }
        Ok(left.len())
    }
}

/// The claimant whose send is writing, or left, the file `name`; nothing
/// where `name` is no sent file not yet in place.
///
/// Read from its end, a dot at a time, never searched: every name a
/// listing finds is asked, and most are not one.
#[must_use]
pub fn sender_of(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    let counted = before(bytes, bytes.len(), u8::is_ascii_digit)?;
    let numbered = before(bytes, counted, u8::is_ascii_digit)?;
    let named = before(bytes, numbered, |byte| *byte != b'.')?;
    let target = name[..named].strip_suffix(&SENDING[..SENDING.len() - 1])?;
    (!target.is_empty()).then(|| &name[named + 1..numbered])
}

/// Where the dot lies before the run of `bytes` up to `end` that `kept`
/// takes: `None` where the run is empty or no dot ends it.
fn before(bytes: &[u8], end: usize, kept: impl Fn(&u8) -> bool) -> Option<usize> {
    let mut at = end;
    while at > 0 && kept(&bytes[at - 1]) {
        at -= 1;
    }
    (at < end && at > 0 && bytes[at - 1] == b'.').then(|| at - 1)
}

/// Whether `name` is a sent file not yet in place: never an arrival.
#[must_use]
pub fn is_unfinished(name: &str) -> bool {
    sender_of(name).is_some()
}

#[cfg(test)]
mod tests {
    use super::super::claiming::Claiming;
    use super::super::memory::Memory;
    use super::*;
    use crate::node::{NodeLocation, NodeStart};

    /// A start of the node at `place`, after every start before it.
    fn claimant(place: usize) -> Claimant {
        let node = NodeLocation::new(format!("process-{}/place-{place}", std::process::id()));
        Claimant::of(&NodeStart::next(node))
    }

    /// A file `claimant`'s send to `target` left behind: its name, no
    /// longer in flight.
    fn left(claimant: &Claimant, target: &str) -> String {
        claimant.sending(target).name().to_string()
    }

    #[test]
    fn a_starting_node_removes_what_its_sends_left_and_nothing_of_another() {
        let site = Memory::default();
        let (before, them) = (claimant(0), claimant(1));
        let (mine, theirs) = (left(&before, "order.edi"), left(&them, "order.edi"));
        let me = claimant(0);
        let own = left(&me, "order.edi");
        for name in ["order.edi", &mine, &theirs, &own] {
            site.drop_file(name, b"ISA");
        }

        me.recover(&site).expect("recovered");

        let after = site.names();
        assert!(
            !after.contains(&mine),
            "an earlier start's removed: {after:?}"
        );
        assert!(after.contains(&theirs), "another node's kept: {after:?}");
        assert!(after.contains(&own), "this start's kept: {after:?}");
        assert!(after.contains("order.edi"), "{after:?}");
    }

    #[test]
    fn a_send_in_flight_is_never_removed() {
        let site = Memory::default();
        let writing = claimant(0).sending("order.edi");
        site.drop_file(writing.name(), b"ISA");
        // The node started again in this process while that send writes.
        let me = claimant(0);

        me.recover(&site).expect("recovered");
        assert!(site.names().contains(writing.name()), "still being written");

        let name = writing.name().to_string();
        drop(writing);
        me.recover(&site).expect("recovered again");
        assert!(!site.names().contains(&name), "left behind, it is removed");
    }

    #[test]
    fn a_sent_file_not_in_place_is_never_an_arrival() {
        let site = Memory::default();
        let them = claimant(1);
        site.drop_file(&left(&them, "order.edi"), b"ISA");
        let claims = Claiming::new(claimant(0));
        for _ in 0..3 {
            assert_eq!(claims.take(&site, usize::MAX).expect("listed"), []);
        }
    }

    /// A far end of names and bytes that fails the step it is told to.
    #[derive(Default)]
    struct Far {
        files: std::collections::BTreeMap<String, Vec<u8>>,
        fails: Option<&'static str>,
        seen: Vec<String>,
    }

    impl Far {
        fn step(&mut self, step: &'static str, name: &str) -> Result<()> {
            self.seen.push(format!("{step} {name}"));
            if self.fails == Some(step) {
                return Err(crate::error::protocol_error(format!("{step} refused")));
            }
            Ok(())
        }
    }

    impl Placing for Far {
        fn write(&mut self, written: &str) -> Result<()> {
            self.files.insert(written.to_string(), b"new".to_vec());
            self.step("write", written)
        }

        fn replace(&mut self, written: &str, target: &str) -> Result<()> {
            self.step("replace", target)?;
            let bytes = self.files.remove(written).unwrap_or_default();
            self.files.insert(target.to_string(), bytes);
            Ok(())
        }

        fn discard(&mut self, written: &str) {
            self.files.remove(written);
            self.seen.push("discard".to_string());
        }
    }

    /// Open problem 276, 2026-12-05: an SFTP or FTP send wrote straight to
    /// its target name, where a reader could take it half written.
    #[test]
    fn a_send_is_placed_whole_or_not_at_all() {
        let me = claimant(0);
        for fails in [None, Some("write"), Some("kept"), Some("replace")] {
            let mut far = Far {
                fails,
                ..Far::default()
            };
            far.files
                .insert("out/order.edi".to_string(), b"old".to_vec());
            let kept = || match fails {
                Some("kept") => Err(crate::error::TransportError::retryable("no sync")),
                _ => Ok(()),
            };
            let placed = me.place("out/order.edi", &mut far, kept);
            let written = &far.seen[0]["write ".len()..];
            assert!(sender_of(written) == Some(me.as_str()), "{written}");
            assert!(
                written.starts_with("out/order.edi.xmip-sending."),
                "{written}"
            );
            let expected: &[u8] = if fails.is_none() { b"new" } else { b"old" };
            assert_eq!(placed.is_ok(), fails.is_none(), "{fails:?}");
            assert_eq!(far.files.len(), 1, "{fails:?}: {:?}", far.files);
            assert_eq!(far.files["out/order.edi"], expected, "{fails:?}");
            assert!(!in_flight().contains(written), "no longer in flight");
        }
    }

    #[test]
    fn only_a_sent_file_not_in_place_reads_as_one() {
        let me = claimant(0);
        let named = left(&me, "in.order.edi");
        assert_eq!(sender_of(&named), Some(me.as_str()), "{named}");
        assert!(named.starts_with("in.order.edi.xmip-sending."), "{named}");
        assert!(!is_unfinished("order.edi"));
        assert!(!is_unfinished(".xmip-sending.node.1.2"));
        assert!(!is_unfinished("order.edi.xmip-sending.node.1"));
        assert!(!is_unfinished("order.edi.xmip-sending.node.x.2"));
        assert!(!is_unfinished("order.edi.xmip-sending.node.1.2.3"));
        assert!(!is_unfinished("order.edi.xmip-sending..1.2"));
    }
}
