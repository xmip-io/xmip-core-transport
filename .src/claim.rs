//! One holder of a collidable artifact at a time — claimed at the endpoint.
//!
//! ADR-0024: the claim is taken where the artifact lives, never by a lease
//! inside Xmip. Exclusiveness itself is Xmip's correlation sets (the owner, 2026-10-27;
//! ADR-0024 and ADR-0066, amendments 2026-10-27): this claim is its part at
//! the endpoint, one holder of an artifact at a time.
//!
//! The file family's claim — a turn, then a rename to a name recording the
//! claimant, the return, the recovery of a starting node — is written once
//! here (amendments 2026-09-26 and 2026-10-13), over the few operations
//! each technology of the family implements ([`ClaimSite`]):
//!
//! ```text
//!   site.rs       the operations at the far end: list, take a turn, rename,
//!                 restore, delete
//!   claimant.rs   who claims, the names a claim writes, the sequence, and
//!                 the recovery of what a starting node's name still holds
//!   claiming.rs   one Location's claims: the stability check, the verdict,
//!                 and what waits to go back
//!   claiming/leaving.rs  what a Location leaves where it lies, unclaimed
//!   hold.rs       a claimed artifact's acknowledgement, returned if let go
//!   sited.rs      the endpoint's claim of one artifact, for any technology
//!                 of the family
//!   unfinished.rs the name a sent file is written under beside its target,
//!                 carrying the node, the send that puts it in place, and
//!                 its removal as that node starts (amendments 2026-10-19
//!                 and 2026-12-05)
//! ```

mod claimant;
mod claiming;
mod hold;
#[cfg(any(test, feature = "test-support"))]
mod memory;
mod site;
mod sited;
mod unfinished;

use std::fmt;

use crate::error::Result;

pub(crate) use claimant::Recovering;
pub use claimant::{
    Claim, Claimant, MARK, TURN, claim_message, claim_of, is_claimed, is_turn, may_arrive, turn_of,
};
pub use claiming::{Claiming, Held, Taken};
#[cfg(any(test, feature = "test-support"))]
pub use memory::Memory;
pub use site::{ClaimSite, Listed, Restore};
pub use sited::{Site, Sited};
pub use unfinished::{Placing, SENDING, Unfinished, is_unfinished, sender_of};

/// One discrete claimable thing, addressed in its protocol's own terms.
///
/// `sftp://party.example/out/order-1.edi`, an S3 key, a blob path, a message
/// uid in a mailbox.
///
/// **Not `xcore::ArtifactId`**, and the near-collision is worth the
/// sentence: a Xmip Artifact is a *configured object* — a Receive Location, a
/// Send Port — and this is a thing sitting at the far end of one.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Artifact(String);

impl Artifact {
    #[must_use]
    pub fn new(address: impl Into<String>) -> Self {
        Self(address.into())
    }

    #[must_use]
    pub fn address(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Artifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Proof that the endpoint granted the claim.
///
/// Carries whatever the protocol handed back — a blob lease id, an `ETag`, a
/// handle — because releasing usually needs it and only the transport that
/// obtained it knows what it means.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claimed {
    pub artifact: Artifact,
    pub token: String,
}

impl Claimed {
    #[must_use]
    pub fn new(artifact: Artifact, token: impl Into<String>) -> Self {
        Self {
            artifact,
            token: token.into(),
        }
    }
}

/// The endpoint's own claim, implemented by the transport that speaks the
/// protocol.
///
/// **The endpoint is one thing however many nodes are asking.** A claim taken
/// there is cluster-wide without a lease, a store, or anything for Xmip to keep
/// consistent across nodes, because the shared write path is the Party's
/// storage rather than Xmip's:
///
/// | family | native claim |
/// | --- | --- |
/// | file, FTP, FTPS, SFTP | a turn, then a rename to a name recording the node and the time |
/// | S3, Azure Blob, Google Cloud Storage | a claim beside the object, written where none lies |
/// | POP3 | the session locks the maildrop |
/// | SQL | `SELECT … FOR UPDATE SKIP LOCKED` |
///
/// It also answers what a lease could not: whether something **outside Xmip**
/// holds the artifact. A file another process has open includes a producer
/// still writing it; where the claim cannot see a writer, as a rename
/// cannot, the transport takes only what its stability check says is
/// finished (ADR-0024 clause 5 and its amendment of 2026-09-26).
///
/// ADR-0024 clause 4: **the artifact, not the location.** Two nodes may poll one
/// directory at the same time and take different files.
pub trait ResourceClaim: Send + Sync {
    /// Whether anything is using it, inside Xmip or outside.
    ///
    /// # Errors
    ///
    /// Where the endpoint could not be asked. Unreachable is not available.
    fn is_available(&self, artifact: &Artifact) -> Result<bool>;

    /// Take it. Atomic, or it is not a claim.
    ///
    /// # Errors
    ///
    /// Where somebody else holds it, or the endpoint could not be reached.
    fn claim(&self, artifact: &Artifact) -> Result<Claimed>;

    /// # Errors
    ///
    /// Where the endpoint refused. A claim that cannot be released is not a
    /// leak — it expires on the endpoint's own terms.
    fn release(&self, claimed: Claimed) -> Result<()>;
}

/// A protocol with artifacts whose claim is not built yet. ADR-0024 clause 5.
///
/// IMAP, which offers no exclusive step at all, and the databases and
/// shares whose own exclusive step is still to be taken (ADR-0024,
/// amendment 2026-10-13, which records each one's answer). The file family
/// — file, FTP, FTPS, SFTP — claims through [`Claiming`] since that
/// amendment, and the object stores — S3, Azure Blob, Google Cloud Storage
/// — through `crate::listed::Claims` since 2026-11-20; each answers its
/// own claim.
///
/// Saying this once in a type beats every such transport writing the same three
/// stubs and one of them quietly returning something else.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoNativeClaim;

impl ResourceClaim for NoNativeClaim {
    fn is_available(&self, _artifact: &Artifact) -> Result<bool> {
        Ok(true)
    }

    fn claim(&self, artifact: &Artifact) -> Result<Claimed> {
        Ok(Claimed::new(artifact.clone(), String::new()))
    }

    fn release(&self, _claimed: Claimed) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::memory::Memory;
    use super::*;
    use crate::acknowledgement::{Refusal, Verdict};
    use crate::node::{NodeLocation, NodeStart};

    /// The node at `place`.
    fn at(place: usize) -> NodeLocation {
        NodeLocation::new(format!("process-{}/place-{place}", std::process::id()))
    }

    /// The claims of a start of the node at `place`, after every start
    /// before it.
    fn claiming(place: usize) -> Claiming<u64> {
        Claiming::new(Claimant::of(&NodeStart::next(at(place))))
    }

    /// What two listings take: the first finds, the second takes what the
    /// first found unchanged.
    fn settled(claims: &Claiming<u64>, site: &Memory) -> Vec<Taken> {
        assert!(
            claims.take(site, usize::MAX).expect("listed").is_empty(),
            "found first"
        );
        claims.take(site, usize::MAX).expect("listed again")
    }

    #[test]
    fn two_claimants_racing_take_every_artifact_exactly_once() {
        const FILES: usize = 400;
        let site = Memory::default();
        for file in 0..FILES {
            site.drop_file(&format!("order-{file}.edi"), file.to_string().as_bytes());
        }
        let claimants = [claiming(0), claiming(1)];
        let took: Vec<Vec<Vec<u8>>> = std::thread::scope(|scope| {
            #[expect(
                clippy::needless_collect,
                reason = "every claimant is spawned before any is joined, so they race: a lazy \
                          chain would join each before the next starts"
            )]
            let racing: Vec<_> = claimants
                .iter()
                .map(|claims| {
                    let site = site.clone();
                    scope.spawn(move || {
                        let mut took = Vec::new();
                        while !site.names().is_empty() {
                            for taken in claims.take(&site, usize::MAX).expect("taken") {
                                took.push(site.read(&taken.claimed).expect("claimed"));
                                claims
                                    .told(&site, &taken.claimed, Some(Verdict::Accepted))
                                    .expect("accepted");
                            }
                        }
                        took
                    })
                })
                .collect();
            racing
                .into_iter()
                .map(|one| one.join().expect("a claimant"))
                .collect()
        });
        let all: Vec<&Vec<u8>> = took.iter().flatten().collect();
        let once: std::collections::BTreeSet<&Vec<u8>> = all.iter().copied().collect();
        assert_eq!(all.len(), FILES, "every artifact taken, none twice");
        assert_eq!(once.len(), FILES);
    }

    #[test]
    fn an_artifact_heard_finished_is_taken_by_the_first_listing_and_one_heard_begun_waits() {
        use crate::waiting::Heard;
        let site = Memory::default();
        site.drop_file("whole.edi", b"ISA");
        site.drop_file("written.edi", b"IS");
        site.drop_file("quiet.edi", b"ISA");
        let claims = claiming(0);
        claims.heard(&[
            Heard::Finished("whole.edi".to_string()),
            Heard::Finished("written.edi".to_string()),
            Heard::Begun("written.edi".to_string()),
        ]);
        let taken = claims.take(&site, usize::MAX).expect("listed");
        let dropped: Vec<&str> = taken.iter().map(|one| one.dropped.as_str()).collect();
        assert_eq!(
            dropped,
            ["whole.edi"],
            "only the one heard finished, at once"
        );

        // Missed changes: nothing heard before holds, the stability check
        // decides — here the next listing, finding both unchanged.
        claims.heard(&[Heard::Finished("written.edi".to_string()), Heard::Missed]);
        site.drop_file("late.edi", b"ISA");
        claims.heard(&[Heard::Finished("late.edi".to_string())]);
        let taken = claims.take(&site, usize::MAX).expect("listed");
        let mut dropped: Vec<&str> = taken.iter().map(|one| one.dropped.as_str()).collect();
        dropped.sort_unstable();
        assert_eq!(dropped, ["late.edi", "quiet.edi", "written.edi"]);
    }

    #[test]
    fn a_take_waiting_at_the_far_end_never_holds_up_what_is_heard() {
        use crate::waiting::Heard;
        use std::sync::{Arc, Barrier, mpsc};
        use std::time::Duration;
        let site = Memory::default();
        site.drop_file("whole.edi", b"ISA");
        let stall = Arc::new(Barrier::new(2));
        site.stall_listing(Arc::clone(&stall));
        let claims = claiming(0);
        let (said, answered) = mpsc::channel();
        let taken = std::thread::scope(|scope| {
            let taking = scope.spawn(|| claims.take(&site, usize::MAX));
            // The take waits at the far end for its listing.
            stall.wait();
            let hearing = &claims;
            scope.spawn(move || {
                hearing.heard(&[
                    Heard::Finished("whole.edi".to_string()),
                    Heard::Finished("late.edi".to_string()),
                ]);
                said.send(()).expect("the test waits for it");
            });
            // Heard at once, the take still waiting. The second bounds only
            // a take that holds it up, which then fails here, never hangs.
            let heard = answered.recv_timeout(Duration::from_secs(1));
            stall.wait();
            let taken = taking.join().expect("a take").expect("listed");
            assert_matches!(heard, Ok(()), "heard while the take waits at the far end");
            taken
        });
        // What was heard meanwhile counts: the take finds it heard finished,
        // and what its listing did not find is kept for the next one.
        let dropped = |taken: Vec<Taken>| -> Vec<String> {
            taken.into_iter().map(|one| one.dropped).collect()
        };
        assert_eq!(dropped(taken), ["whole.edi"]);
        site.drop_file("late.edi", b"ISA");
        assert_eq!(
            dropped(claims.take(&site, usize::MAX).expect("listed")),
            ["late.edi"]
        );
    }

    #[test]
    fn a_listing_without_stamps_asks_each_stamp_once_as_needed_and_a_change_still_waits() {
        let site = Memory::default();
        site.name_only();
        for file in 0..10 {
            site.drop_file(&format!("order-{file}.edi"), b"ISA");
        }
        let claims = claiming(0);
        let mut taken = Vec::new();
        for _ in 0..6 {
            let listed = claims.take(&site, 2).expect("listed");
            taken.extend(listed.into_iter().map(|one| one.dropped));
        }
        let all = Vec::from_fn(10, |file| format!("order-{file}.edi"));
        assert_eq!(taken, all, "each taken once its stamp held, in order");
        // One stamp each as first found, one as decided on and one under its
        // turn: never every file at every listing, sixty here.
        assert_eq!(site.stamps_asked(), 30, "three a file");

        // Changed while it waited past the listing's most: the stamp found
        // before differs from the one it is decided on, so it waits.
        let site = Memory::default();
        site.name_only();
        site.drop_file("a.edi", b"ISA");
        site.drop_file("b.edi", b"IS");
        let claims = claiming(0);
        assert!(
            claims.take(&site, 1).expect("listed").is_empty(),
            "each found once, nothing decided on yet"
        );
        site.drop_file("b.edi", b"ISA");
        let dropped = |taken: Vec<Taken>| -> Vec<String> {
            taken.into_iter().map(|one| one.dropped).collect()
        };
        assert_eq!(dropped(claims.take(&site, 1).expect("listed")), ["a.edi"]);
        assert!(
            claims.take(&site, 1).expect("listed").is_empty(),
            "changed since it was first found"
        );
        assert_eq!(dropped(claims.take(&site, 1).expect("listed")), ["b.edi"]);
    }

    /// Each take of ten until `names` are all taken, what each took.
    fn taken_by_tens(claims: &Claiming<u64>, site: &Memory, names: &[String]) -> Vec<String> {
        let mut taken = Vec::new();
        while taken.len() < names.len() {
            let took = claims.take(site, 10).expect("taken");
            assert_eq!(took.len(), 10, "each take its room");
            taken.extend(took.into_iter().map(|one| one.dropped));
        }
        taken
    }

    #[test]
    fn one_listing_serves_the_takes_after_it_where_the_far_end_s_word_decides() {
        use crate::waiting::Heard;
        let names = Vec::from_fn(100, |file| format!("order-{file:03}.edi"));
        // Heard finished, as Linux hears a burst: one listing, and two
        // stamps a file, as decided on and under its turn.
        let site = Memory::default();
        site.name_only();
        for name in &names {
            site.drop_file(name, b"ISA");
        }
        let claims = claiming(0);
        claims.heard(
            &names
                .iter()
                .cloned()
                .map(Heard::Finished)
                .collect::<Vec<_>>(),
        );
        assert_eq!(taken_by_tens(&claims, &site, &names), names, "in order");
        assert_eq!((site.listings(), site.stamps_asked()), (1, 200));

        // A far end that tells no writer holds them: their stamps as
        // listed, one a file under its turn.
        let site = Memory::default();
        site.tell_finished();
        for name in &names {
            site.drop_file(name, b"ISA");
        }
        let claims = claiming(0);
        assert_eq!(taken_by_tens(&claims, &site, &names), names, "in order");
        assert_eq!((site.listings(), site.stamps_asked()), (1, 100));

        // One dropped while what a listing left waits is taken by the
        // listing after them.
        for name in &names {
            site.drop_file(name, b"ISA");
        }
        let claims = claiming(1);
        assert_eq!(claims.take(&site, 50).expect("taken").len(), 50);
        site.drop_file("late.edi", b"ISA");
        let rest = claims.take(&site, 100).expect("taken");
        assert_eq!(rest.len(), 50, "the fifty left, the far end not listed");
        assert!(rest.iter().all(|one| one.dropped != "late.edi"));
        let last = claims.take(&site, 100).expect("taken");
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].dropped, "late.edi", "listed after them");
        assert_eq!(site.listings(), 3);
    }

    #[test]
    fn one_listing_serves_the_takes_after_it_where_the_stability_check_decides() {
        let names = Vec::from_fn(100, |file| format!("order-{file:03}.edi"));
        // Two listings, the second finding each unchanged: what it left is
        // taken on its stamps, a stamp a file under its turn; where the far
        // end names no stamps, each asked by the first listing, and asked
        // now against it as decided on and under its turn.
        for (names_only, stamps) in [(false, 100), (true, 300)] {
            let site = Memory::default();
            if names_only {
                site.name_only();
            }
            for name in &names {
                site.drop_file(name, b"ISA");
            }
            let claims = claiming(0);
            let first = claims.take(&site, 10).expect("listed");
            assert!(first.is_empty(), "each found once");
            assert_eq!(taken_by_tens(&claims, &site, &names), names, "in order");
            assert_eq!((site.listings(), site.stamps_asked()), (2, stamps));
        }

        // One written again while it waits is not taken on what was found:
        // the next listing finds it anew, and the one after takes it.
        for names_only in [false, true] {
            let site = Memory::default();
            if names_only {
                site.name_only();
            }
            for name in &names {
                site.drop_file(name, b"ISA");
            }
            let claims = claiming(1);
            let first = claims.take(&site, 50).expect("listed");
            assert!(first.is_empty(), "each found once");
            assert_eq!(claims.take(&site, 50).expect("unchanged").len(), 50);
            site.drop_file("order-099.edi", b"ISA*");
            let rest = claims.take(&site, 100).expect("taken");
            assert_eq!(rest.len(), 49, "the rest, the far end not listed");
            assert!(rest.iter().all(|one| one.dropped != "order-099.edi"));
            let after = claims.take(&site, 100).expect("listed");
            assert!(after.is_empty(), "changed since it was found");
            let last = claims.take(&site, 100).expect("listed");
            assert_eq!(last.len(), 1, "unchanged since");
            assert_eq!(site.listings(), 4);
        }
    }

    #[test]
    fn a_turn_taken_leaves_the_artifact_and_a_refused_rename_drops_the_turn() {
        let site = Memory::default();
        site.drop_file("order.edi", b"ISA");
        let claims = claiming(0);
        assert!(
            site.take_turn(&turn_of("order.edi"), "another")
                .expect("taken")
        );
        assert!(settled(&claims, &site).is_empty(), "another holds its turn");
        site.drop_turn(&turn_of("order.edi"), "another")
            .expect("dropped");
        site.refuse_renaming("order.edi");
        assert!(
            claims.take(&site, usize::MAX).expect("listed").is_empty(),
            "refused"
        );
        assert_eq!(
            site.names().len(),
            1,
            "its turn is gone: {:?}",
            site.names()
        );
    }

    #[test]
    fn a_listing_claims_no_more_than_asked_and_leaves_the_rest_for_the_next() {
        let site = Memory::default();
        for file in 0..10 {
            site.drop_file(&format!("order-{file}.edi"), b"ISA");
        }
        let claims = claiming(0);
        assert!(
            claims.take(&site, 3).expect("found").is_empty(),
            "found first"
        );
        let mut took = 0;
        for _ in 0..4 {
            let taken = claims.take(&site, 3).expect("taken");
            assert!(taken.len() <= 3, "{} claimed at once", taken.len());
            took += taken.len();
            let claimed = site.names().iter().filter(|name| is_claimed(name)).count();
            assert_eq!(claimed, took, "the rest unclaimed: {:?}", site.names());
        }
        assert_eq!(took, 10, "each finished one taken by the next listing");
    }

    #[test]
    fn a_changed_artifact_waits_for_a_listing_that_finds_it_unchanged() {
        let site = Memory::default();
        let claims = claiming(0);
        site.drop_file("order.edi", b"ISA");
        assert_eq!(
            claims.take(&site, usize::MAX).expect("found"),
            [] as [Taken; 0]
        );
        site.drop_file("order.edi", b"ISA*GS");
        assert!(
            claims.take(&site, usize::MAX).expect("grown").is_empty(),
            "it changed"
        );
        let taken = claims.take(&site, usize::MAX).expect("unchanged");
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].dropped, "order.edi");
        assert!(taken[0].claimed.starts_with("order.edi.xmip-claim."));
    }

    #[test]
    fn a_refusal_returns_and_remembers_and_a_newer_file_holds_a_return() {
        let site = Memory::default();
        let claims = claiming(0);
        site.drop_file("order.edi", b"old");
        let taken = settled(&claims, &site).remove(0);
        site.drop_file("order.edi", b"new");
        let refused = Some(Verdict::Refused(Refusal::Unacceptable));
        let told = claims.told(&site, &taken.claimed, refused);
        assert!(told.is_err_and(|held| held.retryable), "held");
        assert!(claims.held()[0].why.contains("dropped since"));
        let newer = settled(&claims, &site).remove(0);
        claims
            .told(&site, &newer.claimed, Some(Verdict::Accepted))
            .expect("consumed");
        assert!(claims.held().is_empty(), "its name freed, it went back");
        assert_eq!(site.read("order.edi").expect("returned"), b"old");
        for _ in 0..3 {
            assert!(
                claims.take(&site, usize::MAX).expect("listed").is_empty(),
                "refused"
            );
        }
        assert_eq!(settled(&claiming(1), &site).len(), 1, "another finds it");
    }

    #[test]
    fn a_starting_claimant_returns_its_own_claims_and_turns_and_no_others() {
        let site = Memory::default();
        site.drop_file("mine.edi", b"1");
        let before = claiming(0);
        assert_eq!(settled(&before, &site).len(), 1);
        site.drop_file("theirs.edi", b"2");
        assert_eq!(settled(&claiming(1), &site).len(), 1);
        // Both die holding their claims, and the first a turn as well, and
        // a claim it wrote before a claim named its start.
        let held = before.claimant().as_str();
        assert!(site.take_turn(&turn_of("x.edi"), held).expect("turn"));
        let (node, _) = held.split_once('~').expect("a start");
        site.drop_file(&format!("old.edi{MARK}{node}.1790000000123456789"), b"3");
        assert!(site.names().iter().all(|name| is_claimed(name)));

        // The first node starts again.
        claiming(0).recover(&site).expect("recovered");
        let after = site.names();
        assert!(
            after.contains("mine.edi") && after.contains("old.edi"),
            "its own claims returned: {after:?}"
        );
        assert!(
            after
                .iter()
                .any(|name| name.starts_with("theirs.edi") && name.contains(MARK)),
            "another's claim is its own: {after:?}"
        );
        assert!(
            !after.contains(&turn_of("x.edi")),
            "its turn removed: {after:?}"
        );
    }

    #[test]
    fn a_location_starting_beside_a_live_one_of_its_start_leaves_what_it_holds() {
        let site = Memory::default();
        site.drop_file("order.edi", b"ISA");
        let first = claiming(0);
        let taken = settled(&first, &site).remove(0);
        let turn = turn_of("next.edi");
        assert!(
            site.take_turn(&turn, first.claimant().as_str())
                .expect("turn")
        );
        // Another Location of the same start, over the same directory.
        let second = Claiming::recovering(first.claimant().clone());
        assert!(settled(&second, &site).is_empty(), "not taken again");
        let after = site.names();
        assert!(after.contains(&taken.claimed), "the first's: {after:?}");
        assert!(after.contains(&turn), "its turn is left: {after:?}");
        first
            .told(&site, &taken.claimed, Some(Verdict::Accepted))
            .expect("accepted");
        assert_eq!(site.names().len(), 1, "{:?}", site.names());
    }

    struct Located(Memory, Claiming<u64>);

    impl Sited for Located {
        type Stamp = u64;
        fn claiming(&self) -> &Claiming<u64> {
            &self.1
        }
        fn with_site<T>(&self, act: &mut dyn FnMut(Site<'_, u64>) -> Result<T>) -> Result<T> {
            act(&self.0)
        }
    }

    #[test]
    fn one_artifact_is_claimed_by_its_address_and_released_back() {
        let located = Located(Memory::default(), claiming(0));
        located.0.drop_file("order.edi", b"ISA");
        let artifact = Artifact::new("sftp://party.example/out/order.edi");
        assert!(located.is_available(&artifact).expect("asked"));
        let claimed = located.claim(&artifact).expect("claimed");
        assert!(
            claimed.token.starts_with("order.edi.xmip-claim."),
            "{claimed:?}"
        );
        assert!(!located.is_available(&artifact).expect("asked"), "held");
        assert!(located.claim(&artifact).is_err_and(|held| held.retryable));
        located.release(claimed).expect("released");
        assert!(located.is_available(&artifact).expect("asked again"));
    }

    #[test]
    fn a_claimed_name_reads_back_and_a_turn_is_never_an_arrival() {
        let claim = claim_of("order.edi.xmip-claim.node%2F1.1790000000123456789");
        assert_eq!(
            claim,
            Some(Claim {
                dropped: "order.edi",
                claimant: "node%2F1"
            })
        );
        assert!(is_claimed("order.edi.xmip-claim"));
        assert!(!is_claimed("order.edi"));
        assert_matches!(claim_of("order.edi.xmip-claim.node.later"), None);
    }

    #[test]
    fn a_claimant_tells_an_earlier_start_of_its_node_from_this_start_and_another_node() {
        let earlier = Claimant::of(&NodeStart::next(at(0)));
        let me = Claimant::of(&NodeStart::next(at(0)));
        let other = Claimant::of(&NodeStart::next(at(1)));
        let (node, start) = me.as_str().split_once('~').expect("a start");
        assert_eq!(start.len(), 32, "{me:?}");
        assert!(!node.contains(['.', '/', '~']), "{me:?}");
        assert!(me.is_earlier_start(earlier.as_str()));
        assert!(
            me.is_earlier_start(node),
            "the node alone, as written before"
        );
        assert!(!me.is_earlier_start(me.as_str()), "this start");
        assert!(!me.is_earlier_start(other.as_str()), "another node");
        let claimed = me.claimed("order.edi");
        assert_eq!(claim_of(&claimed).map(|c| c.claimant), Some(me.as_str()));
    }

    #[test]
    fn an_artifact_is_addressed_in_its_own_protocols_terms() {
        let artifact = Artifact::new("aws-s3://bucket/in/order-1.edi");

        assert_eq!(artifact.address(), "aws-s3://bucket/in/order-1.edi");
        assert_eq!(artifact.to_string(), "aws-s3://bucket/in/order-1.edi");
    }

    #[test]
    fn a_protocol_with_artifacts_and_no_locking_says_so() {
        let imap = NoNativeClaim;
        let artifact = Artifact::new("imap://party.example/INBOX;UID=1");

        assert!(imap.is_available(&artifact).expect("asked"));

        let claimed = imap.claim(&artifact).expect("claimed");

        assert_eq!(claimed.artifact, artifact);
        assert!(
            claimed.token.is_empty(),
            "the endpoint granted nothing, so there is no token to carry"
        );
    }
}
