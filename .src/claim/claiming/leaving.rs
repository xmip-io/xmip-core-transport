//! A Location told to leave what it accepts where it lies
//! ([`crate::configured::LEAVE_IN_PLACE`]).
//!
//! Nothing at the far end is consumed, so nothing is claimed there: no turn
//! is taken and nothing renamed, and a share the Location may only read
//! serves it. What it takes is decided as every take is, the stability check
//! among it, so an artifact still being written waits. An artifact accepted
//! is remembered by its name and stamp as a refused one is, here for as long
//! as the process runs; its arrival names it as a record left in place
//! ([`crate::Arrived::left_in_place`]), and Xmip Storage keeps the receipt,
//! so another node, or this one started again, publishes it no second time.

use crate::acknowledgement::Acknowledgement;
use crate::error::Result;

use super::super::site::{ClaimSite, Listed, Restore};
use super::Claiming;

/// A site whose artifacts are taken as they lie: every turn is had and every
/// claim holds, with nothing done at the far end. Everything else is the
/// site's own, so what a claim made before the Location was told to leave
/// still goes back.
struct AsItLies<'a, P: ?Sized>(&'a P);

impl<P: ClaimSite + ?Sized> ClaimSite for AsItLies<'_, P> {
    type Stamp = P::Stamp;

    fn listed(&self) -> Result<Vec<Listed<Self::Stamp>>> {
        self.0.listed()
    }

    fn passed_over(&self) -> Vec<String> {
        self.0.passed_over()
    }

    fn stamps_listed(&self) -> bool {
        self.0.stamps_listed()
    }

    fn turns(&self) -> Result<Vec<String>> {
        self.0.turns()
    }

    fn stamp(&self, name: &str) -> Result<Option<Self::Stamp>> {
        self.0.stamp(name)
    }

    fn modified(&self, stamp: &Self::Stamp) -> Option<i128> {
        self.0.modified(stamp)
    }

    fn finished(&self, name: &str) -> Result<Option<bool>> {
        self.0.finished(name)
    }

    fn take_turn(&self, _turn: &str, _claimant: &str) -> Result<bool> {
        Ok(true)
    }

    fn holder(&self, turn: &str) -> Result<Option<String>> {
        self.0.holder(turn)
    }

    fn drop_turn(&self, _turn: &str, _claimant: &str) -> Result<()> {
        Ok(())
    }

    fn rename(&self, _from: &str, _to: &str) -> Result<bool> {
        Ok(true)
    }

    fn restore(&self, claimed: &str, dropped: &str) -> Result<Restore> {
        self.0.restore(claimed, dropped)
    }

    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
}

impl<S: Clone + Eq + Send + 'static> Claiming<S> {
    /// At most `most` of the artifacts at `site` that are finished and were
    /// neither refused nor accepted as they lie, each by its name with its
    /// stamp now: found as [`Claiming::take`] finds them, and left there
    /// unclaimed.
    ///
    /// # Errors
    /// As [`Claiming::take`], and where a stamp could not be asked.
    pub fn take_as_it_lies<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        most: usize,
    ) -> Result<Vec<(String, S)>> {
        // Asked of the site itself, whose turns this one never drops.
        self.inner.recovering.made(|| self.recover(site));
        let taken = self.take(&AsItLies(site), most)?;
        let mut left = Vec::with_capacity(taken.len());
        for one in taken {
            // Gone since: nothing to receive.
            if let Some(stamp) = site.stamp(&one.dropped)? {
                left.push((one.dropped, stamp));
            }
        }
        Ok(left)
    }

    /// The acknowledgement of `name`, lying as `stamp` and left there:
    /// remembered on `Accepted` and `Refused`, so it is not received again
    /// while it lies unchanged; received again after `Failed`.
    #[must_use]
    pub fn leaving(&self, name: String, stamp: S) -> Acknowledgement {
        let told = Acknowledgement::deferred(|_| Ok(()));
        self.inner.refused.retained(name, stamp, told, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acknowledgement::Verdict;
    use crate::claim::{Claimant, Memory};

    #[test]
    fn what_is_left_is_taken_once_unclaimed_and_again_only_when_changed_or_failed() {
        let site = Memory::default();
        site.drop_file("1.edi", b"ISA");
        let claims = Claiming::new(Claimant::process());
        let take = || claims.take_as_it_lies(&site, usize::MAX).expect("listed");
        let told = |verdict| {
            let (name, stamp) = take().remove(0);
            assert_eq!(site.names().into_iter().collect::<Vec<_>>(), ["1.edi"]);
            claims
                .leaving(name, stamp)
                .acknowledge(verdict)
                .expect("told");
        };
        assert_eq!(take(), [], "found first, and taken once unchanged");
        told(Verdict::Failed);
        assert_eq!(take(), [], "a failed one is found anew");
        told(Verdict::Accepted);
        for _ in 0..3 {
            assert_eq!(take(), [], "accepted, and lying there unchanged");
        }
        site.drop_file("1.edi", b"ISB");
        assert_eq!(take(), []);
        assert_eq!(take().len(), 1, "written again, a new arrival");
        assert_eq!(site.read("1.edi").expect("left"), b"ISB");
    }
}
