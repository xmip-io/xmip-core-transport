//! What a Location's claims give back (`super`, *A file is consumed only on
//! its verdict* and *A return never waits for a restart, and never
//! replaces*): a claimed artifact told its verdict, deleted or returned
//! under its dropped name, held with why where that name is not free, and
//! what an earlier start of its node held recovered.

use xcore::lock::Locked;

use crate::acknowledgement::Verdict;
use crate::error::{Result, TransportError};

use super::super::claimant::claim_of;
use super::super::site::{ClaimSite, Restore};
use super::{Claiming, Held};

impl<S: Clone + Eq + Send + 'static> Claiming<S> {
    /// The verdict on the artifact claimed as `claimed`, `None` where it was
    /// let go without one: deleted on `Accepted`, otherwise returned — and
    /// remembered as refused on `Refused`. The verdict decides, never a
    /// Location's setting (ADR-0024, amendment 2026-10-28).
    ///
    /// # Errors
    /// Where the far end refused the delete, or the artifact could not go
    /// back now: why, and that it is held. Retryable then, since it goes
    /// back without anyone asking again.
    pub fn told<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        claimed: &str,
        verdict: Option<Verdict>,
    ) -> Result<()> {
        match verdict {
            Some(Verdict::Accepted) => {
                site.delete(claimed)?;
                // Its dropped name is free now: one waiting for it goes back.
                self.settle(site);
                Ok(())
            }
            Some(Verdict::Refused(_)) => self.give_back(site, claimed, true),
            _ => self.give_back(site, claimed, false),
        }
    }

    /// The artifact claimed as `claimed` back under its dropped name,
    /// remembered as refused where `refused` says. Where it cannot go back
    /// now, it is held with why and tried again as soon as its name may be
    /// free.
    ///
    /// # Errors
    /// Where it was not a claimed name, or could not go back now.
    pub fn give_back<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        claimed: &str,
        refused: bool,
    ) -> Result<()> {
        let dropped = claim_of(claimed)
            .map(|claim| claim.dropped)
            .ok_or_else(|| TransportError::permanent(format!("{claimed} is not a claimed name")))?;
        let why = match site.restore(claimed, dropped) {
            Ok(Restore::Back) => {
                if refused {
                    self.remember(site, dropped);
                }
                return Ok(());
            }
            Ok(Restore::Gone) => return Ok(()),
            Ok(Restore::Kept(why)) => why,
            Err(failed) => failed.message,
        };
        let why = held_because(&why, claimed);
        self.inner.held.locked().insert(
            claimed.to_string(),
            Held {
                claimed: claimed.to_string(),
                why: why.clone(),
                refused,
            },
        );
        Err(TransportError::retryable(why))
    }

    /// Every held artifact whose dropped name is free returned under it,
    /// each refused one remembered; every one gone from under its claimed
    /// name forgotten. Nothing held costs one lock. The far end is asked
    /// with the lock let go, so nothing waits on it under the lock; one held
    /// is shown held until it is back.
    pub fn settle<P: ClaimSite<Stamp = S> + ?Sized>(&self, site: &P) {
        let held: Vec<(String, bool)> = self
            .inner
            .held
            .locked()
            .iter()
            .map(|(claimed, file)| (claimed.clone(), file.refused))
            .collect();
        for (claimed, refused) in held {
            let kept =
                claim_of(&claimed).and_then(|claim| match site.restore(&claimed, claim.dropped) {
                    Ok(Restore::Back) => {
                        if refused {
                            self.remember(site, claim.dropped);
                        }
                        None
                    }
                    Ok(Restore::Gone) => None,
                    Ok(Restore::Kept(why)) => Some(held_because(&why, &claimed)),
                    Err(failed) => Some(held_because(&failed.message, &claimed)),
                });
            let mut now = self.inner.held.locked();
            match kept {
                // Back, gone, or never a claimed name: no longer held.
                None => {
                    now.remove(&claimed);
                }
                Some(why) => {
                    if let Some(file) = now.get_mut(&claimed) {
                        file.why = why;
                    }
                }
            }
        }
    }

    /// What is held now, by claimed name.
    #[must_use]
    pub fn held(&self) -> Vec<Held> {
        self.inner.held.locked().values().cloned().collect()
    }

    /// Consume committed claims of an earlier start of this node and
    /// return the rest once their dropped names are free.
    ///
    /// # Errors
    /// The site, reserved ID or publication decision could not be read,
    /// or the site could not remove a committed claim.
    pub fn recover<P: ClaimSite<Stamp = S> + ?Sized>(&self, site: &P) -> Result<()> {
        self.recover_with(site, |name| match crate::claim::claim_message(name)? {
            Some(id) => site.publications().committed(id),
            None => Ok(false),
        })
    }

    /// Finish an earlier start's acknowledgement only if the caller confirms
    /// publication for that exact claim. An unknown result keeps the claim
    /// intact until recovery can consult the Ledger again.
    ///
    /// # Errors
    /// Listing, checking a publication or deleting an accepted claim failed.
    pub fn recover_with<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        mut published: impl FnMut(&str) -> Result<bool>,
    ) -> Result<()> {
        for claimed in self.inner.claimant.recover(site)? {
            if published(&claimed)? {
                site.delete(&claimed)?;
                continue;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "one that cannot go back now is held with why, visible as such \
                          (`Claiming::held`), and goes back once its name is free"
            )]
            let _ = self.give_back(site, &claimed, false);
        }
        Ok(())
    }

    /// `dropped` remembered as refused, as it lies now.
    fn remember<P: ClaimSite<Stamp = S> + ?Sized>(&self, site: &P, dropped: &str) {
        if let Ok(Some(stamp)) = site.stamp(dropped) {
            self.inner.refused.remember(dropped.to_owned(), stamp);
        }
    }
}

/// Why the claimed artifact `claimed` is held: `why`, and what becomes of
/// it.
fn held_because(why: &str, claimed: &str) -> String {
    format!("{why}; held as {claimed} and returned once its name is free")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::{Claimant, Memory};
    use crate::{NodeLocation, NodeStart};

    #[test]
    fn recovery_consumes_only_the_confirmed_claim_even_if_its_name_was_reused() {
        let site = Memory::default();
        let owner = |start| Claimant::of(&NodeStart::new(NodeLocation::new("one"), start));
        let previous = owner(1);
        let accepted = previous.claimed("order.edi");
        let pending = previous.claimed("another.edi");
        site.drop_file(&accepted, b"already accepted");
        site.drop_file(&pending, b"pending");
        site.drop_file("order.edi", b"new order");
        let next = Claiming::new(owner(2));
        let unavailable = |_: &str| Err(TransportError::permanent("Ledger unavailable"));
        assert!(next.recover_with(&site, unavailable).is_err());
        assert!(site.names().contains(&accepted));
        assert!(site.names().contains(&pending));
        next.recover_with(&site, |name| Ok(name == accepted))
            .expect("reconciled");
        let names = site.names();
        assert_eq!(names.len(), 2);
        assert!(names.contains("order.edi"));
        assert!(names.contains("another.edi"));
    }
}
