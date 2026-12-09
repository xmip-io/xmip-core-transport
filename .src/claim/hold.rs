//! A claimed artifact held through its receive cycle: told its verdict
//! once, and returned where it was dropped if it never is.

use std::mem::DropGuard;

use crate::acknowledgement::Acknowledgement;

use super::claiming::Claiming;
use super::site::ClaimSite;

impl<S: Clone + Eq + Send + 'static> Claiming<S> {
    /// The acknowledgement of the artifact claimed as `claimed` at `site`:
    /// the verdict told as [`Claiming::told`] tells it, deleting on
    /// `Accepted`; let go without one, it is returned.
    #[must_use]
    pub fn acknowledgement<P>(&self, site: P, claimed: String) -> Acknowledgement
    where
        P: ClaimSite<Stamp = S> + Send + 'static,
    {
        // Let go without a verdict: nothing was consumed, so the artifact
        // goes back where it was dropped.
        let held = (self.clone(), site, claimed);
        let held = DropGuard::new(held, |(claiming, site, claimed)| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "an artifact that cannot go back now is held with why \
                          (`Claiming::held`) and goes back at the next listing; let go \
                          unheard, there is no one to tell"
            )]
            let _ = claiming.told(&site, &claimed, None);
        });
        Acknowledgement::deferred(move |verdict| {
            let (claiming, site, claimed) = DropGuard::dismiss(held);
            claiming.told(&site, &claimed, Some(verdict))
        })
    }
}
