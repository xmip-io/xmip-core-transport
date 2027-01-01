//! One Receive Location's claims over a location of the file family: what
//! it takes, what it hands back, and what waits to go back.
//!
//! **A file is taken once it is finished, and by one claimant.** Where the
//! far end tells whether a writer still holds an artifact
//! ([`ClaimSite::finished`]), a listing takes it the moment none does, and
//! never while one does; where its change notification heard it closed by
//! its writer or renamed in whole, and nothing begun of it since
//! ([`Claiming::heard`]), the listing that word wakes takes it; elsewhere
//! only where its stamp is what a listing before found (ADR-0024 clause 5,
//! the stability check, which the amendments of 2026-10-13, 2026-10-20 and
//! 2026-12-05 keep). Either way it is taken
//! only if its stamp still is what the listing found once its turn is held;
//! it is then claimed ([`Claimant::claim`]). What the listing did not take
//! is remembered for the next one, so the memory is never more than the
//! far end holds.
//!
//! **A stamp is asked once a listing, at most, and only as needed**: where
//! the far end names its files without their stamps
//! ([`ClaimSite::stamps_listed`]), a listing asks the stamp of each file it
//! decides on, and of one it never found before and was not heard finished;
//! one it leaves for the next listing keeps the stamp found before. Until
//! 2026-12-05 every listing on Linux stamped every file a drop directory
//! held, and a burst of 2,000 files asked 28.6 stamps a file; now 3.1
//! (ADR-0024, amendment 2026-12-05).
//!
//! **A listing serves the takes after it.** What a listing found and did
//! not decide on, because the take was full, waits in its order, and the
//! takes that follow decide on it before the far end is listed again, as
//! that listing would have had the take had room: each taken where the far
//! end's word decides — heard finished, or told no writer holds it — or
//! where the stability check does, against what a listing before it found;
//! one that listing found first waits for the next listing, two listings
//! apart as clause 5 says. Until 2026-12-06 every take listed the whole
//! directory to take a pool's room of it, and a burst of 20,000 files spent
//! a third of its sampled processor time in the receive (ADR-0024,
//! amendment 2026-12-06; open problem 329).
//!
//! **A file is consumed only on its verdict** ([`Claiming::told`]):
//! `Accepted` deletes the claimed artifact; `Refused` returns it under its
//! dropped name and remembers it as refused (`transport::Refused`), so it is
//! not received again while it lies so; `Failed`, or no verdict at all,
//! returns it, and a later listing finds it again — unless the Ledger
//! published it and only its reply was lost, which deletes it. While the
//! Ledger does not say, it stays claimed.
//!
//! **A return never waits for a restart, and never replaces.** An artifact
//! is never returned over one dropped under its name since; it is then
//! held under its claimed name with why ([`Claiming::held`]) and goes back
//! as soon as the name is free — after this Location consumes the newer
//! one, or at the next listing. Until 2026-10-05 such a file stayed claimed
//! until its node started again.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use xcore::lock::Locked;

use crate::error::{Result, TransportError};
use crate::left_lying::LeftLying;
use crate::refused::Refused;
use crate::turned::Turned;

use super::claimant::{Claimant, Recovering, may_arrive};
use super::site::ClaimSite;
use heard::Finished;
use undecided::{Listing, Taking, Undecided};

mod heard;
mod leaving;
mod returned;
mod undecided;

/// An artifact a listing claimed: the name it was dropped with, and the
/// name it lies under while claimed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Taken {
    pub dropped: String,
    pub claimed: String,
    /// When it was last written, in nanoseconds since the Unix epoch, where
    /// the far end says ([`ClaimSite::modified`]).
    pub modified: Option<i128>,
}

/// A claimed artifact that could not go back under its dropped name yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Held {
    /// Where it lies: its claimed name.
    pub claimed: String,
    /// Why it lies there and not under the name it was dropped with.
    pub why: String,
    /// Whether its verdict was a refusal: returned, it is remembered as
    /// refused, as it would have been had it gone back at once.
    pub refused: bool,
}

/// One Location's claims. Cloned, it is the same memory: a transport and
/// the acknowledgements it hands out share it.
#[derive(Debug)]
pub struct Claiming<S> {
    inner: Arc<Inner<S>>,
}

#[derive(Debug)]
struct Inner<S> {
    claimant: Claimant,
    /// Whether what the claimant's node's earlier starts still hold is yet
    /// to be returned, by the first listing that reaches the far end.
    recovering: Recovering,
    /// What the last listing found and did not take, and what of it no
    /// take has decided on since. A take holds it out of the lock while it
    /// asks the far end, and lays it back once done.
    listed: Mutex<Listing<S>>,
    /// What the far end's notification heard finished ([`Claiming::heard`]).
    heard: Mutex<Finished>,
    refused: Refused<String, S>,
    /// What cannot be claimed under any name the far end holds, or is
    /// listed under a name that is no text, until the runtime asks
    /// ([`Claiming::turned_away`]).
    left: LeftLying,
    held: Mutex<BTreeMap<String, Held>>,
}

impl<S> Clone for Claiming<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<S: Clone + Eq + Send + 'static> Claiming<S> {
    /// Claims made as `claimant`, nothing remembered yet.
    #[must_use]
    pub fn new(claimant: Claimant) -> Self {
        Self::built(claimant, Recovering::done())
    }

    /// Claims made as `claimant`, a node starting: what its node's earlier
    /// starts still hold is returned by the first listing that reaches the
    /// far end ([`Self::recover`]) — a server out of reach as the node
    /// starts does not stop it, and a Send Location never connects for it.
    #[must_use]
    pub fn recovering(claimant: Claimant) -> Self {
        Self::built(claimant, Recovering::due())
    }

    fn built(claimant: Claimant, recovering: Recovering) -> Self {
        Self {
            inner: Arc::new(Inner {
                claimant,
                recovering,
                listed: Mutex::default(),
                heard: Mutex::default(),
                refused: Refused::default(),
                left: LeftLying::default(),
                held: Mutex::default(),
            }),
        }
    }

    /// Who claims.
    #[must_use]
    pub fn claimant(&self) -> &Claimant {
        &self.inner.claimant
    }

    /// What lies refused, as this Location remembers it.
    #[must_use]
    pub fn refused(&self) -> &Refused<String, S> {
        &self.inner.refused
    }

    /// The artifacts left where they lie, unclaimed, because the far end can
    /// hold none of their claimed names or lists them under a name that is no
    /// Unicode text, since this was last asked: each once while it lies
    /// unchanged.
    #[must_use]
    pub fn turned_away(&self) -> Turned {
        self.inner.left.turned_away()
    }

    /// Whether `name`, not claimed now, never can be: then refused as it lies,
    /// `stamp` its stamp, and told of ([`Claiming::turned_away`]), and the
    /// take goes on with the rest. Until 2026-12-25 one such file stopped its
    /// whole Location.
    fn unclaimable<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        name: &str,
        stamp: Option<&S>,
    ) -> bool {
        let claimed = self.inner.claimant.reserving(site, name);
        let Some(why) = site.unnameable(&claimed) else {
            return false;
        };
        if let Some(stamp) = stamp {
            self.inner.refused.remember(name.to_owned(), stamp.clone());
        }
        let why = TransportError::permanent(why);
        self.inner.left.unclaimed(name.to_owned(), why);
        true
    }

    /// At most `most` of the artifacts at `site` that are finished, not
    /// refused as they lie, and won: each claimed. **The rest stay
    /// unclaimed at the far end**, remembered as found, so the next listing
    /// takes them as it takes any finished one — a directory of thousands
    /// is claimed as the runtime has room, never all at once. A held
    /// artifact whose name was freed goes back first, and is listed with
    /// the rest.
    ///
    /// # Errors
    /// Where `site` could not be listed, or the far end failed before
    /// anything was claimed. What was claimed before a failure is handed
    /// back; the rest is left to the next listing.
    pub fn take<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        most: usize,
    ) -> Result<Vec<Taken>> {
        self.inner.recovering.made(|| self.recover(site));
        self.settle(site);
        // No lock is held while the far end is asked: the take holds the
        // memory out of its lock and lays it back once done, and asks what
        // was heard name by name, so a notification heard meanwhile is
        // recorded at once, never after a take that waits on the far end. A
        // take beside it meanwhile starts from nothing remembered, which
        // only delays what it takes: each claim is decided under its turn.
        let since = self.inner.heard.locked().words;
        let mut listing = std::mem::take(&mut *self.inner.listed.locked());
        let mut taking = Taking {
            most,
            taken: Vec::new(),
            broken: None,
        };
        // What the last listing left undecided goes first; the far end is
        // listed again once none is left that this take could decide on.
        self.undecided(site, &mut listing, &mut taking);
        let listed =
            if taking.taken.is_empty() && taking.broken.is_none() && listing.undecided.is_empty() {
                self.listing(site, &mut listing, &mut taking, since)
            } else {
                Ok(())
            };
        *self.inner.listed.locked() = listing;
        listed?;
        match taking.broken {
            Some(failed) if taking.taken.is_empty() => Err(failed),
            _ => Ok(taking.taken),
        }
    }

    /// The far end listed, and what it holds decided on in its order up to
    /// the take's room; the rest left undecided for the takes after it.
    /// `since` is the last word heard before the take began.
    fn listing<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        listing: &mut Listing<S>,
        taking: &mut Taking,
        since: u64,
    ) -> Result<()> {
        // Where the listing names files without their stamps, each stamp is
        // asked as it is needed (`ClaimSite::stamps_listed`).
        let stamped = site.stamps_listed();
        let found = site.listed()?;
        self.inner.left.listed(site.passed_over());
        let found: Vec<_> = found
            .into_iter()
            .filter(|(name, _)| may_arrive(name))
            .collect();
        let found = self.inner.refused.sift(
            found,
            |(name, _)| name,
            |(name, stamp)| {
                if stamped {
                    stamp.clone()
                } else {
                    site.stamp(name).ok().flatten()
                }
            },
        );
        // What the listing before found, each entry moved out as its name is
        // found again; what this listing finds replaces it.
        let mut listed = std::mem::take(&mut listing.found);
        let mut seen = HashMap::new();
        let mut undecided = VecDeque::new();
        let Taking {
            most,
            taken,
            broken,
        } = taking;
        for (name, stamp) in found {
            let was = listed.remove(&name);
            let full = taken.len() >= *most;
            if broken.is_some() || full {
                // Left for the next listing: its stamp as found before, where
                // one was — the stability check's first half, which a later
                // stamp equal to it completes however long after — else asked
                // now, unless it was heard finished. Left because the take
                // was full, the takes after it decide on it first, knowing
                // whether a listing before this one found it.
                let earlier = if stamped {
                    was.as_ref() == Some(&stamp)
                } else {
                    matches!(was, Some(Some(_)))
                };
                let stamp = match was {
                    _ if stamped => stamp,
                    Some(was) => was,
                    None if self.heard_of(&name).is_some() => None,
                    None => site.stamp(&name).ok().flatten(),
                };
                if broken.is_none() {
                    undecided.push_back(Undecided {
                        name: name.clone(),
                        earlier,
                    });
                }
                seen.insert(name, stamp);
                continue;
            }
            let stamp = if stamped {
                stamp
            } else {
                match site.stamp(&name) {
                    Ok(Some(now)) => Some(now),
                    // Gone, or no file: nothing to take or remember.
                    Ok(None) => continue,
                    Err(_) => {
                        seen.insert(name, was.flatten());
                        continue;
                    }
                }
            };
            // Unchanged since a listing before, or heard finished, and still
            // so once its turn is held: finished, and the artifact that was
            // found. Past `most`, found and left for the next listing.
            let heard = self.heard_of(&name);
            let stable = was.as_ref() == Some(&stamp) || heard.is_some();
            if !finished(site, &name, stable) {
                seen.insert(name, stamp);
                continue;
            }
            let still = || site.stamp(&name).map(|now| now == stamp);
            match self.inner.claimant.claim(site, &name, still) {
                Ok(Some(claimed)) => {
                    // Claimed: the word it was heard by is spent.
                    self.unheard(&name, heard);
                    taken.push(Taken {
                        dropped: name,
                        claimed,
                        modified: stamp.as_ref().and_then(|stamp| site.modified(stamp)),
                    });
                }
                Ok(None) => {
                    if !self.unclaimable(site, &name, stamp.as_ref()) {
                        seen.insert(name, stamp);
                    }
                }
                Err(failed) => {
                    seen.insert(name, stamp);
                    *broken = Some(failed);
                }
            }
        }
        // What was heard before the take is kept no longer than it lies here
        // unclaimed; what was heard while it asked is newer than its listing.
        self.inner
            .heard
            .locked()
            .names
            .retain(|name, word| *word > since || seen.contains_key(name));
        *listing = Listing {
            found: seen,
            undecided,
        };
        Ok(())
    }
}

/// Whether `name` is finished: as the far end says whether a writer holds
/// it, where it can tell; as the stability check says, `stable`, where it
/// cannot. A far end that could not be asked leaves it to the next listing.
fn finished<P: ClaimSite + ?Sized>(site: &P, name: &str, stable: bool) -> bool {
    match site.finished(name) {
        Ok(Some(finished)) => finished,
        Ok(None) => stable,
        Err(_) => false,
    }
}
