//! What a listing found and left undecided, decided on by the takes after
//! it before the far end is listed again (`super`; ADR-0024, amendment
//! 2026-12-06).

use std::collections::{HashMap, VecDeque};

use crate::error::TransportError;

use super::super::site::ClaimSite;
use super::{Claiming, Taken};

/// What the last listing found and did not take — each name's stamp as
/// found, the stability check's other half — and the names of it no take
/// has decided on since, in the order it found them.
#[derive(Debug)]
pub(super) struct Listing<S> {
    pub(super) found: HashMap<String, Option<S>>,
    pub(super) undecided: VecDeque<Undecided>,
}

impl<S> Default for Listing<S> {
    fn default() -> Self {
        Self {
            found: HashMap::new(),
            undecided: VecDeque::new(),
        }
    }
}

/// A name a listing left undecided because the take was full.
#[derive(Debug)]
pub(super) struct Undecided {
    pub(super) name: String,
    /// Whether a listing before the one that left it found it: where the
    /// far end's listing names stamps, with the stamp that listing found,
    /// the stability check made; where it names none, with the stamp held
    /// for it, which one asked now completes the check against, as that
    /// listing would have asked it.
    pub(super) earlier: bool,
}

/// What one take has taken, up to its room, and the far end's failure that
/// stopped it, where one did.
pub(super) struct Taking {
    pub(super) most: usize,
    pub(super) taken: Vec<Taken>,
    pub(super) broken: Option<TransportError>,
}

impl<S: Clone + Eq + Send + 'static> Claiming<S> {
    /// What the last listing left undecided, decided on in its order up to
    /// the take's room, the far end not listed, as that listing would have
    /// decided on it had the take had room: taken where the far end's word
    /// decides — told no writer holds it, or heard finished — or where the
    /// stability check does, against what a listing before it found; one
    /// that listing found first is left for the next listing, never asked
    /// its stamp here.
    pub(super) fn undecided<P: ClaimSite<Stamp = S> + ?Sized>(
        &self,
        site: &P,
        listing: &mut Listing<S>,
        taking: &mut Taking,
    ) {
        let stamped = site.stamps_listed();
        while taking.taken.len() < taking.most && taking.broken.is_none() {
            let Some(Undecided { name, earlier }) = listing.undecided.pop_front() else {
                return;
            };
            let heard = self.heard_of(&name);
            // The far end's word first; where it says nothing, heard
            // finished or a listing before; a far end that could not be
            // asked leaves it to the next listing.
            let Ok(told) = site.finished(&name) else {
                continue;
            };
            if told == Some(false) || (told.is_none() && heard.is_none() && !earlier) {
                continue;
            }
            // As the listing found it, where its listing names stamps: a
            // change since refuses the claim under its turn. Else asked now.
            let found = listing.found.get(&name).and_then(Option::as_ref);
            let asked = match found {
                Some(_) if stamped => None,
                _ => match site.stamp(&name) {
                    Ok(Some(now)) => Some(now),
                    // Gone, or no file: nothing to take or remember.
                    Ok(None) => {
                        listing.found.remove(&name);
                        self.unheard(&name, heard);
                        continue;
                    }
                    Err(_) => continue,
                },
            };
            // Only the check decides, and the stamp asked now is its second
            // half: changed, it is left to the listings after, which find
            // it anew, as the claim under its turn leaves one whose stamp
            // the listing named.
            if told.is_none() && heard.is_none() && !stamped && asked.as_ref() != found {
                continue;
            }
            let stamp = asked.as_ref().or(found);
            let still = || site.stamp(&name).map(|now| now.as_ref() == stamp);
            match self.inner.claimant.claim(site, &name, still) {
                Ok(Some(claimed)) => {
                    let modified = stamp.and_then(|stamp| site.modified(stamp));
                    listing.found.remove(&name);
                    self.unheard(&name, heard);
                    taking.taken.push(Taken {
                        dropped: name,
                        claimed,
                        modified,
                    });
                }
                Ok(None) => {
                    if self.unclaimable(site, &name, stamp) {
                        listing.found.remove(&name);
                    }
                }
                Err(failed) => taking.broken = Some(failed),
            }
        }
    }
}
