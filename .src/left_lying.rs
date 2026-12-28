//! The artifacts a Location's listings leave where they lie because nothing
//! can take them, told to the runtime as those it turned away
//! ([`crate::Transport::turned_away`]).
//!
//! Two kinds: one no claim can be had of under any name the far end holds
//! ([`LeftLying::unclaimed`]), and one the far end names in bytes that are no
//! Unicode text ([`LeftLying::listed`]), which no request could name back. Neither
//! stops a listing nor goes unsaid: every other file is taken, and each is
//! told of once while it lies there.

use std::collections::BTreeSet;
use std::sync::Mutex;

use xcore::lock::Locked;

use crate::error::TransportError;
use crate::turned::Turned;

/// What one Location left lying, until the runtime asks.
#[derive(Debug, Default)]
pub struct LeftLying {
    /// The unreadable names the last listing gave, each told of already.
    told: Mutex<BTreeSet<String>>,
    turned: Mutex<Turned>,
}

impl LeftLying {
    /// `name` left unclaimed, for `why`.
    pub fn unclaimed(&self, name: String, why: TransportError) {
        self.turned.locked().unclaimed(name, why);
    }

    /// A listing passed over `names`, each written as far as it reads: those
    /// the listing before did not give are told of.
    pub fn listed(&self, names: Vec<String>) {
        let lying: BTreeSet<String> = names.into_iter().collect();
        let told = std::mem::replace(&mut *self.told.locked(), lying.clone());
        for name in lying.difference(&told) {
            let why = TransportError::permanent(
                "the far end lists it under a name that is not Unicode text, which no request \
                 can give back; renamed there, it is received",
            );
            self.unclaimed(name.clone(), why);
        }
    }

    /// What was left since this was last asked.
    #[must_use]
    pub fn turned_away(&self) -> Turned {
        std::mem::take(&mut *self.turned.locked())
    }
}

#[cfg(test)]
mod tests {
    use crate::claim::{Claimant, Claiming, Memory};

    #[test]
    fn a_location_that_leaves_its_files_tells_of_the_name_too() {
        let site = Memory::default();
        site.drop_unreadable("\u{fffd}");
        let claiming = Claiming::new(Claimant::process());
        assert_eq!(claiming.take_as_it_lies(&site, 9).expect("found").len(), 0);
        assert_eq!(claiming.turned_away().artifacts.len(), 1);
    }

    #[test]
    fn a_name_that_is_no_text_is_told_of_once_and_the_rest_are_taken() {
        let site = Memory::default();
        site.drop_file("a.edi", b"one");
        site.drop_unreadable("b\u{fffd}.edi");
        let claiming = Claiming::new(Claimant::process());
        assert_eq!(claiming.take(&site, 9).expect("found").len(), 0);
        let told = claiming.turned_away().artifacts;
        let names: Vec<&str> = told.iter().map(|left| left.name.as_str()).collect();
        assert_eq!(names, ["b\u{fffd}.edi"]);
        assert!(told.iter().all(|left| !left.why.retryable));
        let taken = claiming.take(&site, 9).expect("taken");
        assert_eq!(taken.len(), 1, "the file beside it is taken");
        assert!(claiming.turned_away().is_empty(), "told once");
    }
}
