//! What the far end's change notification said by name, kept for the listing
//! its word wakes (`super`, *A file is taken once it is finished*).

use std::collections::HashMap;

use xcore::lock::Locked;

use crate::waiting::Heard;

use super::Claiming;

/// The names the far end's notification heard finished and nothing heard
/// begun since: taken as the far end's word that no writer holds them,
/// kept no longer than they are listed. Each is kept with the word that
/// said so, the words counted as they are heard, so a take tells what it
/// heard before it began from what was heard while it asked the far end.
#[derive(Debug, Default)]
pub(super) struct Finished {
    pub(super) names: HashMap<String, u64>,
    pub(super) words: u64,
}

impl<S: Clone + Eq + Send + 'static> Claiming<S> {
    /// What the far end's change notification said by name, in the order
    /// it said it: an artifact heard finished — closed by its writer, or
    /// renamed in whole — is taken by the next listing as one the far end
    /// says no writer holds ([`ClaimSite::finished`]), until anything is
    /// heard begun of it, and its stamp still has to hold once its turn is
    /// held; where changes went unheard, nothing heard before is. It never
    /// waits for a take: no take holds the memory while it asks the far end.
    pub fn heard(&self, heard: &[Heard]) {
        let mut finished = self.inner.heard.locked();
        for each in heard {
            match each {
                Heard::Finished(name) => match finished.words.checked_add(1) {
                    Some(word) => {
                        finished.words = word;
                        finished.names.insert(name.clone(), word);
                    }
                    // Never: a word a nanosecond spends the count in 584
                    // years. Spent, nothing heard holds, as where changes
                    // went unheard, and the count starts again.
                    None => *finished = Finished::default(),
                },
                Heard::Begun(name) => {
                    finished.names.remove(name);
                }
                Heard::Missed => finished.names.clear(),
            }
        }
    }

    /// The word that heard `name` finished, where one did and nothing was
    /// heard begun of it since.
    pub(super) fn heard_of(&self, name: &str) -> Option<u64> {
        self.inner.heard.locked().names.get(name).copied()
    }

    /// `name` no longer heard finished, where `word` — what a take decided
    /// by — is still the last word of it: one heard anew since is kept.
    pub(super) fn unheard(&self, name: &str, word: Option<u64>) {
        let Some(word) = word else {
            return;
        };
        let mut finished = self.inner.heard.locked();
        if finished.names.get(name) == Some(&word) {
            finished.names.remove(name);
        }
    }
}
