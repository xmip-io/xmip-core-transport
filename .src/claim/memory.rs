//! A location of the file family held in memory, to prove the claim
//! sequence on: names to bytes and stamps, its turns, and a clock that
//! counts its writes. Every operation is made under one lock, as a far end
//! makes each of its own atomically, and the time the far end spends on
//! them is counted, so a test measures what the claim does around it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use xcore::lock::Locked;

use crate::error::Result;

use super::site::{ClaimSite, Listed, Restore};

#[derive(Debug, Default)]
struct Held {
    /// Each file: its bytes, and the write that last stamped it.
    files: BTreeMap<String, (Vec<u8>, u64)>,
    /// The names it lists that are no Unicode text, as far as they read.
    unreadable: Vec<String>,
    /// Each turn and its holder.
    turns: BTreeMap<String, String>,
    writes: u64,
    /// Names whose rename the far end refuses, as it does a held file.
    refusing: BTreeSet<String>,
    /// Whether a listing names its files without their stamps, as a drop
    /// directory on Unix does, and how many stamps were asked.
    names_only: bool,
    stamps_asked: u64,
    /// How many times it was listed.
    listings: u64,
    /// Whether it says a writer holds none of its files, as Windows does by
    /// the open that takes a turn (`ClaimSite::finished`).
    tells_finished: bool,
    /// The time spent in the far end's operations so far.
    spent: Duration,
    /// Where its next listing waits, as a far end slow to answer does
    /// (`Memory::stall_listing`).
    stalled: Option<Arc<Barrier>>,
}

/// The location; cloned, the same one.
#[derive(Clone, Debug, Default)]
pub struct Memory(Arc<Mutex<Held>>);

/// One operation at the far end: its time added to what the far end spent
/// as it ends.
struct Operation<'a> {
    held: MutexGuard<'a, Held>,
    started: Instant,
}

impl Deref for Operation<'_> {
    type Target = Held;
    fn deref(&self) -> &Held {
        &self.held
    }
}

impl DerefMut for Operation<'_> {
    fn deref_mut(&mut self) -> &mut Held {
        &mut self.held
    }
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        // A sum to read, never a length: past its most it stays there.
        let spent = self.started.elapsed();
        self.held.spent = self.held.spent.saturating_add(spent);
    }
}

impl Memory {
    fn held(&self) -> Operation<'_> {
        let started = Instant::now();
        let held = self.0.locked();
        Operation { held, started }
    }

    /// The time spent in the far end's operations so far.
    #[must_use]
    pub fn spent(&self) -> Duration {
        self.held().spent
    }

    /// `name` written as `bytes`.
    pub fn drop_file(&self, name: &str, bytes: &[u8]) {
        let mut held = self.held();
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "one a write, and a test makes nowhere near 2^64 writes"
        )]
        let stamp = held.writes + 1;
        held.writes = stamp;
        held.files.insert(name.to_string(), (bytes.to_vec(), stamp));
    }

    /// A file lies here under a name that is no Unicode text, `name` as far
    /// as it reads (`ClaimSite::passed_over`).
    pub fn drop_unreadable(&self, name: &str) {
        self.held().unreadable.push(name.to_string());
    }

    /// The names lying here, turns too.
    #[must_use]
    pub fn names(&self) -> BTreeSet<String> {
        let held = self.held();
        held.files
            .keys()
            .chain(held.turns.keys())
            .cloned()
            .collect()
    }

    /// The bytes of `name`.
    #[must_use]
    pub fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.held().files.get(name).map(|(bytes, _)| bytes.clone())
    }

    /// The far end refuses to rename `name` from now on.
    pub fn refuse_renaming(&self, name: &str) {
        self.held().refusing.insert(name.to_string());
    }

    /// Its listings name files without their stamps from now on, as a drop
    /// directory's on Unix do (`ClaimSite::stamps_listed`).
    pub fn name_only(&self) {
        self.held().names_only = true;
    }

    /// How many stamps were asked of it, one by one.
    #[must_use]
    pub fn stamps_asked(&self) -> u64 {
        self.held().stamps_asked
    }

    /// How many times it was listed.
    #[must_use]
    pub fn listings(&self) -> u64 {
        self.held().listings
    }

    /// It says from now on that no writer holds a file, as a far end that
    /// can tell does (`ClaimSite::finished`).
    pub fn tell_finished(&self) {
        self.held().tells_finished = true;
    }

    /// Its next listing meets `stall` as it begins and waits there again
    /// before it answers, as a far end slow to answer does: whoever holds
    /// the other side knows the listing began, and says when it answers.
    pub fn stall_listing(&self, stall: Arc<Barrier>) {
        self.held().stalled = Some(stall);
    }
}

impl ClaimSite for Memory {
    type Stamp = u64;

    fn passed_over(&self) -> Vec<String> {
        self.held().unreadable.clone()
    }

    fn listed(&self) -> Result<Vec<Listed<u64>>> {
        // A stalled listing waits with nothing locked, as a far end's
        // answer is awaited.
        let stalled = self.0.locked().stalled.take();
        if let Some(stall) = stalled {
            stall.wait();
            stall.wait();
        }
        let mut held = self.held();
        held.listings = held.listings.saturating_add(1);
        Ok(held
            .files
            .iter()
            .map(|(name, (_, stamp))| (name.clone(), (!held.names_only).then_some(*stamp)))
            .collect())
    }

    /// The write of that number, a second each.
    fn modified(&self, stamp: &u64) -> Option<i128> {
        Some(i128::from(*stamp).saturating_mul(codec::civil::NANOS_A_SECOND))
    }

    fn stamps_listed(&self) -> bool {
        !self.held().names_only
    }

    fn finished(&self, name: &str) -> Result<Option<bool>> {
        let held = self.held();
        Ok((held.tells_finished && held.files.contains_key(name)).then_some(true))
    }

    fn turns(&self) -> Result<Vec<String>> {
        Ok(self.held().turns.keys().cloned().collect())
    }

    fn stamp(&self, name: &str) -> Result<Option<u64>> {
        let mut held = self.held();
        held.stamps_asked = held.stamps_asked.saturating_add(1);
        Ok(held.files.get(name).map(|(_, stamp)| *stamp))
    }

    fn take_turn(&self, turn: &str, claimant: &str) -> Result<bool> {
        let mut held = self.held();
        if held.files.contains_key(turn) || held.turns.contains_key(turn) {
            return Ok(false);
        }
        held.turns.insert(turn.to_string(), claimant.to_string());
        drop(held);
        Ok(true)
    }

    fn holder(&self, turn: &str) -> Result<Option<String>> {
        Ok(self.held().turns.get(turn).cloned())
    }

    fn drop_turn(&self, turn: &str, _claimant: &str) -> Result<()> {
        self.held().turns.remove(turn);
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<bool> {
        let mut held = self.held();
        if held.refusing.contains(from) {
            return Ok(false);
        }
        Ok(match held.files.remove(from) {
            Some(file) => {
                held.files.insert(to.to_string(), file);
                true
            }
            None => false,
        })
    }

    fn restore(&self, claimed: &str, dropped: &str) -> Result<Restore> {
        let mut held = self.held();
        if held.files.contains_key(dropped) {
            return Ok(Restore::Kept(format!(
                "returning {dropped}: a file of that name was dropped since"
            )));
        }
        Ok(match held.files.remove(claimed) {
            Some(file) => {
                held.files.insert(dropped.to_string(), file);
                Restore::Back
            }
            None => Restore::Gone,
        })
    }

    fn delete(&self, name: &str) -> Result<()> {
        self.held().files.remove(name);
        Ok(())
    }
}
