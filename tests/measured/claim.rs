//! A starting node's recovery of what its sends left, and a burst taken a
//! pool's room at a time, measured (`xmip_core_transport::claim`), over a
//! location of the file family held in memory that counts its own time
//! (`claim::Memory`).

use std::time::{Duration, Instant};

use xcore::fastest::FIVE;
use xcore::latency::spread;
use xmip_core_transport::claim::{Claimant, Claiming, Memory};
use xmip_core_transport::error::Result;
use xmip_core_transport::node::{NodeLocation, NodeStart};

/// A start of the node at `place`, after every start before it.
fn claimant(place: usize) -> Claimant {
    let node = NodeLocation::new(format!("process-{}/place-{place}", std::process::id()));
    Claimant::of(&NodeStart::next(node))
}

/// A file `claimant`'s send to `target` left behind: its name, no longer
/// in flight.
fn left(claimant: &Claimant, target: &str) -> String {
    claimant.sending(target).name().to_string()
}

/// A location of a hundred names: thirty an earlier start of this node's
/// sends left, thirty another node's, forty dropped files.
fn crowded() -> Memory {
    let site = Memory::default();
    let (before, them) = (claimant(0), claimant(1));
    for file in 0..30 {
        site.drop_file(&left(&before, &format!("mine-{file}.edi")), b"ISA");
        site.drop_file(&left(&them, &format!("theirs-{file}.edi")), b"ISA");
    }
    for file in 0..40 {
        site.drop_file(&format!("order-{file}.edi"), b"ISA");
    }
    site
}

/// What a recovery costs beyond the far end's own work — its listings and
/// each removal it is asked for — over a hundred names: the fastest of five
/// rounds (`xcore::latency::spread`), each over a location made anew. It
/// waits on no wake, so no plain wake is measured beside it.
#[test]
fn the_removal_costs_no_more_than_a_millisecond_beyond_the_far_end() {
    let me = claimant(0);
    let beyond = Vec::from_fn(FIVE, |_| {
        let site = crowded();
        let before = site.spent();
        let started = Instant::now();
        me.recover(&site).expect("recovered");
        let all = started.elapsed();
        let far_end = site.spent().saturating_sub(before);
        assert_eq!(site.names().len(), 70, "thirty removed");
        all.saturating_sub(far_end)
    });
    let beyond = spread("a recovery beyond the far end's own work", beyond);
    assert!(
        beyond.fastest_of_five <= Duration::from_millis(1),
        "{beyond:?} beyond the far end"
    );
}

/// The room a take is given in a burst: a pool's, as a Receive Location's
/// hands it.
const ROOM: usize = 64;

/// A burst of `count` files dropped at once and taken by takes of
/// [`ROOM`] until none is left, the far end telling nothing and the
/// stability check deciding: what a file costs beyond the far end's own
/// work, its listings and each claim's steps there.
///
/// # Errors
/// Where a take failed.
fn burst(count: u32) -> Result<Duration> {
    let site = Memory::default();
    for file in 0..count {
        site.drop_file(&format!("order-{file:05}.edi"), b"ISA");
    }
    let claims = Claiming::new(claimant(0));
    let (before, started) = (site.spent(), Instant::now());
    let mut taken = 0;
    while taken < count as usize {
        taken += claims.take(&site, ROOM)?.len();
    }
    let all = started.elapsed();
    Ok(all.saturating_sub(site.spent().saturating_sub(before)) / count)
}

/// A file of a burst of 20,000 costs what one of 2,000 does beyond the far
/// end, the fastest of five each, beside each other in the same rounds
/// (open problem 329; ADR-0024, amendment 2026-12-06): one listing serves
/// the takes after it. Until 2026-12-06 each take listed the whole location
/// again, and a file of 20,000 cost some ten times one of 2,000.
#[test]
fn a_file_of_a_burst_of_twenty_thousand_costs_what_one_of_two_thousand_does() {
    let (mut small, mut large) = (Vec::new(), Vec::new());
    for _ in 0..FIVE {
        small.push(burst(2_000).expect("a burst of 2,000 taken"));
        large.push(burst(20_000).expect("a burst of 20,000 taken"));
    }
    let small = spread("a file of 2,000 beyond the far end", small).fastest_of_five;
    let large = spread("a file of 20,000 beyond the far end", large).fastest_of_five;
    assert!(
        large < small * 3 / 2,
        "{large:?} a file of 20,000 against {small:?} one of 2,000"
    );
}
