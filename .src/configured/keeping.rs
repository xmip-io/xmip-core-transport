//! What a Receive Location's transport keeps for the listener it binds as it
//! is opened, [`KeptEnd`], and where a technology keeps it, [`Keeping`]: so
//! [`Configured::turning_within`](super::Configured::turning_within),
//! [`Configured::timed_by`](super::Configured::timed_by) and
//! [`Configured::listening`](super::Configured::listening) are written once.

use std::net::TcpListener;
use std::time::Duration;

use crate::error::Result;

/// What a Receive Location's transport serves its callers on
/// ([`crate::serving::Serving`], and what a technology builds over one):
/// the listener it binds as it is opened, and each caller's turn on it,
/// counted on its node's Clock.
pub trait KeptEnd {
    /// Each caller's turn taking at most `turn`, every read of it waiting
    /// only what is left.
    fn turn_within(&mut self, turn: Duration);

    /// Each caller's turn counted on `clock`, the node's.
    fn time_by(&mut self, clock: &std::sync::Arc<dyn xcore::Clock>);

    /// Bind the listener by `bind` now, where it is not yet, and say where
    /// it is.
    ///
    /// # Errors
    /// As `bind`.
    fn bound_by(&self, bind: &dyn Fn() -> Result<(TcpListener, String)>) -> Result<&str>;
}

/// Where a transport keeps its [`KeptEnd`], and how it binds that
/// listener: what [`Configured::KEPT`](super::Configured::KEPT) names, so
/// [`Configured::turning_within`](super::Configured::turning_within),
/// [`Configured::timed_by`](super::Configured::timed_by) and
/// [`Configured::listening`](super::Configured::listening) are written once.
/// Until 2026-12-09 every technology serving its callers wrote the three
/// itself, each handing on to its own.
#[derive(Debug)]
pub struct Keeping<T> {
    /// What the transport keeps, to bind and read.
    pub kept: fn(&T) -> &dyn KeptEnd,
    /// What the transport keeps, to set its turn and its Clock.
    pub kept_mut: fn(&mut T) -> &mut dyn KeptEnd,
    /// A listener bound where the Receive Location listens, and where that
    /// is: what [`Configured::listening`](super::Configured::listening)
    /// binds by.
    pub bind: fn(&T) -> Result<(TcpListener, String)>,
}
