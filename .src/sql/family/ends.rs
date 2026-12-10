//! The ends a family member's tests stand up, standing in for the
//! mechanisms' modules, which a transport's tests never link: a far end
//! checking a login by [`StandInAdmit`], and a near end presenting its own
//! secret by the stand-in's plugin, both on this machine and giving up at
//! [`LOOPBACK_TIMEOUT`], as a loopback does. Never in a production build
//! (ADR-0044). `MariaDB`'s tests and MySQL's each wrote them until
//! 2026-12-10.

use std::sync::Arc;

use xcore::SecretKind;

use super::{Family, Plugged};
use crate::Frame;
use crate::configured::Configured;
use crate::loopback::LOOPBACK_TIMEOUT;
use crate::secured::Kept;
use crate::sql::plugins::StandInAdmit;
use crate::sql::{SqlTransport, Wire};

impl<F: Family> SqlTransport<Plugged<F>> {
    /// A far end on a fresh port of this machine, admitting `xmip` to
    /// `orders` by `secret`, empty for an account without one.
    #[must_use]
    pub fn stand_in_far(secret: &str) -> Self {
        Self::new("127.0.0.1:0", "orders", "xmip")
            .with_wire(Plugged::default().admitting(StandInAdmit::of("xmip", secret)))
            .timing_out_after(LOOPBACK_TIMEOUT)
    }

    /// A near end on `address` logging in to `orders` as `user` by
    /// `secret`: its own secret, `own.<name>`, presented by the stand-in's
    /// plugin.
    ///
    /// # Panics
    ///
    /// Never: a SQL Location takes any identity it is handed.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "a SQL Location takes any identity it is handed; Configured::presenting is \
                  fallible for the technologies that judge one"
    )]
    pub fn stand_in_near(address: &str, user: &str, secret: &str) -> Self {
        let own = format!("own.{}", F::NAME);
        let kept = Arc::new(Kept::default());
        kept.set(&own, SecretKind::Password, secret);
        Self::new(address, "orders", user)
            .timing_out_after(LOOPBACK_TIMEOUT)
            .presenting(kept.presenting_in(&own, Frame::Plugin))
            .expect("a SQL Location should take any identity it is handed")
    }

    /// The loopback pair, its far end admitting the probe's user, who has
    /// no password.
    #[must_use]
    pub fn stand_in_loopback() -> Self {
        let probe = <Plugged<F> as Wire>::PROBE;
        let admit = StandInAdmit::of(probe.user, probe.password);
        Self::loopback().with_wire(Plugged::default().admitting(admit))
    }
}
