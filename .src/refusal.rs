//! Whether a send was refused on its way: the one fact the Firewall &
//! Proxy Report's record of attempts needs from a failure (ADR-0072,
//! amendment 2026-12-08; the owner, 2026-12-08: *Open and closed, what are Xmip
//! banging*).
//!
//! A [`TransportError`](crate::error::TransportError) keeps its message and
//! whether it may pass, the shape every failure in the estate shares; what
//! kind of failure it was is gone once [`classify`](crate::error::classify)
//! has judged it. A caller that counts its attempts asks within
//! [`watched`]: every failure classified on its thread while the send runs
//! is looked at as it is met, and the send is said refused where one was
//! a refusal — a connection refused, a host or network unreachable, or a
//! permission the operating system denies, which is how a machine's
//! firewall meets an outbound connect and how a run as local processes
//! meets one on a folder (ADR-0028, amendment 2026-12-08). The scope is the
//! calling thread's, as `xcore::spent` measures a send's own time: a
//! technology that met its failure on a thread of its own says nothing
//! here, and its attempt is counted as not refused.

use std::cell::Cell;
use std::io;

thread_local! {
    /// Within a [`watched`] send: whether a refusal was met; outside one,
    /// nothing.
    static WATCHED: Cell<Option<bool>> = const { Cell::new(None) };
}

/// `attempt` made, and whether a refusal was met on this thread while it
/// was.
pub fn watched<T>(attempt: impl FnOnce() -> T) -> (T, bool) {
    let before = WATCHED.replace(Some(false));
    let made = attempt();
    let refused = WATCHED.replace(before).unwrap_or(false);
    (made, refused)
}

/// Whether a failure of this kind is a refusal: what a firewall, or the
/// operating system standing in for one, answers an attempt it does not
/// let through.
#[must_use]
pub const fn refusal(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::PermissionDenied
    )
}

/// A failure of `kind` met: within a [`watched`] send, a refusal is noted.
pub(crate) fn met(kind: io::ErrorKind) {
    if refusal(kind) {
        WATCHED.with(|watched| {
            if watched.get().is_some() {
                watched.set(Some(true));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::classify;

    #[expect(
        clippy::let_underscore_must_use,
        reason = "the test asks whether classifying watched a refusal, not what it classified"
    )]
    fn failed(kind: io::ErrorKind) {
        let _ = classify("a send", &io::Error::from(kind));
    }

    #[test]
    fn a_refusal_classified_within_a_watched_send_says_it_refused() {
        let ((), refused) = watched(|| failed(io::ErrorKind::PermissionDenied));
        assert!(refused);
        let ((), refused) = watched(|| failed(io::ErrorKind::ConnectionRefused));
        assert!(refused);
    }

    #[test]
    fn another_failure_or_none_is_no_refusal_and_outside_a_watch_nothing_is_kept() {
        let ((), refused) = watched(|| failed(io::ErrorKind::NotFound));
        assert!(!refused);
        let ((), refused) = watched(|| ());
        assert!(!refused);
        failed(io::ErrorKind::PermissionDenied);
        let ((), refused) = watched(|| ());
        assert!(!refused, "a refusal met outside a watch is no later send's");
    }

    #[test]
    fn a_watch_within_a_watch_keeps_each_its_own() {
        let (inner, outer) = watched(|| {
            let ((), inner) = watched(|| failed(io::ErrorKind::PermissionDenied));
            inner
        });
        assert!(inner);
        assert!(!outer, "the inner send's refusal is its own");
    }
}
