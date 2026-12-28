//! What came of a receive counted against what was due: the first, the one,
//! and, for a test, the first failed and the rest taken.

#[cfg(any(test, feature = "test-support"))]
use super::Arrived;
#[cfg(any(test, feature = "test-support"))]
use crate::acknowledgement::Verdict;
use crate::error::Result;
#[cfg(any(test, feature = "test-support"))]
use crate::error::classify;
#[cfg(any(test, feature = "test-support"))]
use crate::taken::Taken;

/// The first of `arrivals`, or the failure `missing` says when there is
/// none: what a far end hands back from a receive that may come up empty —
/// a session's next publish, the rows a read-back found. Nine far ends
/// wrote `.into_iter().next().ok_or_else(..)` until 2026-09-24.
///
/// # Errors
/// Where nothing arrived: a peer that broke the exchange, which saying
/// again will not mend.
pub fn next_arrival<T>(arrivals: impl IntoIterator<Item = T>, missing: &str) -> Result<T> {
    arrivals
        .into_iter()
        .next()
        .ok_or_else(|| crate::error::protocol_error(missing))
}

/// The one of `arrivals`, where exactly one was due, or the failure that
/// says how many came instead: `"<did> <count> messages, not one"`, where
/// `did` is what brought them — `"collected"`, `"the client appended"`.
/// POP3's and IMAP's far ends each wrote it until 2026-09-24.
///
/// # Errors
/// Where none or more than one arrived.
pub fn one_arrival<T>(mut arrivals: Vec<T>, did: &str) -> Result<T> {
    match arrivals.len() {
        1 => Ok(arrivals.remove(0)),
        count => Err(crate::error::protocol_error(format!(
            "{did} {count} messages, not one"
        ))),
    }
}

/// Each of `arrived` read, the first failed and the rest taken: what a
/// receive's test does to prove a failed arrival comes again and the rest
/// are consumed. Every one must defer its verdict. mssql, oracle, mariadb
/// and postgresql each wrote it as `verdicts` until 2026-12-09.
///
/// # Errors
/// Where one does not defer its verdict, a body could not be read, or the
/// far end could not be told.
#[cfg(any(test, feature = "test-support"))]
pub fn first_failed(arrived: Vec<Arrived>) -> Result<Vec<Taken>> {
    let mut taken = Vec::with_capacity(arrived.len());
    for (index, one) in arrived.into_iter().enumerate() {
        if !one.defers() {
            return Err(crate::error::protocol_error(
                "an arrival that does not defer its verdict",
            ));
        }
        if index > 0 {
            taken.push(one.taken()?);
            continue;
        }
        let (origin_uri, mut body, acknowledgement) = one.into_parts();
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes)
            .map_err(|error| classify("reading what arrived", &error))?;
        drop(body);
        acknowledgement.acknowledge(Verdict::Failed)?;
        taken.push(Taken::new(origin_uri, bytes));
    }
    Ok(taken)
}
