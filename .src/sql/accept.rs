//! What a SQL Receive Location does with the rows its query read: each row
//! an arrival, and the statement that consumes it once its cycle has ended.
//!
//! A query that consumes as it reads — a `DELETE … RETURNING` — consumes
//! before the receive cycle has run, so a cycle that fails loses the row.
//! The [`ACCEPT`] setting moves the consuming act after the cycle: the
//! query only reads, and `accept` — `DELETE FROM inbox WHERE id = $1`, an
//! `UPDATE` of a status column — runs on the row's verdict with the row's
//! name, the query's first column as the origin carries it, in place of
//! the dialect's first parameter (`sql::Dialect::bound`). The name goes in
//! as a string literal the dialect writes with its own quoting,
//! never as text spliced raw: whatever a row's first column holds stays
//! one value. It runs on `Accepted` only. A refusal is not a consumption:
//! a Stream refused at a transport gate was never written to the Ledger,
//! so the row is the only copy. On `Refused` the row is left where it lies
//! and remembered by its name with a hash of its body ([`RefusedRows`]),
//! and no receive hands it on again while the query reads it so; a row
//! whose body changed is a new arrival. `Failed` leaves the row for the
//! next receive.
//!
//! No row is a durable record to Receive ([`Arrived::with_record`]). Its name
//! is the table's, which may use it again: a row set back to its first status
//! is a new arrival. Until 2026-12-25 the name was the record, so such a row
//! was accepted and dropped, or failed for good where its body had changed. A
//! row whose Publication outlived its `accept` statement is therefore received
//! again: delivery is at least once.

use std::hash::{DefaultHasher, Hash, Hasher};

use ::sql::Dialect;
use xcore::settings::{Applies, Fixed, Kind, Presence, Read, Setting};

use crate::acknowledgement::{Acknowledgement, Verdict};
use crate::arrived::Arrived;
use crate::error::{Result, TransportError};
use crate::refused::Refused;

/// The setting that names the statement run on a row's verdict.
pub const ACCEPT: Setting = Setting {
    name: "accept",
    kind: Kind::Text,
    presence: Presence::Optional,
    meaning: "A statement run once a row's receive cycle accepted it, the row's name (the \
              query's first column) in place of the dialect's first parameter: a DELETE or \
              UPDATE that consumes the row only after its Stream is Xmip's. A refused row is \
              left, and not received again while its body is unchanged; a row whose cycle \
              failed is left for the next receive. Required unless `query_consumes` is true.",
    applies: Applies::Receive,
};

/// The setting that says the query itself consumes what it reads, and so
/// that no [`ACCEPT`] is missing.
pub const QUERY_CONSUMES: Setting = Setting {
    name: "query_consumes",
    kind: Kind::Boolean,
    presence: Presence::Default(Fixed::Boolean(false)),
    meaning: "The query consumes the rows it reads, as a DELETE that returns them does, so no \
              `accept` is needed; a row whose receive cycle then fails is lost. A Receive \
              Location with neither is refused, since it would receive every row again at \
              every poll.",
    applies: Applies::Receive,
};

/// The statement [`ACCEPT`] names among `settings`, none on a Send
/// Location's.
///
/// # Errors
/// Where a Receive Location names none and does not say that its query
/// consumes what it reads ([`QUERY_CONSUMES`]).
pub fn configured(settings: &Read) -> Result<Option<&str>> {
    let accept = settings.optional_text(ACCEPT.name);
    // Read with its default on the receive side alone, where it applies.
    let consumes = settings.optional_boolean(QUERY_CONSUMES.name);
    if accept.is_none() && consumes == Some(false) {
        return Err(TransportError::permanent(
            "a SQL Receive Location names no `accept` statement, and every row its query reads \
             would be received again at every poll: name the statement that consumes an accepted \
             row, or set `query_consumes = true` where the query consumes what it reads",
        ));
    }
    Ok(accept)
}

/// The acknowledgement of the row `name`: `accept`, the name bound in as
/// `dialect`'s string literal, handed to `run` on `Accepted`; nothing on
/// `Refused` or `Failed`, nor where there is no statement or no name to
/// bind.
#[must_use]
pub fn accepting(
    dialect: &Dialect,
    accept: Option<&str>,
    name: Option<&str>,
    run: impl FnOnce(&str) -> Result<()> + Send + 'static,
) -> Acknowledgement {
    let (Some(accept), Some(name)) = (accept, name) else {
        return Acknowledgement::unconsumed();
    };
    let statement = dialect.bound(accept, &dialect.quote_text(name));
    Acknowledgement::deferred(move |verdict| match verdict {
        Verdict::Accepted => run(&statement),
        Verdict::Refused(_) | Verdict::Failed => Ok(()),
    })
}

/// The rows a SQL Location refused and left: each by its name, the query's
/// first column, with a hash of its body ([`stamp`]). A row with no name is
/// never remembered.
pub type RefusedRows = Refused<Option<String>, u64>;

/// What a refused row's body is remembered by: its hash, so a row whose
/// body changed is a new arrival. One rule for every SQL technology, the
/// `SQLite` queue's included; until 2026-11-13 that one hashed its own.
#[must_use]
pub fn stamp(body: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    body.hash(&mut hasher);
    hasher.finish()
}

/// At most `most` of the rows a query read, each one Stream, whole, but those
/// `refused` holds as they lie — the rest left in their table, unaccepted, for a
/// later receive: its name the first column as `name` reads it — its
/// index where that is NULL — its origin what `origin` makes of that name,
/// its body the last column as `bytes` reads it — empty where that is NULL
/// — and its acknowledgement what `acknowledgement` makes of the name the
/// row has, if any, remembering a named row in `refused` when its cycle
/// refuses it.
///
/// # Errors
/// Where `bytes` refuses a value.
pub fn arrivals<V>(
    rows: Vec<Vec<Option<V>>>,
    most: usize,
    refused: &RefusedRows,
    origin: impl Fn(&str) -> String,
    name: impl Fn(&V) -> String,
    bytes: impl Fn(V) -> Result<Vec<u8>>,
    acknowledgement: impl Fn(Option<&str>) -> Option<Acknowledgement>,
) -> Result<Vec<Arrived>> {
    let mut read = Vec::with_capacity(rows.len());
    for (index, mut row) in rows.into_iter().enumerate() {
        let named = row.first().and_then(Option::as_ref).map(&name);
        let body = match row.pop().flatten() {
            Some(value) => bytes(value)?,
            None => Vec::new(),
        };
        read.push((index, named, stamp(&body), body));
    }
    let read = refused.sift(
        read,
        |(_, named, ..)| named,
        |(_, _, stamp, ..)| Some(*stamp),
    );
    let mut arrived = Vec::with_capacity(read.len());
    for (index, named, stamp, body) in read.into_iter().take(most) {
        let told = acknowledgement(named.as_deref()).unwrap_or_else(Acknowledgement::unconsumed);
        let told = match &named {
            Some(_) => refused.remembering(named.clone(), stamp, told),
            None => told,
        };
        let name = named.unwrap_or_else(|| index.to_string());
        let row = Arrived::whole(origin(&name), body, told).detected();
        arrived.push(row.row(name));
    }
    Ok(arrived)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::acknowledgement::Refusal;

    use ::sql::POSTGRESQL;

    #[test]
    fn accept_runs_on_accepted_never_on_refused_failed_nor_unnamed() {
        let ran = Arc::new(Mutex::new(Vec::new()));
        let told = |name: Option<&str>, verdict| {
            let into = Arc::clone(&ran);
            accepting(
                &POSTGRESQL,
                Some("DELETE FROM t WHERE id = $1"),
                name,
                move |sql| {
                    into.lock().expect("lock").push(sql.to_string());
                    Ok(())
                },
            )
            .acknowledge(verdict)
            .expect("told");
        };
        told(Some("it's"), Verdict::Accepted);
        told(Some("2"), Verdict::Refused(Refusal::Unacceptable));
        told(Some("3"), Verdict::Failed);
        told(None, Verdict::Accepted);
        accepting(&POSTGRESQL, None, Some("4"), |_| panic!("no statement"))
            .acknowledge(Verdict::Accepted)
            .expect("nothing to run");
        assert_eq!(
            *ran.lock().expect("lock"),
            ["DELETE FROM t WHERE id = 'it''s'"]
        );
    }

    #[test]
    fn a_refused_row_is_not_handed_on_again_until_its_body_changes() {
        let refused = RefusedRows::default();
        let read = |rows: &[(&str, &str)]| {
            let rows = rows
                .iter()
                .map(|(n, b)| vec![Some((*n).to_string()), Some((*b).to_string())])
                .collect();
            arrivals(
                rows,
                usize::MAX,
                &refused,
                |name| format!("example://db?row={name}"),
                Clone::clone,
                |value| Ok(value.into_bytes()),
                |_| None,
            )
            .expect("rows")
        };
        let origins = |arrived: &[Arrived]| -> Vec<String> {
            arrived.iter().map(|a| a.origin_uri.clone()).collect()
        };
        let mut first = read(&[("a.edi", "one"), ("b.edi", "two")]).into_iter();
        first
            .next()
            .expect("a.edi")
            .refused(Refusal::Forbidden)
            .expect("left");
        first.next().expect("b.edi").failed().expect("left");
        let again = read(&[("a.edi", "one"), ("b.edi", "two")]);
        assert_eq!(origins(&again), ["example://db?row=b.edi"]);
        drop(again);
        let changed = read(&[("a.edi", "uno"), ("b.edi", "two")]);
        assert_eq!(
            origins(&changed),
            ["example://db?row=a.edi", "example://db?row=b.edi"]
        );
    }

    #[test]
    fn each_row_is_a_stream_named_by_its_first_column_or_its_index() {
        let rows = vec![
            vec![Some("41".to_string()), Some("order".to_string())],
            vec![Some("42".to_string()), None],
            vec![None, Some("unnamed".to_string())],
        ];
        let named = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&named);
        let two = arrivals(
            rows.clone(),
            2,
            &RefusedRows::default(),
            str::to_string,
            Clone::clone,
            |value| Ok(value.into_bytes()),
            |_| None,
        )
        .expect("rows");
        assert_eq!(two.len(), 2, "no more than asked");
        let arrived = arrivals(
            rows,
            usize::MAX,
            &RefusedRows::default(),
            |name| format!("example://db?row={name}"),
            Clone::clone,
            |value| Ok(value.into_bytes()),
            move |name| {
                seen.lock().expect("lock").push(name.map(str::to_string));
                Some(Acknowledgement::deferred(|_| Ok(())))
            },
        )
        .expect("rows");
        assert_eq!(
            arrived[0].observed(),
            [(context::property::SQL_ROW.to_string(), "41".to_string())]
        );
        // A row set back to its first status is a new arrival, so no name a
        // table may use again is a durable record.
        assert!(arrived.iter().all(|row| row.source_record().is_none()));
        let taken: Vec<_> = arrived
            .into_iter()
            .map(|one| one.taken().expect("taken"))
            .collect();
        assert_eq!(taken[0].origin_uri, "example://db?row=41");
        assert_eq!(taken[0].bytes, b"order");
        assert!(taken[1].bytes.is_empty(), "NULL is an empty Stream");
        assert_eq!(taken[2].origin_uri, "example://db?row=2");
        assert_eq!(
            *named.lock().expect("lock"),
            [Some("41".to_string()), Some("42".to_string()), None]
        );
        assert!(
            arrivals(
                vec![vec![Some(1u8)]],
                usize::MAX,
                &RefusedRows::default(),
                str::to_string,
                ToString::to_string,
                |_| Err(TransportError::permanent("refused")),
                |_| None,
            )
            .is_err()
        );
    }
}
