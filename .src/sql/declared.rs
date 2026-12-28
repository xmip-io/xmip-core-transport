//! The settings every SQL Location declares beside the payload column's
//! ([`super::COLUMN`], [`super::ENCODING`]) and the `accept` statement
//! ([`super::accept::ACCEPT`]): where it logs in, as whom, what a receive
//! runs, and how long a server is waited on. A technology lists these in
//! its declaration with its own, once each; until 2026-11-13 six
//! technologies wrote each of them out themselves.

use xcore::settings::{Applies, Fixed, Kind, Presence, Setting};

/// What a Receive Location runs unless told otherwise.
pub const DEFAULT_QUERY: &str = "SELECT id, payload FROM inbox ORDER BY id";

/// The setting that names the database a Location logs in to.
pub const DATABASE: Setting = Setting {
    name: "database",
    kind: Kind::Text,
    presence: Presence::Required,
    meaning: "The database a Location logs in to and reads or inserts into, and a send \
              target's where it names none.",
    applies: Applies::Both,
};

/// The setting that names the user a Location logs in as.
pub const USER: Setting = Setting {
    name: "user",
    kind: Kind::Text,
    presence: Presence::Required,
    meaning: "The user a Location logs in as, its password the secret the Location names. A \
              Party's password identity names its own.",
    applies: Applies::Both,
};

/// The setting that holds the query a receive runs.
pub const QUERY: Setting = Setting {
    name: "query",
    kind: Kind::Text,
    presence: Presence::Default(Fixed::Text(DEFAULT_QUERY)),
    meaning: "The query a receive runs: the first column names the row, the last is the \
              Stream.",
    applies: Applies::Receive,
};

/// The setting that bounds the wait on a server: the transport's one
/// [`crate::configured::timeout`], in a SQL Location's words.
pub const TIMEOUT: Setting = crate::configured::timeout(
    Applies::Both,
    None,
    "How long a server that stops mid-answer is waited on; unbounded when left out.",
);

/// The setting a SQL technology that guards its connections names its TLS
/// by: on or off, the meaning — when in the login TLS starts — the
/// technology's own.
pub const TLS: &str = crate::TLS.name;
