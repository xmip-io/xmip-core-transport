//! What a SQL technology is to the one SQL transport ([`SqlTransport`]):
//! the dialect it writes in, its wire's client — logged in, a query's
//! rows, a statement run — and the far end its loopback serves. Everything
//! else a SQL Location does — its query's rows as Streams, the `accept`
//! statement after each row's cycle, the INSERT a send writes, the
//! connections kept per server and database, the settings it reads — is
//! [`SqlTransport`]'s, once. Until 2026-11-13 each of six technologies
//! carried all of it.

use std::net::TcpListener;
use std::time::Duration;

use ::sql::Dialect;
use xcore::settings::{Read, Settings};

use super::declared::DATABASE;
use super::sql_transport::SqlTransport;
use super::{Destination, Rows, Value};
use crate::error::Result;
use crate::login::Login;
use crate::pool::Pooled;
use crate::presenting::Presenting;
use crate::taken::Taken;

/// What a technology's loopback pair agrees on: the database the near end
/// logs in to, the user and password the far end demands and the near end
/// gives, and the `<table>/<column>` a payload is inserted into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub database: &'static str,
    pub user: &'static str,
    /// Empty where the login carries none.
    pub password: &'static str,
    pub target: &'static str,
}

/// A SQL technology: its dialect and its wire, the client a Location logs
/// in with and the far end its loopback serves. The value is what the
/// technology's own settings make of it — the TLS a login is guarded by —
/// and its default is a technology with none of them.
pub trait Wire: Clone + Default + Send + Sync + 'static {
    /// One logged-in connection, kept between statements while the server
    /// keeps it open.
    type Client: Send + 'static;

    /// The technology's name: what its transport answers to, and the
    /// scheme its origins open with.
    const NAME: &'static str;

    /// The schemes a Location's address and a send target are entered
    /// with: the name, and any its users also write (`sqlserver://`).
    const SCHEMES: &'static [&'static str];

    /// Every setting the technology declares, `technology` its module's
    /// name: the ones [`super::declared`] holds and its own.
    const SETTINGS: &'static Settings;

    /// The setting that names what a server keeps the rows in:
    /// [`DATABASE`], or Oracle's `service`.
    const DATABASE: &'static str = DATABASE.name;

    /// Where a Location of this technology carries the identity it
    /// presents (`Configured::FRAMES`): a login, the password for the user
    /// the identity names; a wire that speaks TLS adds a client
    /// certificate, presented where the server asks for one
    /// ([`Wire::presenting`]).
    const FRAMES: &'static [crate::Frame] = &[crate::Frame::Login];

    /// The forms a Location's own secret goes out in: as it is by default.
    const OWN: &'static [crate::Form] = &[];

    /// What the loopback pair agrees on.
    const PROBE: Probe;

    /// The SQL this technology writes and reads (`xmip-core-library-sql`).
    fn dialect() -> &'static Dialect;

    /// The dialect `client`'s session reads, where it may read another
    /// than [`Wire::dialect`]: `MariaDB`'s under `NO_BACKSLASH_ESCAPES`.
    /// `None` where it never does.
    fn session_dialect(client: &Self::Client) -> Option<&'static Dialect> {
        let _ = client;
        None
    }

    /// This technology as its own settings declare it — the TLS a login is
    /// guarded by — beyond what every SQL Location reads.
    ///
    /// # Errors
    /// A setting this build cannot honor.
    fn configured(self, settings: &Read) -> Result<Self> {
        let _ = settings;
        Ok(self)
    }

    /// This wire on a node that is starting: what the runtime asks once, as
    /// it builds a Location's transport, and never a surface that only
    /// checks one. A wire that speaks through a library the machine must
    /// have finds it here, so a node without it is refused as it starts.
    ///
    /// # Errors
    /// Where the machine has not what this wire speaks through.
    fn on_node(self) -> Result<Self> {
        Ok(self)
    }

    /// This wire presenting the client certificate `certificate_pem` holds
    /// — its chain, leaf first, and its key, one PEM text — in its TLS
    /// handshake where the server asks for one: built at each login, as
    /// the secret is read. Itself by default, and where it speaks no TLS,
    /// which has no handshake to present it in.
    ///
    /// # Errors
    /// Where the PEM holds no certificate or no key, or the two do not
    /// pair.
    fn presenting(&self, certificate_pem: &[u8]) -> Result<Self> {
        let _ = certificate_pem;
        Ok(self.clone())
    }

    /// The channel a login goes over, as a presenter is told it: one TLS
    /// protects where this wire is guarded by TLS, clear by default and
    /// where it speaks none.
    fn channel(&self) -> crate::Channel {
        crate::Channel::clear()
    }

    /// Connect to `server` and log in to `database` as `login`, giving up
    /// on a server that stops for `timeout`. `presenting` is the identity
    /// the Location is handed, where it is: what a wire whose server names
    /// a login plugin presents through that plugin's presenter.
    ///
    /// # Errors
    /// Where the server could not be reached or refused the login.
    fn connect(
        &self,
        server: &str,
        database: &str,
        login: &Login,
        presenting: Option<&Presenting>,
        timeout: Option<Duration>,
    ) -> Result<Self::Client>;

    /// Whether a kept client can carry another statement: no round trip.
    fn usable(client: &mut Self::Client) -> bool;

    /// Run `sql` on `client`; its rows, each column as text or NULL.
    ///
    /// # Errors
    /// Where the server went away or answered with an error.
    fn query(client: &mut Self::Client, sql: &str) -> Result<Rows<String>>;

    /// Run `sql` on `client` for its effect, committed where the server
    /// commits nothing until told.
    ///
    /// # Errors
    /// Where the server went away or answered with an error.
    fn execute(client: &mut Self::Client, sql: &str) -> Result<()>;

    /// Insert `value` as the one column of one row, where `to` says,
    /// committed as [`Wire::execute`] commits: the dialect's INSERT, the
    /// value written into it as a literal in the dialect `client`'s session
    /// reads. A wire whose server bounds a literal carries the value beside
    /// the statement instead.
    ///
    /// # Errors
    /// As [`Wire::execute`].
    fn insert(client: &mut Self::Client, to: &Destination<'_>, value: &Value<'_>) -> Result<()> {
        let dialect = Self::session_dialect(client).unwrap_or_else(Self::dialect);
        let insert = dialect.insert(to.table, to.column, &value.literal(dialect));
        Self::execute(client, &insert)
    }

    /// The far end of `transport`'s loopback: one client accepted on
    /// `listener` and logged in as `transport` demands, and the Stream its
    /// first INSERT carries.
    ///
    /// # Errors
    /// Where nothing connected, the login failed, or the client closed
    /// without inserting.
    fn take_one(transport: &SqlTransport<Self>, listener: &TcpListener) -> Result<Taken>;
}

/// A logged-in connection, kept while the server keeps it open.
pub(crate) struct Kept<W: Wire>(pub(crate) W::Client);

impl<W: Wire> Pooled for Kept<W> {
    fn usable(&mut self) -> bool {
        W::usable(&mut self.0)
    }
}
