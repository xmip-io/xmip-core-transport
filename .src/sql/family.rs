//! The MySQL family's wire, written once (the `mariadb` feature): what
//! `MariaDB` and MySQL — every technology over `xmip-core-library-mariadb`
//! — are to the one SQL transport ([`SqlTransport`]). The library's client,
//! logged in by the plugin the server names among those a Location's
//! identity is presented in ([`plugins`]), TLS before the login where
//! `tls = true`; the `MariaDB` dialect, in the mode the session reads; and
//! the far end its loopback, its tests and the System Tests serve, each
//! login checked by the [`Admit`] it is handed.
//!
//! A member of the family names what is its own alone ([`Family`]): its
//! name, its schemes, its settings, and the plugin its own secret goes out
//! in first. `MariaDB` and MySQL each wrote the rest until 2026-12-10,
//! differing in those four.

#[cfg(any(test, feature = "test-support"))]
mod ends;

use std::fmt;
use std::marker::PhantomData;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use ::sql::Dialect;
use authenticate::admit::Admit;
use mariadb::{Client, Expecting, Insert, Session};
use tls::ClientSettings;
use xcore::settings::{Read, Settings};

use super::{Probe, Rows, SqlTransport, Wire, client_tls, plugins};
use crate::error::{Result, protocol_error};
use crate::login::Login;
use crate::pool::alive;
use crate::presenting::Presenting;
use crate::socket;
use crate::taken::Taken;
use crate::{Channel, Form, Frame};

/// A technology of the MySQL family: what tells its wire from another
/// member's. Everything else is [`Plugged`]'s, once; what a member comes to
/// do otherwise is named here, never written beside it.
pub trait Family: 'static {
    /// The technology's name ([`Wire::NAME`]): what its transport answers
    /// to, and the scheme its origins open with.
    const NAME: &'static str;

    /// The schemes its Locations' addresses and send targets are entered
    /// with ([`Wire::SCHEMES`]).
    const SCHEMES: &'static [&'static str];

    /// Every setting it declares ([`Wire::SETTINGS`]).
    const SETTINGS: &'static Settings;

    /// The plugins a Location's own secret goes out in, the member's own
    /// first ([`Wire::OWN`]).
    const OWN: &'static [Form];
}

/// The wire of the family's member `F`: `xmip-core-library-mariadb`'s
/// client, logging in by the plugins its identity is presented in, TLS
/// before the login where asked for; and what its far end checks a login
/// by, handed in.
pub struct Plugged<F> {
    /// TLS before the login, where asked for.
    guard: Option<ClientSettings>,
    /// What its far end checks a login by; every login refused where
    /// nothing is handed in.
    admit: Option<Arc<dyn Admit>>,
    /// The member, named and never held: the wire is `Send` and `Sync`
    /// whatever names it.
    family: PhantomData<fn() -> F>,
}

impl<F> Clone for Plugged<F> {
    fn clone(&self) -> Self {
        Self {
            guard: self.guard.clone(),
            admit: self.admit.clone(),
            family: PhantomData,
        }
    }
}

impl<F> Default for Plugged<F> {
    /// In the clear, its far end handed nothing to check a login by.
    fn default() -> Self {
        Self {
            guard: None,
            admit: None,
            family: PhantomData,
        }
    }
}

impl<F: Family> fmt::Debug for Plugged<F> {
    /// Its member's name, its TLS, and the mechanisms its far end checks a
    /// login by: an `Admit` shows nothing else.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plugged")
            .field("family", &F::NAME)
            .field("guard", &self.guard)
            .field(
                "admit",
                &self.admit.as_ref().map(|admit| admit.mechanisms()),
            )
            .finish()
    }
}

impl<F> Plugged<F> {
    /// Logging in under TLS, as `guard` says.
    #[must_use]
    pub const fn guarded(guard: ClientSettings) -> Self {
        Self {
            guard: Some(guard),
            admit: None,
            family: PhantomData,
        }
    }

    /// Its far end checking a login by `admit`: the mechanisms' inward
    /// sides, handed in where they are linked.
    #[must_use]
    pub fn admitting(mut self, admit: Arc<dyn Admit>) -> Self {
        self.admit = Some(admit);
        self
    }

    /// The TLS a login is guarded by, where one is.
    #[must_use]
    pub const fn guard(&self) -> Option<&ClientSettings> {
        self.guard.as_ref()
    }

    /// What its far end checks a login by, where something is handed in.
    #[must_use]
    pub const fn admit(&self) -> Option<&Arc<dyn Admit>> {
        self.admit.as_ref()
    }
}

impl<F: Family> Wire for Plugged<F> {
    type Client = Client;

    const NAME: &'static str = F::NAME;
    const SCHEMES: &'static [&'static str] = F::SCHEMES;
    const SETTINGS: &'static Settings = F::SETTINGS;
    /// A user with no password, which the far end demands and the near end
    /// gives: a login with a secret is its plugin's module's to test.
    const PROBE: Probe = Probe {
        database: "probe",
        user: "xmip",
        password: "",
        target: "probe/payload",
    };
    /// A password, in the login plugin the server names, and a client
    /// certificate, presented in the TLS a login is guarded by where
    /// `tls = true` and the server asks for one ([`Wire::presenting`]).
    const FRAMES: &'static [Frame] = &[Frame::Plugin, Frame::Certificate];
    /// The Location's own secret in either plugin, the member's own first.
    const OWN: &'static [Form] = F::OWN;

    fn dialect() -> &'static Dialect {
        &::sql::MARIADB
    }

    /// The session's mode: a backslash escaped, or itself where the
    /// server's status flags carry `NO_BACKSLASH_ESCAPES`.
    fn session_dialect(client: &Client) -> Option<&'static Dialect> {
        Some(client.dialect())
    }

    fn configured(self, settings: &Read) -> Result<Self> {
        Ok(Self {
            guard: client_tls(settings),
            ..self
        })
    }

    /// Its TLS presenting the certificate `certificate_pem` holds; in the
    /// clear, itself.
    fn presenting(&self, certificate_pem: &[u8]) -> Result<Self> {
        let guard = self.guard.as_ref();
        Ok(Self {
            guard: guard
                .map(|guard| guard.presenting(certificate_pem))
                .transpose()?,
            admit: self.admit.clone(),
            family: PhantomData,
        })
    }

    /// Protected where `tls = true`, clear otherwise.
    fn channel(&self) -> Channel {
        Channel::protected_if(self.guard.is_some())
    }

    /// Logged in by the plugin the server names among those its identity
    /// is presented in ([`plugins::connect`]).
    fn connect(
        &self,
        server: &str,
        database: &str,
        login: &Login,
        presenting: Option<&Presenting>,
        timeout: Option<Duration>,
    ) -> Result<Client> {
        let guard = self.guard.as_ref();
        plugins::connect(server, database, login, presenting, guard, timeout, F::NAME)
    }

    /// While the server has not closed the connection — its `wait_timeout`
    /// closes an idle one. Each `COM_QUERY` is read to its end, so nothing
    /// of one is left for the next.
    fn usable(client: &mut Client) -> bool {
        alive(client.socket())
    }

    fn query(client: &mut Client, sql: &str) -> Result<Rows<String>> {
        Ok(client.query(sql)?.rows)
    }

    fn execute(client: &mut Client, sql: &str) -> Result<()> {
        client.execute(sql)?;
        Ok(())
    }

    /// The client keeps its connection for the next insert.
    fn take_one(transport: &SqlTransport<Self>, listener: &TcpListener) -> Result<Taken> {
        let mut session = accept_one(transport, listener)?;
        let insert = session
            .next_insert()?
            .ok_or_else(|| protocol_error("the client closed without inserting"))?;
        Ok(taken(transport, &session, insert))
    }
}

/// Accept one client on a listener `transport` bound, its login checked by
/// what its wire's far end is handed ([`Plugged::admitting`]).
///
/// # Errors
/// Where nothing is handed in to check a login by, the connection could
/// not be accepted or the login failed.
pub fn accept_one<F: Family>(
    transport: &SqlTransport<Plugged<F>>,
    listener: &TcpListener,
) -> Result<Session> {
    let verification = plugins::admitted(transport.wire().admit())?;
    let (stream, _) = socket::accept_tcp(listener, transport.timeout())?;
    Ok(Session::accept(stream, &Expecting::new(&verification))?)
}

/// The Stream `insert` carries, as `transport`'s column holds it, its
/// origin where `session` received it.
#[must_use]
pub fn taken<F: Family>(
    transport: &SqlTransport<Plugged<F>>,
    session: &Session,
    insert: Insert,
) -> Taken {
    SqlTransport::<Plugged<F>>::inserted(
        session.peer(),
        session.database(),
        &insert.table,
        &insert.column,
        transport.column().stored(insert.literal),
    )
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::configured::Configured;
    use crate::secured::Kept;
    use crate::sql::declared::{DATABASE, USER};
    use crate::sql::plugins::{CACHING_SHA2_PASSWORD, NATIVE_PASSWORD};

    /// A member of the family for the tests alone.
    enum Member {}

    impl Family for Member {
        const NAME: &'static str = "member";
        const SCHEMES: &'static [&'static str] = &["member"];
        const SETTINGS: &'static Settings = &Settings {
            technology: "xmip-core-transport-member",
            settings: &[DATABASE, USER],
        };
        const OWN: &'static [Form] = &[NATIVE_PASSWORD, CACHING_SHA2_PASSWORD];
    }

    type MemberTransport = SqlTransport<Plugged<Member>>;

    /// A password is said by its plugin's presenter alone: one given with
    /// none to say it is refused before anything is sent, and a far end
    /// handed nothing to check a login by refuses every login.
    #[test]
    fn a_password_no_plugin_says_and_a_far_end_checking_nothing_are_refused() {
        let unsaid = MemberTransport::new("127.0.0.1:9", "orders", "xmip")
            .with_password("secret")
            .connect()
            .err()
            .expect("refused");
        assert!(!unsaid.retryable);
        assert!(unsaid.message.contains("presented in none"), "{unsaid}");
        assert!(!unsaid.message.contains("secret"), "{unsaid}");
        let unchecking = MemberTransport::new("127.0.0.1:0", "orders", "xmip");
        let (listener, _) = unchecking.bind().expect("binding");
        let refused = accept_one(&unchecking, &listener).err().expect("refused");
        assert!(refused.message.contains("handed nothing"), "{refused}");
    }

    /// A client certificate is presented in the TLS a login is guarded by,
    /// read as each login starts, and a secret holding none is refused
    /// without its value said; in the clear there is no handshake to
    /// present it in (ADR-0019, clause 3, amendment 2026-12-03).
    #[test]
    fn a_certificate_rides_the_tls_alone_and_one_that_reads_not_is_never_said() {
        assert!(MemberTransport::FRAMES.contains(&Frame::Certificate));
        let guarded = Plugged::<Member>::guarded(ClientSettings::native());
        assert!(guarded.channel().is_protected());
        assert!(!Plugged::<Member>::default().channel().is_protected());
        let drawn = Kept::drawn();
        let clear = Plugged::<Member>::default().presenting(drawn.as_bytes());
        assert_matches!(clear.expect("nothing to present it in").guard(), None);
        let refused = guarded
            .presenting(drawn.as_bytes())
            .expect_err("no certificate");
        assert!(!refused.message.contains(&drawn), "{refused}");
    }
}
