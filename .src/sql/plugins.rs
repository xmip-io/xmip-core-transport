//! The MySQL family's login through the capability's seams (the `mariadb`
//! feature): the plugins a client logs in with are the identity's presenters
//! in [`Frame::Plugin`], and the plugins a far end checks a login by are an
//! [`Admit`] handed in, its claims passed through the inward chain every
//! arrival passes. Written once for every technology over
//! `xmip-core-library-mariadb`, which knows neither seam (a library depends
//! on libraries alone), and no technology reaches a mechanism's module
//! (ADR-0068, amendment 2026-12-04).
//!
//! The protocol's exchange is the library's — the plugin the greeting names,
//! a switch, the packets a plugin asks for after the first answer — and each
//! answer the presenter's: a plugin form is named by the plugin's own name,
//! so the one the server names is the form the identity goes out in. The
//! channel a presenter is told is the connection's as the library sees it:
//! protected once TLS guards it.
//!
//! A Location presenting nothing logs in with no secret, the empty answer
//! an account without a password takes ([`mariadb::NoSecret`]); a password
//! given and presented in no plugin is refused, since only a mechanism's
//! module says one. A far end handed nothing to check a login by refuses
//! every login.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use identity::authenticate::admit::{Admit, Admitting, Answer, Opening};
use mariadb::{Answering, Authentication, Checked, Checking, Logon, NoSecret, Verification};

use crate::error::{Result, TransportError};
use crate::login::Login;
use crate::presenting::{Presented, Presenting};
use crate::{Channel, Exchange, Form, Frame, Step};

/// `mysql_native_password`'s form: the plugin every `MariaDB` server
/// speaks, named as the protocol names it.
pub const NATIVE_PASSWORD: Form = Form::new(Frame::Plugin, mariadb::DEFAULT_PLUGIN);
/// `caching_sha2_password`'s form: MySQL's plugin since 8.0, named as the
/// protocol names it.
pub const CACHING_SHA2_PASSWORD: Form = Form::new(Frame::Plugin, "caching_sha2_password");

/// A client of the MySQL family on `server`, logged in to `database` as
/// `presenting`'s plugin forms say for its user, else `login`'s; with no
/// secret where it presents in none. TLS before the login where `guard` is
/// given.
///
/// # Errors
///
/// Permanent where `login` carries a password `presenting` presents in no
/// plugin; and where the server could not be reached or refused the login.
pub fn connect(
    server: &str,
    database: &str,
    login: &Login,
    presenting: Option<&Presenting>,
    guard: Option<&tls::ClientSettings>,
    timeout: Option<Duration>,
    technology: &'static str,
) -> Result<mariadb::Client> {
    let plugins =
        presenting.and_then(|presenting| Plugins::of(presenting, &login.user, technology));
    if plugins.is_none() && !login.password.is_empty() {
        return Err(TransportError::permanent(format!(
            "a {technology} login's password is said by a plugin's presenter, and this \
             Location's identity is presented in none"
        )));
    }
    let authentication: &dyn Authentication = match &plugins {
        Some(plugins) => plugins,
        None => &NoSecret,
    };
    let logging_on = Logon {
        user: plugins.as_ref().map_or(login.user.as_str(), Plugins::user),
        database,
        authentication,
        guard,
    };
    Ok(mariadb::Client::connect(server, &logging_on, timeout)?)
}

/// What a far end of the MySQL family checks a login by: `admit`'s
/// mechanisms.
///
/// # Errors
///
/// Permanent, in words, where nothing is handed in.
pub fn admitted(admit: Option<&Arc<dyn Admit>>) -> Result<Admitted> {
    admit
        .map(|admit| Admitted(Arc::clone(admit)))
        .ok_or_else(|| {
            TransportError::permanent("this far end is handed nothing to check a login by")
        })
}

/// The plugins a client logs in with: the plugin forms of the first
/// identity a Location presents in any, each answered by its presenter.
#[derive(Debug)]
pub struct Plugins<'a> {
    presented: &'a Presented,
    forms: Vec<Form>,
    own: &'a str,
    technology: &'static str,
}

impl<'a> Plugins<'a> {
    /// The plugin forms of the first identity `presenting` holds in any,
    /// presented for `own` where the identity names no user — the user the
    /// Location's settings name — by `technology`; `None` where it holds
    /// none.
    #[must_use]
    pub fn of(presenting: &'a Presenting, own: &'a str, technology: &'static str) -> Option<Self> {
        let (presented, _) = presenting.framed(Frame::Plugin)?;
        let forms = presented
            .forms()
            .into_iter()
            .filter(|form| form.frame == Frame::Plugin)
            .collect();
        Some(Self {
            presented,
            forms,
            own,
            technology,
        })
    }

    /// The user the login is for: the identity's, else `own`.
    #[must_use]
    pub fn user(&self) -> &str {
        self.presented.user(self.own)
    }
}

impl Authentication for Plugins<'_> {
    fn plugins(&self) -> Vec<&str> {
        self.forms.iter().map(|form| form.name).collect()
    }

    fn begin(&self, plugin: &str, guarded: bool) -> Option<mariadb::Result<Box<dyn Answering>>> {
        let form = *self.forms.iter().find(|form| form.name == plugin)?;
        let begun = self
            .presented
            .exchange(
                form,
                self.own,
                &Channel::protected_if(guarded),
                self.technology,
            )
            .map(|exchange| Box::new(Stepping(exchange)) as Box<dyn Answering>)
            .map_err(|failure| net::NetError::new(failure.message));
        Some(begun)
    }
}

/// One plugin's presentation, a step for each thing the server says.
struct Stepping(Box<dyn Exchange>);

impl Answering for Stepping {
    fn answer(&mut self, said: &[u8]) -> mariadb::Result<Option<Vec<u8>>> {
        match self.0.step(said) {
            Ok(Step::Send(answer)) => Ok(Some(answer.bytes().to_vec())),
            Ok(Step::Done) => Ok(None),
            Err(failure) => Err(net::NetError::new(failure.message)),
        }
    }
}

/// The plugins a far end checks a login by: the mechanisms `admit` offers,
/// each opened with the user the handshake response named, the nonce the
/// greeting or a switch issued and the channel TLS guards or not.
#[derive(Clone)]
pub struct Admitted(pub Arc<dyn Admit>);

impl fmt::Debug for Admitted {
    /// The mechanisms it checks by: an `Admit` shows nothing else.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Admitted")
            .field(&self.0.mechanisms())
            .finish()
    }
}

impl Verification for Admitted {
    fn plugins(&self) -> Vec<String> {
        self.0.mechanisms()
    }

    fn begin(
        &self,
        plugin: &str,
        user: &str,
        nonce: &[u8],
        guarded: bool,
    ) -> Option<Box<dyn Checking>> {
        let opening = Opening::on(Channel::protected_if(guarded))
            .for_user(user)
            .with_nonce(nonce);
        let admitting = self.0.exchange(plugin, &opening)?;
        Some(Box::new(Checks(admitting)))
    }
}

/// One login's exchange at the far end, each answer the library's verdict.
struct Checks(Box<dyn Admitting>);

impl Checking for Checks {
    fn check(&mut self, said: &[u8]) -> Checked {
        match self.0.step(said) {
            Answer::Challenge(asked) => Checked::More(asked),
            Answer::Admitted { user, last } => Checked::Admitted { user, last },
            Answer::Refused(why) => Checked::Refused(why),
            _ => Checked::Refused("an answer this far end does not know".to_string()),
        }
    }
}

/// A far end's check a transport's tests hand in, standing in for the
/// mechanisms' inward sides as `crate::stand_in::StandIn` stands in for
/// their presenters: it admits one user, by the stand-in's plugin
/// (`stand_in`, answered `stand_in <secret>`), or, where its secret is
/// empty, by the protocol's default plugin's empty answer — an account
/// without a password. Never in a production build (ADR-0044).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct StandInAdmit {
    user: String,
    secret: String,
}

#[cfg(any(test, feature = "test-support"))]
impl fmt::Debug for StandInAdmit {
    /// The user it admits, never its secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StandInAdmit")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl StandInAdmit {
    /// Admitting `user` by `secret`, empty for an account without one.
    #[must_use]
    pub fn of(user: impl Into<String>, secret: impl Into<String>) -> Arc<dyn Admit> {
        Arc::new(Self {
            user: user.into(),
            secret: secret.into(),
        })
    }

    /// The plugin it is offered in.
    fn plugin(&self) -> &'static str {
        if self.secret.is_empty() {
            NATIVE_PASSWORD.name
        } else {
            crate::stand_in::StandIn::new(Frame::Plugin).form().name
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Admit for StandInAdmit {
    fn mechanisms(&self) -> Vec<String> {
        vec![self.plugin().to_string()]
    }

    fn exchange(&self, mechanism: &str, opening: &Opening<'_>) -> Option<Box<dyn Admitting>> {
        if mechanism != self.plugin() {
            return None;
        }
        let expected = if self.secret.is_empty() {
            Vec::new()
        } else {
            format!("{mechanism} {}", self.secret).into_bytes()
        };
        let right = opening.user == Some(self.user.as_str());
        Some(Box::new(StandingIn {
            user: right.then(|| self.user.clone()),
            expected,
        }))
    }
}

/// One login at a stand-in far end: the user, where the handshake named
/// the one admitted, and the answer that admits it.
#[cfg(any(test, feature = "test-support"))]
struct StandingIn {
    user: Option<String>,
    expected: Vec<u8>,
}

#[cfg(any(test, feature = "test-support"))]
impl Admitting for StandingIn {
    fn step(&mut self, response: &[u8]) -> Answer {
        match self.user.take() {
            Some(user) if response == self.expected => Answer::Admitted {
                user,
                last: Vec::new(),
            },
            _ => Answer::Refused("the stand-in refuses this login".to_string()),
        }
    }
}
