//! The identity a Location presents to the far side it connects to
//! (ADR-0019 clause 3, amendments 2026-12-03 and 2026-12-04): whose it is —
//! the Location's own secret, a Party's `send` identities, or Xmip's own
//! certificate — and each identity it holds that the technology presents:
//! the value its mechanism names, the secret it presents, by name, read
//! through [`Secured`] as the technology connects and never kept past that
//! connection, and the presenters it goes out by, each with its form.
//!
//! Outward, Xmip only presents an identity, and the far side does its own
//! checking (the owner, 2026-12-04: *outwards we just have to present an
//! identity. It is no joke.*). What a mechanism says is its module's
//! (`authenticate::present::Presenter`), handed in by the build; a
//! technology keeps its framing alone and asks the presenter for what goes
//! inside it ([`Presented::said`], [`Presented::exchange`]), choosing among
//! its forms by its protocol's rule where the far side names one
//! ([`Presented::forms`], [`Presenting::offered`]), or by the kind of the
//! secret it holds where its protocol carries more than one
//! ([`Presented::exchange_held`]).
//!
//! The runtime resolves it once for each Send Location as its node starts,
//! the first holder named on the Location, its Send Port, its Send Port
//! Group, then the Xmip Sending Process, Xmip's own, and hands the
//! technology every `send` identity of that holder whose mechanism's
//! presenter presents in one of its [`crate::Configured::FRAMES`], in the
//! order the holder declares them, through
//! [`crate::Configured::presenting`]. A technology may present more than
//! one at once — a client certificate in TLS and a password in a login
//! beside it — each with its own secret ([`Presenting::framed`],
//! [`Presenting::certificate`], [`Presenting::password`]). The login a
//! password presents is read the one way, here ([`logged_in`],
//! [`presented`]), with the user it is for ([`Presented::user`]). A
//! Location that names nothing, where nothing above it names anything
//! either, is handed nothing, and its technology presents what it did
//! before: the user its own settings name.

use std::fmt;

use authenticate::present::{Channel, Form, Frame, Presenters};
use xcore::SecretKind;

use crate::error::{Result, TransportError};
use crate::login::Login;
use crate::secured::Secured;

mod presented;

pub use presented::{By, Presented};

/// The channel a connection to `server`, `host` or `host:port`, is, as an
/// identity presented on it is told: `protected` where TLS guards it, and to
/// this machine where `server` names it ([`net::authority::names_loopback`]).
/// Every technology presenting on a connection it makes asks here, so one
/// rule says where a secret may be said in the clear
/// ([`Channel::keeps_a_secret`]).
#[must_use]
pub fn channel_to(server: &str, protected: bool) -> Channel {
    let host = net::authority::host_of(server);
    Channel::protected_if(protected).to_this_machine_if(net::authority::names_loopback(host))
}

/// Whose the identities a Location presents are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whose {
    /// The Location's own: the secret its `secret` names, presented for the
    /// user its address or settings name, as before clause 3 was built.
    Location,
    /// The Party of this name, by its `send` identities (ADR-0019 clause 4).
    Party(String),
    /// Xmip's own: the node's certificate, which authenticates a client as
    /// well as a server (ADR-0034, the `node` purpose).
    Xmip,
}

impl fmt::Display for Whose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Location => f.write_str("the Location's own secret"),
            Self::Party(name) => write!(f, "the Party '{name}'"),
            Self::Xmip => f.write_str("Xmip's own certificate"),
        }
    }
}

/// The kind of secret an identity presented in `frame` holds: a key for
/// SSH, a certificate with its key for a TLS client certificate, and a
/// password — one text the far end checks, or a presenter proves with —
/// for every other. Said once.
#[must_use]
pub const fn kind_in(frame: Frame) -> SecretKind {
    match frame {
        Frame::Ssh => SecretKind::Key,
        Frame::Certificate => SecretKind::Certificate,
        _ => SecretKind::Password,
    }
}

/// The identities a Location presents, and whose they are, as its
/// technology is handed them: never empty.
#[derive(Clone, Debug)]
pub struct Presenting {
    whose: Whose,
    identities: Vec<Presented>,
}

impl Presenting {
    /// The secret the Location's own `secret` names, presented for the user
    /// its address or settings name: read as it is, where `by` is empty, or
    /// by each of `by`, where its technology presents it in forms
    /// ([`crate::Configured::own`]).
    #[must_use]
    pub fn own(secured: Secured, by: Vec<By>) -> Self {
        Self {
            whose: Whose::Location,
            identities: vec![Presented::own(secured, by)],
        }
    }

    /// The Location's own secret going out in `forms`, by the presenter
    /// of each `presenters` links — the forms its technology, as its
    /// settings built it, names ([`crate::Configured::own`]); itself where
    /// it is no Location's own secret, or `forms` is empty.
    ///
    /// # Errors
    ///
    /// Permanent, as the node starts, where no linked presenter presents in
    /// any of `forms`: the secret would go out in none.
    pub fn own_in(self, forms: &[Form], presenters: &Presenters) -> Result<Self> {
        if self.whose != Whose::Location || forms.is_empty() {
            return Ok(self);
        }
        let by: Vec<By> = forms
            .iter()
            .filter_map(|form| {
                presenters
                    .in_form(*form)
                    .map(|presenter| (presenter, *form))
            })
            .collect();
        if by.is_empty() {
            let named: Vec<String> = forms.iter().map(ToString::to_string).collect();
            return Err(TransportError::permanent(format!(
                "the secret '{}' goes out in {}, and this build links no presenter of it",
                self.first().secured().name(),
                named.join(" or ")
            )));
        }
        let secured = self.first().secured().clone();
        Ok(Self::own(secured, by))
    }

    /// The `send` identities `identities` of the Party `party`, each going
    /// out in one of the technology's frames, in the order the Party
    /// declares them; `None` where there are none.
    #[must_use]
    pub fn party(party: impl Into<String>, identities: Vec<Presented>) -> Option<Self> {
        (!identities.is_empty()).then(|| Self {
            whose: Whose::Party(party.into()),
            identities,
        })
    }

    /// Xmip's own certificate, the node `node`'s, read through `secured` as
    /// each connection is made, going out by `by`: the presenter of a TLS
    /// client certificate.
    #[must_use]
    pub fn xmip(node: impl Into<String>, secured: Secured, by: By) -> Self {
        Self {
            whose: Whose::Xmip,
            identities: vec![Presented::new(node, secured, vec![by])],
        }
    }

    /// Whose they are.
    #[must_use]
    pub const fn whose(&self) -> &Whose {
        &self.whose
    }

    /// Every identity it presents, in its holder's order.
    #[must_use]
    pub fn identities(&self) -> &[Presented] {
        &self.identities
    }

    /// The first: what a technology that presents one identity presents.
    #[must_use]
    #[expect(
        clippy::indexing_slicing,
        reason = "never empty: `own` and `xmip` hold one identity, `party` refuses none, and \
                  nothing removes one"
    )]
    pub fn first(&self) -> &Presented {
        &self.identities[0]
    }

    /// The first identity going out in `frame`, and its form there.
    #[must_use]
    pub fn framed(&self, frame: Frame) -> Option<(&Presented, Form)> {
        self.identities
            .iter()
            .find_map(|held| held.form_in(frame).map(|form| (held, form)))
    }

    /// The first identity and form in `frame` whose name the far side
    /// offers among `names` — a SASL mechanism a server lists, the plugin a
    /// MySQL server names — in the holder's order, then each identity's.
    #[must_use]
    pub fn offered(&self, frame: Frame, names: &[&str]) -> Option<(&Presented, Form)> {
        self.identities.iter().find_map(|held| {
            held.forms()
                .into_iter()
                .find(|form| form.frame == frame && names.contains(&form.name))
                .map(|form| (held, form))
        })
    }

    /// The first identity presenting a secret of `kind` ([`Presented::takes`]).
    #[must_use]
    pub fn of_kind(&self, kind: SecretKind) -> Option<&Presented> {
        self.identities.iter().find(|held| held.takes(kind))
    }

    /// The identity a login's password is: the first presenting a
    /// password, the Location's own secret among them.
    #[must_use]
    pub fn password(&self) -> Option<&Presented> {
        self.of_kind(SecretKind::Password)
    }

    /// The client certificate a TLS handshake presents, where one is held:
    /// a Party's or Xmip's own, never the Location's own secret.
    #[must_use]
    pub fn certificate(&self) -> Option<&Presented> {
        self.framed(Frame::Certificate).map(|(held, _)| held)
    }
}

/// The password `presenting` presents, read now, where the Location is
/// handed an identity presenting one; `kept`, what the technology was
/// built with, where it is not: the one way a technology presents a secret
/// that is one text — a password, an access key's secret, a shared key, a
/// bearer token (ADR-0015, amendment 2026-11-25). Each is kept as a
/// `password`: UTF-8 the far end checks.
///
/// # Errors
///
/// What [`Secured::as_kind`] refuses for a password.
pub fn presented(presenting: Option<&Presenting>, kept: &str, technology: &str) -> Result<String> {
    presenting.and_then(Presenting::password).map_or_else(
        || Ok(kept.to_string()),
        |presented| presented.text(SecretKind::Password, technology),
    )
}

/// `login` as `presenting` presents it on `channel`, read now: the user its
/// password identity is for ([`Presented::user`]) and what its presenter
/// says in a login, or, the Location's own secret, its password as held;
/// `login` as it is where the Location is handed none presenting a
/// password. The one way a technology that logs in with a user and a
/// password presents its secret.
///
/// # Errors
///
/// What [`Secured::as_kind`] refuses for a password, what the presenter
/// refuses ([`Presented::said`]), and permanent where it says no UTF-8.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "a `Channel` grows the channel binding a mechanism asks for: by reference, as \
              `Presented::said` takes it"
)]
pub fn logged_in(
    login: &Login,
    presenting: Option<&Presenting>,
    channel: &Channel,
    technology: &str,
) -> Result<Login> {
    let Some(presented) = presenting.and_then(Presenting::password) else {
        return Ok(login.clone());
    };
    let password = match presented.form_in(Frame::Login) {
        Some(form) => presented.said_text(form, &login.user, channel, technology)?,
        None => presented.text(SecretKind::Password, technology)?,
    };
    Ok(Login::new(presented.user(&login.user), password))
}

/// What the identity `presenting` holds in `frame` says on `channel`, as
/// text, read now — an HTTP `Authorization` value, a key — where one goes
/// out in it, the Location's own secret among them where its technology
/// presents it in a form ([`crate::Configured::own`]); `None` where nothing
/// is handed, or the Location's own secret, read as it is held, which the
/// technology reads itself ([`presented`]). `own` is the user the
/// Location's address or settings name.
///
/// # Errors
///
/// As [`Presented::said_text`]; and permanent where a Party's or Xmip's
/// own identity goes out in no form of `frame`: never sent as nothing.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "a `Channel` grows the channel binding a mechanism asks for: by reference, as \
              `Presented::said` takes it"
)]
pub fn said_in(
    presenting: Option<&Presenting>,
    frame: Frame,
    own: &str,
    channel: &Channel,
    technology: &str,
) -> Result<Option<String>> {
    let Some(presenting) = presenting else {
        return Ok(None);
    };
    match presenting.framed(frame) {
        Some((held, form)) => held.said_text(form, own, channel, technology).map(Some),
        None if presenting.first().forms().is_empty() => Ok(None),
        None => Err(TransportError::permanent(format!(
            "{} goes out in no form of {frame}, which {technology} carries",
            presenting.whose()
        ))),
    }
}

/// The name the password `presenting` presents goes out beside — the user
/// a login is for, an access key's ID, a shared access policy — as the
/// technology is handed it: its identity's value, a Party's or Xmip's own,
/// else `own`, what the Location's `setting` names for its own secret.
/// `own` as it is where nothing presenting a password is handed.
///
/// # Errors
///
/// Permanent, as the node starts, where the Location's own secret is handed
/// and `own` is empty ([`without_holder`]), `as_what` saying what it would
/// go out as: nobody's.
pub fn holder_of(
    presenting: &Presenting,
    own: &str,
    as_what: &str,
    setting: &str,
) -> Result<String> {
    let Some(presented) = presenting.password() else {
        return Ok(own.to_string());
    };
    match presented.value() {
        Some(value) => Ok(value.to_string()),
        None if own.is_empty() => Err(without_holder(presented, as_what, setting)),
        None => Ok(own.to_string()),
    }
}

/// The login a technology that logs in with a user and a password keeps,
/// handed `presenting`: `login`, the user its `setting` names, where it
/// names one; one for the user a Party's identity names where it does not
/// ([`Presented::user`] fills it in as each connection is made).
///
/// # Errors
///
/// Permanent, as the node starts, where the Location's own secret is handed
/// and no user is named ([`without_user`]).
pub fn login_for(
    login: Option<Login>,
    presenting: &Presenting,
    setting: &str,
) -> Result<Option<Login>> {
    let named = login.as_ref().map_or_default(|login| login.user.as_str());
    let user = holder_of(presenting, named, "the password of the user", setting)?;
    Ok(match login {
        Some(login) => Some(login),
        None if user.is_empty() => None,
        None => Some(Login::new("", "")),
    })
}

/// The refusal of `presented`, handed to a Location whose `setting` names
/// no one to present it for — a user, an access key ID, a shared access
/// policy — and whose identity names none either, `as_what` saying what it
/// goes out as: the one way a technology that presents a secret beside
/// whose it is refuses a secret with none, as the node starts, since it
/// would go out as nobody's.
#[must_use]
pub fn without_holder(presented: &Presented, as_what: &str, setting: &str) -> TransportError {
    TransportError::permanent(format!(
        "the secret '{}' is presented as {as_what} the \"{setting}\" setting names, and none \
         is named",
        presented.secured().name()
    ))
}

/// [`without_holder`] for a password beside the user `setting` names.
#[must_use]
pub fn without_user(presented: &Presented, setting: &str) -> TransportError {
    without_holder(presented, "the password of the user", setting)
}

#[cfg(test)]
mod tests;
