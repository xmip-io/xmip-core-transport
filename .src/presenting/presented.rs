//! One identity a Location presents: the value its mechanism names, the
//! secret it presents, by name, and the presenters it goes out by, each
//! with its form; what it says in a form, its secret read as it is said.

use std::fmt;
use std::sync::Arc;

use authenticate::present::{Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step};
use xcore::{Mechanism, Secret, SecretKind};

use super::kind_in;
use crate::error::{Result, TransportError};
use crate::secured::Secured;

/// A presenter an identity goes out by, and the form it presents it in.
pub type By = (Arc<dyn Presenter>, Form);

/// One identity presented: the value its mechanism names, its secret, and
/// the presenters it goes out by.
#[derive(Clone)]
pub struct Presented {
    /// Each presenter and form it may go out by, its technology's
    /// preferred first; empty for the Location's own secret its technology
    /// reads as it is.
    by: Vec<By>,
    /// What the mechanism names — the user a login is for, a certificate's
    /// subject, a key's user — where a Party's or Xmip's own identity says.
    value: Option<String>,
    secured: Secured,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "a `Channel` is non-exhaustive and grows the channel binding a mechanism asks \
              for: it goes by reference, as authenticate's `Presenter` takes it"
)]
impl Presented {
    /// The identity `value`, presenting the secret `secured` names, going
    /// out by each of `by`.
    #[must_use]
    pub fn new(value: impl Into<String>, secured: Secured, by: Vec<By>) -> Self {
        Self {
            by,
            value: Some(value.into()),
            secured,
        }
    }

    /// The Location's own secret, `secured`, read as it is, or going out by
    /// each of `by` where its technology presents it in forms.
    pub(super) const fn own(secured: Secured, by: Vec<By>) -> Self {
        Self {
            by,
            value: None,
            secured,
        }
    }

    /// The mechanism of the identity, as its presenters take it; `None` for
    /// the Location's own secret.
    #[must_use]
    pub fn mechanism(&self) -> Option<Mechanism> {
        self.by.first().map(|(presenter, _)| presenter.presents())
    }

    /// Every form it may go out in, its technology's preferred first.
    #[must_use]
    pub fn forms(&self) -> Vec<Form> {
        self.by.iter().map(|(_, form)| *form).collect()
    }

    /// Its first form in `frame`, where it goes out in one.
    #[must_use]
    pub fn form_in(&self, frame: Frame) -> Option<Form> {
        self.by
            .iter()
            .map(|(_, form)| *form)
            .find(|form| form.frame == frame)
    }

    /// What its mechanism names, where a Party's or Xmip's own identity
    /// says.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// The secret it presents, by name, and where the node reads it.
    #[must_use]
    pub const fn secured(&self) -> &Secured {
        &self.secured
    }

    /// Whether it presents a secret of `kind`: by its forms, or, the
    /// Location's own secret, any kind but a certificate, which no
    /// technology took a Location's own secret as before clause 3.
    #[must_use]
    pub fn takes(&self, kind: SecretKind) -> bool {
        match self.by.first() {
            Some((_, form)) => kind_in(form.frame) == kind,
            None => kind != SecretKind::Certificate,
        }
    }

    /// The user a login identity is for: its value, or `own`, the user the
    /// Location's address or settings name, for the Location's own secret.
    #[must_use]
    pub fn user<'a>(&'a self, own: &'a str) -> &'a str {
        self.value.as_deref().unwrap_or(own)
    }

    /// The secret's value as `kind`, read now: what a technology reads the
    /// Location's own secret as.
    ///
    /// # Errors
    ///
    /// What [`Secured::as_kind`] refuses.
    pub fn text(&self, kind: SecretKind, technology: &str) -> Result<String> {
        self.secured.as_kind(kind, technology)
    }

    /// One presentation in `form`, one of [`Presented::forms`], on
    /// `channel`, its secret read now: the presenter's exchange, which the
    /// technology steps through its protocol's framing. `own` is the user
    /// the Location's address or settings name, for its own secret.
    ///
    /// # Errors
    ///
    /// Permanent, in words never saying the secret: it does not go out in
    /// `form`, the secret is not set or of another kind, or the presenter
    /// refuses — a clear channel its standard forbids, a value it cannot
    /// carry.
    pub fn exchange(
        &self,
        form: Form,
        own: &str,
        channel: &Channel,
        technology: &str,
    ) -> Result<Box<dyn Exchange>> {
        self.exchange_for(form, self.user(own), channel, technology)
    }

    /// One presentation as [`Presented::exchange`] makes it, for `user`:
    /// the identity's value as its technology's Location reads it, where
    /// that adds what the value leaves out — SMB's domain, its Location's
    /// where a Party's value names none.
    ///
    /// # Errors
    ///
    /// As [`Presented::exchange`].
    pub fn exchange_for(
        &self,
        form: Form,
        user: &str,
        channel: &Channel,
        technology: &str,
    ) -> Result<Box<dyn Exchange>> {
        let presenter = self.presenter(form)?;
        let secret = self.secured.secret()?;
        Self::presenting(presenter, form, &secret, (user, channel, technology))
    }

    /// One presentation on `channel` in its first form that presents a
    /// secret of the kind its secret is now ([`kind_in`]), the secret read
    /// once, and that form: how a technology whose protocol carries more
    /// than one kind — SSH, a key or a password — presents the Location's
    /// own secret, whose kind decides. `own` is as for
    /// [`Presented::exchange`].
    ///
    /// # Errors
    ///
    /// As [`Presented::exchange`]; and permanent, naming the secret and its
    /// kind, where no form of it presents that kind.
    pub fn exchange_held(
        &self,
        own: &str,
        channel: &Channel,
        technology: &str,
    ) -> Result<(Form, Box<dyn Exchange>)> {
        let secret = self.secured.secret()?;
        let Some((presenter, form)) = self
            .by
            .iter()
            .find(|(_, form)| kind_in(form.frame) == secret.kind())
            .or_else(|| self.by.first())
        else {
            return Err(TransportError::permanent(format!(
                "the identity by the secret '{}' goes out in no form",
                self.secured.name()
            )));
        };
        let user = self.user(own);
        Self::presenting(presenter, *form, &secret, (user, channel, technology))
            .map(|exchange| (*form, exchange))
    }

    /// The presenter it goes out by in `form`.
    fn presenter(&self, form: Form) -> Result<&Arc<dyn Presenter>> {
        self.by
            .iter()
            .find(|(_, by)| *by == form)
            .map(|(presenter, _)| presenter)
            .ok_or_else(|| {
                TransportError::permanent(format!(
                    "the identity by the secret '{}' does not go out in {form}",
                    self.secured.name()
                ))
            })
    }

    /// One presentation of `secret`, read already, by `presenter` in
    /// `form`, for `user`, on `channel`, as `technology` presents it.
    fn presenting(
        presenter: &Arc<dyn Presenter>,
        form: Form,
        secret: &Secret,
        (user, channel, technology): (&str, &Channel, &str),
    ) -> Result<Box<dyn Exchange>> {
        secret
            .as_kind(kind_in(form.frame), technology)
            .map_err(|failure| TransportError::permanent(failure.message))?;
        let identity = Identity::new(user, secret);
        Ok(presenter.present(identity, form, channel)?)
    }

    /// What a one-shot `form` says, the presentation's first step: an HTTP
    /// `Authorization` value, a key, a login's password, a client certificate.
    ///
    /// # Errors
    ///
    /// As [`Presented::exchange`], or where the presentation says nothing.
    pub fn said(&self, form: Form, own: &str, channel: &Channel, technology: &str) -> Result<Said> {
        self.first_said(form, self.exchange(form, own, channel, technology)?)
    }

    /// What the one-shot presentation `exchange` in `form` says first.
    fn first_said(&self, form: Form, mut exchange: Box<dyn Exchange>) -> Result<Said> {
        match exchange.step(&[])? {
            Step::Send(said) => Ok(said),
            Step::Done => Err(TransportError::permanent(format!(
                "the identity by the secret '{}' says nothing in {form}",
                self.secured.name()
            ))),
        }
    }

    /// What a one-shot `form` says, as text: a header's value, a login's
    /// password.
    ///
    /// # Errors
    ///
    /// As [`Presented::said`], and permanent where it says no UTF-8.
    pub fn said_text(
        &self,
        form: Form,
        own: &str,
        channel: &Channel,
        technology: &str,
    ) -> Result<String> {
        let exchange = self.exchange(form, own, channel, technology)?;
        self.said_text_by(form, exchange, technology)
    }

    /// What the one-shot presentation `exchange` in `form` says, as text: a
    /// login's password, where [`Presented::exchange_held`] chose a login.
    ///
    /// # Errors
    ///
    /// Permanent where it says nothing, or no UTF-8.
    #[expect(
        clippy::map_err_ignore,
        reason = "the presenter's error says only that the bytes are no text; this one names \
                  the identity, the form and the technology"
    )]
    pub fn said_text_by(
        &self,
        form: Form,
        exchange: Box<dyn Exchange>,
        technology: &str,
    ) -> Result<String> {
        let said = self.first_said(form, exchange)?;
        said.text().map(str::to_owned).map_err(|_| {
            TransportError::permanent(format!(
                "the identity by the secret '{}' says no UTF-8 in {form}, which {technology} \
                 carries as text",
                self.secured.name()
            ))
        })
    }
}

impl fmt::Debug for Presented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mechanism = self.mechanism();
        f.debug_struct("Presented")
            .field("mechanism", &mechanism.as_ref().map(Mechanism::name))
            .field("forms", &self.forms())
            .field("value", &self.value)
            .field("secret", self.secured.name())
            .finish_non_exhaustive()
    }
}
