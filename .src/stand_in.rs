//! A presenter a transport's tests hand an identity to, standing in for a
//! mechanism's module, which a transport and its tests never link
//! (ADR-0068, amendment 2026-12-04): what proves a technology's framing,
//! where a mechanism's own encoding is its module's to test, and the two
//! together the estate's tests'. Never in a production build (ADR-0044).
//!
//! It presents in the one form it is made for, saying the form's name, a
//! space and the secret where the form names one — `StandIn <secret>`,
//! or `Bearer <secret>` in a form a test names so — and the secret as it
//! is held where it names none.

use identity::authenticate::AuthenticateError;
use identity::authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Once, Presenter, Said,
};
use xcore::{Assurance, IdentityClass, Layer, Mechanism};

use crate::presenting::kind_in;

/// The form a stand-in presents in where a test names only its frame, one
/// for each frame.
const FORMS: &[Form] = &[
    Form::new(Frame::Authorization, "StandIn"),
    Form::new(Frame::Sasl, "STAND-IN"),
    Form::new(Frame::Login, ""),
    Form::new(Frame::Key, ""),
    Form::new(Frame::Certificate, ""),
    Form::new(Frame::Ssh, ""),
    Form::new(Frame::Token, ""),
    Form::new(Frame::Plugin, "stand_in"),
];

/// The stand-in's mechanism, which this crate declares for its tests.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "stand-in",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// What a test names a stand-in's form by: a frame, its form in
/// [`FORMS`], or the forms a technology declares, the first of them —
/// `Bearer`, where its far end checks that scheme.
pub trait Formed: Copy {
    /// The form it names.
    fn form(self) -> &'static Form;
}

impl Formed for Frame {
    /// # Panics
    ///
    /// Where the frame has no form in [`FORMS`]: a frame added without one.
    #[expect(
        clippy::expect_used,
        reason = "test support: a frame added without a form fails the test that asks for it"
    )]
    fn form(self) -> &'static Form {
        FORMS
            .iter()
            .find(|form| form.frame == self)
            .expect("a stand-in form for every frame")
    }
}

impl Formed for &'static [Form] {
    /// # Panics
    ///
    /// Where the slice is empty: a technology that declares no form, which
    /// fails the test that asks for one.
    #[expect(
        clippy::expect_used,
        reason = "test support: a technology declaring no form fails the test that asks for one"
    )]
    fn form(self) -> &'static Form {
        self.first().expect("a technology declares a form")
    }
}

/// A presenter in one form.
#[derive(Clone, Copy, Debug)]
pub struct StandIn(&'static Form);

impl StandIn {
    /// A stand-in in the form `formed` names.
    #[must_use]
    pub fn new(formed: impl Formed) -> Self {
        Self(formed.form())
    }

    /// Its one form.
    #[must_use]
    pub const fn form(self) -> Form {
        *self.0
    }
}

impl Presenter for StandIn {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        std::slice::from_ref(self.0)
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != self.form() {
            return Err(identity::authenticate::present::unpresented(
                &self.mechanism(),
                form,
            ));
        }
        let secret = identity.held(kind_in(form.frame), "stand-in")?;
        let said = if form.name.is_empty() {
            secret.to_string()
        } else {
            format!("{} {secret}", form.name)
        };
        Ok(Once::saying(Said::from(said)))
    }
}
