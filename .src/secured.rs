//! The secret an identity presents, by name, read when its technology
//! connects (ADR-0019, amendments 2026-10-29 and 2026-12-03): the one a
//! Location's `secret` names, the one a Party's `send` identity names, or
//! Xmip's own certificate — each value kept outside configuration, in the
//! Xmip Administration Database or, Xmip's own, in the node's certificate
//! files — and handed to a technology inside the identity it presents
//! (`crate::presenting`).
//!
//! **Read at each connection, not at the node's start.** A secret set or
//! replaced reaches the next connection a Location makes, so one is
//! changed without a restart, and a node whose Location names a secret not
//! set yet still starts — so the secret can be set through it — and that
//! Location fails each attempt in words until it is. A read is one point
//! read of Xmip Storage, made only where a technology opens a connection,
//! never per Message on a kept one.

use std::fmt;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use xcore::lock::Locked;

use xcore::{Secret, SecretKind, SecretName, Secrets};

use crate::error::{Result, TransportError};

/// A secret, by name, and where the node reads it.
#[derive(Clone)]
pub struct Secured {
    name: SecretName,
    secrets: Arc<dyn Secrets>,
}

impl Secured {
    /// The secret `name`, read from `secrets` as it is asked for.
    #[must_use]
    pub fn new(name: SecretName, secrets: Arc<dyn Secrets>) -> Self {
        Self { name, secrets }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &SecretName {
        &self.name
    }

    /// The secret as it is set now.
    ///
    /// # Errors
    ///
    /// Retryable where it is not set, saying how to set it, so the Location
    /// asks again at its next connection and takes it once it is: a
    /// permanent refusal stopped every Receive Location whose node started
    /// before its secret was set (2026-11-21, the first real node driven);
    /// retryable too where Xmip Storage did not answer.
    pub fn secret(&self) -> Result<Secret> {
        let read = self
            .secrets
            .secret(&self.name)
            .map_err(|failure| TransportError {
                message: format!(
                    "the secret '{}' could not be read: {}",
                    self.name, failure.message
                ),
                retryable: failure.retryable,
            })?;
        read.ok_or_else(|| {
            TransportError::retryable(format!(
                "the secret '{}' is not set: set it with Set-XmipSecret, or xmip secret --set",
                self.name
            ))
        })
    }

    /// The secret's value as `kind`, as `presenting` presents it.
    ///
    /// # Errors
    ///
    /// What [`Secured::secret`] refuses, and permanent where the secret is
    /// of another kind.
    pub fn as_kind(&self, kind: SecretKind, presenting: &str) -> Result<String> {
        let secret = self.secret()?;
        secret
            .as_kind(kind, presenting)
            .map(str::to_string)
            .map_err(|failure| TransportError::permanent(failure.message))
    }
}

impl fmt::Debug for Secured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secured")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// One `send` identity a test hands [`Kept::party`]: the frame or form its
/// technology carries it in (`crate::stand_in::Formed`), its value and the
/// name of the secret it presents.
#[cfg(any(test, feature = "test-support"))]
pub type Held<'a, F> = (F, &'a str, &'a str);

/// Secrets held in memory, for the tests of what presents one: what a test
/// sets is what is read. Never in a production build (ADR-0044).
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct Kept(std::sync::Mutex<std::collections::BTreeMap<String, (SecretKind, String)>>);

#[cfg(any(test, feature = "test-support"))]
#[expect(
    clippy::expect_used,
    reason = "test support: a name or value a test got wrong fails that test"
)]
impl Kept {
    /// `value` set as the secret `name` of `kind`: held as it is given, and
    /// judged where it is read, as a secret read from Xmip Storage is. A
    /// value not of its kind fails the read in words; a name that is no
    /// secret name is never asked for, so it is never read. Until
    /// 2026-12-09 it judged both here and panicked.
    pub fn set(&self, name: &str, kind: SecretKind, value: &str) {
        let held = (kind, value.to_owned());
        self.0.locked().insert(name.to_owned(), held);
    }

    /// The secret `name`, read from here.
    ///
    /// # Panics
    ///
    /// Where `name` is no secret name.
    pub fn secured(self: &Arc<Self>, name: &str) -> Secured {
        let secrets: Arc<dyn Secrets> = Arc::clone(self) as Arc<dyn Secrets>;
        Secured::new(SecretName::new(name).expect("a secret name"), secrets)
    }

    /// A Location's own secret `name`, read from here, as the identity it
    /// presents (`crate::Presenting::own`).
    ///
    /// # Panics
    ///
    /// Where `name` is no secret name.
    pub fn presenting(self: &Arc<Self>, name: &str) -> crate::Presenting {
        crate::Presenting::own(self.secured(name), Vec::new())
    }

    /// A Location's own secret `name`, read from here, presented by a
    /// stand-in in the form `formed` names, as a technology whose
    /// `Configured::own` names one has it (HTTP's `Basic`).
    ///
    /// # Panics
    ///
    /// Where `name` is no secret name.
    pub fn presenting_in(
        self: &Arc<Self>,
        name: &str,
        formed: impl crate::stand_in::Formed,
    ) -> crate::Presenting {
        crate::Presenting::own(self.secured(name), vec![by(formed)])
    }

    /// The `send` identities of the Party `party`, each the frame or form
    /// its technology carries it in, its value and the name of the secret
    /// it presents, read from here, each presented by a stand-in in that
    /// form (`crate::stand_in`; `crate::Presenting::party`).
    ///
    /// # Panics
    ///
    /// Where `identities` is empty or a name is no secret name.
    pub fn party<F: crate::stand_in::Formed>(
        self: &Arc<Self>,
        party: &str,
        identities: &[Held<'_, F>],
    ) -> crate::Presenting {
        let held = identities
            .iter()
            .map(|(formed, value, name)| {
                crate::Presented::new(*value, self.secured(name), vec![by(*formed)])
            })
            .collect();
        crate::Presenting::party(party, held).expect("an identity")
    }

    /// Xmip's own certificate, the node `node`'s, read from here under
    /// `name`, presented by a stand-in (`crate::Presenting::xmip`).
    ///
    /// # Panics
    ///
    /// Where `name` is no secret name.
    pub fn xmip(self: &Arc<Self>, node: &str, name: &str) -> crate::Presenting {
        crate::Presenting::xmip(node, self.secured(name), by(crate::Frame::Certificate))
    }

    /// A value drawn for a test, never one written down: from the
    /// operating system's random source (`codec::random`), never the clock.
    #[must_use]
    pub fn drawn() -> String {
        format!("drawn-{}", codec::hex::encode(&codec::random::array::<8>()))
    }
}

/// A stand-in in the form `formed` names, and that form.
#[cfg(any(test, feature = "test-support"))]
fn by(formed: impl crate::stand_in::Formed) -> crate::presenting::By {
    let stand_in = crate::stand_in::StandIn::new(formed);
    (Arc::new(stand_in), stand_in.form())
}

/// The names set, never a value.
#[cfg(any(test, feature = "test-support"))]
impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kept = self.0.locked();
        f.debug_struct("Kept")
            .field("names", &kept.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Secrets for Kept {
    /// The secret `name`, judged as it is read: permanent where the value
    /// set is not of its kind.
    fn secret(&self, name: &SecretName) -> std::result::Result<Option<Secret>, xcore::Failure> {
        let held = self.0.locked().get(name.as_str()).cloned();
        held.map(|(kind, value)| Secret::new(name.clone(), kind, value.into_bytes()))
            .transpose()
            .map_err(xcore::Failure::permanent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;
    use crate::presenting::{logged_in, presented};

    #[test]
    fn a_secret_not_set_is_said_and_one_set_is_read_at_the_next_ask() {
        let kept = Arc::new(Kept::default());
        let own = kept.presenting("partner-x");
        let login = Login::new("orders", "");
        let refused =
            logged_in(&login, Some(&own), &crate::Channel::clear(), "ftp").expect_err("not set");
        assert!(refused.retryable, "asked again at the next connection");
        assert!(
            refused.message.contains("'partner-x' is not set"),
            "{refused}"
        );

        let value = Kept::drawn();
        kept.set("partner-x", SecretKind::Password, &value);
        let presented =
            logged_in(&login, Some(&own), &crate::Channel::clear(), "ftp").expect("set now");
        assert_eq!(
            (presented.user.as_str(), presented.password.as_str()),
            ("orders", &*value)
        );
        assert_eq!(
            logged_in(&login, None, &crate::Channel::clear(), "ftp").expect("none named"),
            login
        );

        let wrong = own
            .first()
            .secured()
            .as_kind(SecretKind::Key, "sftp")
            .expect_err("a password");
        assert!(
            wrong
                .message
                .contains("is a password, and sftp presents a key"),
            "{wrong}"
        );
    }

    #[test]
    fn a_value_not_of_its_kind_is_set_and_refused_for_good_where_it_is_read() {
        let kept = Arc::new(Kept::default());
        kept.set("partner-x", SecretKind::Password, "");
        let refused = kept.secured("partner-x").secret().expect_err("empty");
        assert!(!refused.retryable, "{refused}");
        assert!(refused.message.contains("is no password"), "{refused}");
    }

    #[test]
    fn a_named_secret_is_presented_and_none_named_presents_what_was_built() {
        let kept = Arc::new(Kept::default());
        let own = kept.presenting("partner-x.aws");
        let refused = presented(Some(&own), "built", "aws-s3").expect_err("not set");
        assert!(refused.retryable, "{refused}");
        let value = Kept::drawn();
        kept.set("partner-x.aws", SecretKind::Password, &value);
        let presented_now = presented(Some(&own), "built", "aws-s3").expect("set now");
        assert_eq!(presented_now, value);
        assert_eq!(
            presented(None, "built", "aws-s3").expect("none named"),
            "built"
        );
    }
}
