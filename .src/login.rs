//! Who a transport logs in as: a user and a password.
//!
//! Eight technologies and MQTT each declared this pair as a type of their
//! own until 2026-09-27. What a protocol adds to it — AMQP's virtual host,
//! MQTT's client identifier — stays the protocol's, beside it.

use std::fmt;

use identity::authenticate::zeroed::Zeroizing;

/// A user and the password it logs in with. The password is never
/// printed, `{:?}` showing the user alone, and is wiped from memory as the
/// login is dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    /// Empty where the account has none.
    pub password: Zeroizing<String>,
}

impl Login {
    /// `user` with `password`.
    #[must_use]
    pub fn new(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            password: Zeroizing::new(password.into()),
        }
    }
}

/// The room [`login_line`] has: a line that outgrew its buffer would leave the
/// smaller one behind as it stood.
const LINE: usize = 1024;

/// What a line that logs in is written in: room for it from the start, and
/// wiped as it is dropped. A client that keeps its buffer between lines takes
/// a new one once the login has gone out, for `clear` leaves the bytes.
#[must_use]
pub fn login_line() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(LINE))
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_is_printed_without_its_password() {
        let login = Login::new("orders", "s3cret");
        let printed = format!("{login:?}");
        assert!(
            printed.contains("orders") && !printed.contains("s3cret"),
            "{printed}"
        );
    }
}
