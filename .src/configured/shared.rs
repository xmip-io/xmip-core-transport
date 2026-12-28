//! The settings several technologies declare alike, each written here once:
//! how long a far end is waited on, TLS and the name it is proved under,
//! persistence, and leaving a file in place.

use std::time::Duration;

#[cfg(feature = "tls")]
use xcore::settings::Read;
use xcore::settings::{Applies, Fixed, Kind, Presence, Setting};

/// The setting a Location bounds its technology's waits on a far end by.
pub const TIMEOUT: &str = "timeout";

/// The [`TIMEOUT`] setting as a technology declares it among its
/// [`Configured::SETTINGS`]: a duration, read on `applies`, meaning what
/// `meaning` says in the technology's words. A Location that leaves it out
/// waits `default` where there is one, and otherwise as the technology
/// waits when given none, which its `meaning` says.
#[must_use]
pub const fn timeout(
    applies: Applies,
    default: Option<Duration>,
    meaning: &'static str,
) -> Setting {
    Setting {
        name: TIMEOUT,
        kind: Kind::Duration,
        presence: match default {
            Some(default) => Presence::Default(Fixed::Duration(default)),
            None => Presence::Optional,
        },
        meaning,
        applies,
    }
}

/// The setting that names what the certificate of a server a technology
/// reaches in TLS is checked for, where it is not the address's host: one
/// for every technology that checks one (the SQL ones and IBM MQ), placed
/// here 2026-12-04 from `sql`, where IBM MQ read it until then.
pub const TLS_NAME: Setting = Setting {
    name: "tls_name",
    kind: Kind::Text,
    presence: Presence::Optional,
    meaning: "The name the server's certificate is checked for; the address's host when left \
              out.",
    applies: Applies::Both,
};

/// The setting that asks for Xmip's TLS on the connection a technology
/// makes, where the technology has nothing of its own to say of it.
pub const TLS: Setting = Setting {
    name: "tls",
    kind: Kind::Boolean,
    presence: Presence::Default(Fixed::Boolean(false)),
    meaning: "Connect in TLS, Xmip's own: the server's certificate checked against the system's \
              trust store before a user or a password is said. In the clear when left out.",
    applies: Applies::Both,
};

/// The setting that says whether a broker keeps what a Send Location sends
/// through its restart: one name and one sense for every broker technology,
/// each asking in its protocol's own word ([`persistent`]).
pub const PERSISTENT: Setting = Setting {
    name: "persistent",
    kind: Kind::Boolean,
    presence: Presence::Default(Fixed::Boolean(true)),
    meaning: "Ask the broker to keep each Message on storage, so a delivered one survives the \
              broker's restart. False sends faster, and a restart loses what no consumer took.",
    applies: Applies::Send,
};

/// The setting that leaves what a Receive Location accepts where it lies:
/// one name and one sense for every technology that can.
pub const LEAVE_IN_PLACE: Setting = Setting {
    name: "leave_in_place",
    kind: Kind::Boolean,
    presence: Presence::Default(Fixed::Boolean(false)),
    meaning: "Leave what was accepted where it lies, and receive it again only once it is changed: \
              Xmip Storage remembers it, for every node and across a restart. Removed once its \
              receive cycle accepted it when left out. What was refused is left either way.",
    applies: Applies::Receive,
};

/// What [`TLS`] and [`TLS_NAME`] ask of a client: the server's certificate
/// checked against the operating system's trust store, for the name given or
/// the address's host; `None` where [`TLS`] is off. One reading for every
/// technology that makes its connection.
#[cfg(feature = "tls")]
#[must_use]
pub fn client_tls(settings: &Read) -> Option<tls::ClientSettings> {
    (settings.optional_boolean(TLS.name) == Some(true)).then(|| {
        let native = tls::ClientSettings::native();
        match settings.optional_text(TLS_NAME.name) {
            Some(name) => native.named(name),
            None => native,
        }
    })
}
