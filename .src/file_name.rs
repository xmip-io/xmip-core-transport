//! The name a send writes a Message under, for every technology that names
//! what it writes — a folder's file, an FTP, SFTP, SMB or NFS server's, a
//! `WebDAV` member, an object in an S3, Google Cloud Storage or Azure Blob
//! store — written once (ADR-0024, amendments 2026-10-20, 2026-10-21 and
//! 2026-12-02): the name the Message was received under, which its context
//! keeps (`context::property::FILE_NAME`); where it carries none, the
//! Location's pattern ([`PATTERN`]), [`MESSAGE`] in it the Message's
//! identifier, or the identifier itself where it has no pattern; or the
//! name a test or a tool gave, where it sent bytes it holds. A Location
//! names by its [`Naming`], which also places the name in the folder or
//! under the prefix a send's target names, or the Location's own
//! ([`Naming::placed`]).

pub use context::property::FILE_NAME;
use xcore::settings::{Applies, Kind, Presence, Read, Setting};

use crate::error::{Result, TransportError};
use crate::one_line::ends_a_line;
use crate::outgoing::Outgoing;

/// What a Location's name pattern writes the Message's identifier as.
pub const MESSAGE: &str = "{message}";

/// The setting a Send Location gives its pattern in, as every technology
/// that names what it writes declares it among its settings: its one
/// declaration.
pub const PATTERN: Setting = Setting {
    name: "name",
    kind: Kind::Text,
    presence: Presence::Optional,
    meaning: "The file name a Message carrying no file.name is written under, {message} in \
              it the Message's identifier; the identifier alone when left out.",
    applies: Applies::Send,
};

/// How a Send Location names what it writes: by the pattern its
/// [`PATTERN`] setting gives, where it gives one.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Naming {
    pattern: Option<String>,
}

impl Naming {
    /// Named by `pattern`, [`MESSAGE`] in it the Message's identifier.
    #[must_use]
    pub fn by(pattern: impl Into<String>) -> Self {
        Self {
            pattern: Some(pattern.into()),
        }
    }

    /// As a Location's settings, read through its technology's declaration,
    /// say: by its [`PATTERN`] where it gives one.
    #[must_use]
    pub fn read(settings: &Read) -> Self {
        Self {
            pattern: settings.optional_text(PATTERN.name).map(str::to_string),
        }
    }

    /// The pattern, where the Location gives one.
    #[must_use]
    pub fn pattern(&self) -> Option<&str> {
        self.pattern.as_deref()
    }

    /// The one file `outgoing` is written as in `place`: [`file_name`] by
    /// this pattern.
    ///
    /// # Errors
    ///
    /// As [`file_name`].
    pub fn file_name(&self, outgoing: &Outgoing<'_>, given: &str, place: &str) -> Result<String> {
        file_name(outgoing, self.pattern(), given, place)
    }

    /// What `outgoing` is written as in `place` — a bucket, a share, an
    /// export, a collection — where `path` is what the send's target names
    /// there: a folder and a name, `in/order-7.edi`; a name alone; or
    /// nothing, the empty target a Send Location names
    /// (`crate::destination::OWN`). The folder is `path`'s, its closing `/`
    /// kept, or `own`, the Location's own folder or prefix, where `path`
    /// names none; the name is [`Naming::file_name`]'s, `path`'s last
    /// segment the name a sender of held bytes gave. Joined as they are:
    /// `in/` and `order-7.edi` are `in/order-7.edi`, which the technology
    /// writes in its far end's terms.
    ///
    /// # Errors
    ///
    /// As [`file_name`]: held bytes sent to the empty target, or to a
    /// folder, name nothing, and are refused.
    pub fn placed(
        &self,
        outgoing: &Outgoing<'_>,
        path: &str,
        own: &str,
        place: &str,
    ) -> Result<String> {
        let (folder, given) = path
            .rfind('/')
            .and_then(|at| path.split_at_checked(at.checked_add(1)?))
            .unwrap_or((own, path));
        // The name is the String returned: the folder goes before it, so
        // nothing is built twice.
        let mut placed = self.file_name(outgoing, given, place)?;
        placed.insert_str(0, folder);
        Ok(placed)
    }
}

/// The one file `outgoing` is written as in `place`, its directory, as the
/// module says: `pattern` the Location's, `given` the name a sender of held
/// bytes named.
///
/// # Errors
///
/// A Message carrying neither a file name nor an identifier, or a name
/// that is not one file's — empty, a path, `.` or `..`, one with a line end
/// or a NUL in it ([`ends_a_line`]), or one Windows writes elsewhere
/// ([`elsewhere_on_windows`]) — permanently: asking again names it no
/// differently.
pub fn file_name(
    outgoing: &Outgoing<'_>,
    pattern: Option<&str>,
    given: &str,
    place: &str,
) -> Result<String> {
    let name = match outgoing.context() {
        Some(context) => context
            .get(FILE_NAME)
            .and_then(xcore::ScalarValue::text)
            .map(std::borrow::Cow::into_owned)
            .or_else(|| {
                outgoing
                    .message()
                    .map(|message| patterned(pattern, message))
            })
            .ok_or_else(|| {
                TransportError::permanent(format!(
                    "the Message carries no {FILE_NAME} and no identifier to name its file \
                     by in '{place}'"
                ))
            })?,
        None => given.to_string(),
    };
    let plain = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':'])
        && std::path::Path::new(&name)
            .file_name()
            .is_some_and(|file| file == name.as_str());
    if !plain {
        return Err(TransportError::permanent(format!(
            "'{name}' names no file of its own in '{place}'"
        )));
    }
    if ends_a_line(name.as_bytes()) {
        return Err(TransportError::permanent(format!(
            "{name:?} names no file in '{place}': a line end or a NUL in it would end a \
             server's command early"
        )));
    }
    if elsewhere_on_windows(&name) {
        return Err(TransportError::permanent(format!(
            "'{name}' names no file of its own in '{place}' where Windows writes it: a \
             device's name, or one ending in a dot or a space"
        )));
    }
    Ok(name)
}

/// Whether Windows writes `name` anywhere but in a file of that name: to a
/// device, whatever the case and the extension, or under the name less the
/// dots and spaces it ends in. Asked on every platform, for a name written
/// from Linux to a share or a server may be written by Windows there.
fn elsewhere_on_windows(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device));
    // A port is numbered by one digit, a superscript one among them.
    let port = stem.split_at_checked(3).is_some_and(|(port, number)| {
        (port.eq_ignore_ascii_case("COM") || port.eq_ignore_ascii_case("LPT"))
            && matches!(
                number,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
    });
    device || port || name.ends_with(['.', ' '])
}

/// The folder the file `name` was taken from, where `origin`, the address it
/// came from, ends in it: `/in/orders` of `sftp://host/in/orders/a.edi`, and
/// `C:/in` of `file:///C:/in/a.edi`.
pub(crate) fn folder<'a>(origin: &'a str, name: &str) -> Option<&'a str> {
    let place = origin.strip_suffix(name)?.strip_suffix('/')?;
    let at = place.find("://").and_then(|at| at.checked_add(3))?;
    let rest = place.get(at..)?;
    let path = rest.find('/').and_then(|at| rest.get(at..));
    Some(net::uri::file_text_of(path.unwrap_or("/")))
}

/// The name `pattern` gives the Message `message`, or the identifier itself
/// where there is none.
fn patterned(pattern: Option<&str>, message: &str) -> String {
    pattern.map_or_else(
        || message.to_string(),
        |pattern| pattern.replace(MESSAGE, message),
    )
}

/// A Message's context as the runtime hands a send it: received under
/// `name` (`file.name`), or carrying no name where none is given. What a
/// technology's tests send a Message by.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn received_as(name: Option<&str>) -> context::Context {
    let context = context::Context::new();
    match name {
        Some(name) => context.with_value(
            FILE_NAME,
            xcore::ScalarValue::Text(xcore::Word::given(name)),
        ),
        None => context,
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;
    use xcore::settings::given;

    const ID: &str = "0199f0a1-7c2e-7000-8000-000000000001";

    #[test]
    fn a_folder_is_read_off_the_address_a_file_came_from() {
        for (origin, name, found) in [
            (
                "sftp://host:22/in/orders/a.edi",
                "a.edi",
                Some("/in/orders"),
            ),
            ("file:///C:/in/a.edi", "a.edi", Some("C:/in")),
            ("file:///in/a.edi", "a.edi", Some("/in")),
            ("ftp://host/a.edi", "a.edi", Some("/")),
            ("imaps://host/INBOX/7", "a.edi", None),
        ] {
            assert_eq!(folder(origin, name), found, "{origin}");
        }
    }

    #[test]
    fn the_received_name_goes_first_then_the_pattern_then_the_identifier() {
        let named = received_as(Some("order-7.edi"));
        let held = Outgoing::held(b"x").carrying(&named).of_message(ID);
        assert_eq!(
            file_name(&held, Some("o-{message}"), "", "out").expect("named"),
            "order-7.edi"
        );
        let unnamed = received_as(None);
        let held = Outgoing::held(b"x").carrying(&unnamed).of_message(ID);
        assert_eq!(
            file_name(&held, Some("o-{message}"), "", "out").expect("named"),
            format!("o-{ID}")
        );
        assert_eq!(file_name(&held, None, "", "out").expect("named"), ID);
        let tool = Outgoing::held(b"x");
        assert_eq!(
            file_name(&tool, None, "probe.bin", "out").expect("named"),
            "probe.bin"
        );
    }

    #[test]
    fn no_name_or_a_path_for_one_is_refused_in_words_for_good() {
        let unnamed = received_as(None);
        let held = Outgoing::held(b"x").carrying(&unnamed);
        let refused = file_name(&held, None, "", "out").expect_err("nothing names it");
        assert!(refused.message.contains(FILE_NAME), "{}", refused.message);
        assert!(!refused.retryable);
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "C:x",
            "a\r\nDELE orders.edi",
            "a\nb",
            "a\0b",
        ] {
            let path = received_as(Some(name));
            let held = Outgoing::held(b"x").carrying(&path);
            let refused = file_name(&held, None, "", "out").expect_err(name);
            assert!(
                refused.message.contains("names no file"),
                "{}",
                refused.message
            );
        }
    }

    #[test]
    fn a_name_windows_writes_elsewhere_is_refused_on_every_platform() {
        for name in [
            "CON",
            "con.xml",
            "Nul.tar.gz",
            "aux .txt",
            "PRN",
            "COM1",
            "lpt9.edi",
            "COM¹",
            "CONIN$",
            "order.",
            "order.xml ",
            "...",
        ] {
            let named = received_as(Some(name));
            let refused =
                file_name(&Outgoing::held(b"x").carrying(&named), None, "", "out").expect_err(name);
            assert!(refused.message.contains("Windows"), "{refused}");
            assert!(!refused.retryable);
        }
        for name in [
            "CONTRACT.xml",
            "console",
            "COM",
            "COM0",
            "COM10.edi",
            "LPT",
            "null",
            "order.con",
            ".profile",
            "a b.xml",
            "économie.xml",
            "été",
        ] {
            let named = received_as(Some(name));
            let taken = file_name(&Outgoing::held(b"x").carrying(&named), None, "", "out");
            assert_eq!(taken.expect(name), name);
        }
    }

    #[test]
    fn a_location_names_by_its_pattern_setting_and_by_nothing_where_it_gives_none() {
        const DECLARED: &xcore::settings::Settings = &xcore::settings::Settings {
            technology: "xmip-core-transport-example",
            settings: &[PATTERN],
        };
        let given = [given(PATTERN.name, "o-{message}.edi")];
        let declared = DECLARED;
        declared.assert_sound();
        let read = declared.read(Applies::Send, &given).expect("read");
        assert_eq!(Naming::read(&read), Naming::by("o-{message}.edi"));
        let none = declared.read(Applies::Send, &[]).expect("read");
        assert_eq!(Naming::read(&none).pattern(), None);
        assert_matches!(
            declared.read(Applies::Receive, &given),
            Err(_),
            "a Receive Location writes nothing, so names nothing"
        );
    }

    #[test]
    fn a_name_is_placed_in_the_folder_its_target_names_or_the_locations_own() {
        let naming = Naming::by("o-{message}.edi");
        let received = received_as(Some("order-7.edi"));
        let message = Outgoing::held(b"x").carrying(&received).of_message(ID);
        for (path, placed) in [
            ("", "in/order-7.edi"),
            ("ignored.edi", "in/order-7.edi"),
            ("out/", "out/order-7.edi"),
            ("out/ignored.edi", "out/order-7.edi"),
        ] {
            let named = naming.placed(&message, path, "in/", "bucket");
            assert_eq!(named.expect(path), placed, "{path:?}");
        }
        let unnamed = received_as(None);
        let message = Outgoing::held(b"x").carrying(&unnamed).of_message(ID);
        let named = naming
            .placed(&message, "", "", "bucket")
            .expect("patterned");
        assert_eq!(named, format!("o-{ID}.edi"));
        let tool = Outgoing::held(b"x");
        let named = naming.placed(&tool, "a/b/1.edi", "in/", "bucket");
        assert_eq!(named.expect("given"), "a/b/1.edi");
        assert_eq!(
            naming.placed(&tool, "1.edi", "in/", "b").expect("given"),
            "in/1.edi"
        );
        for path in ["", "out/"] {
            let refused = naming.placed(&tool, path, "in/", "bucket").expect_err(path);
            assert!(refused.message.contains("names no file"), "{refused}");
            assert!(!refused.retryable);
        }
    }
}
