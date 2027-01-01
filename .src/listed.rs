//! A receive from a store of named objects: what is listed and claimed by
//! one node, each fetched as it was listed when the runtime first reads
//! it, deleted as it was listed once the cycle accepted it, left and
//! remembered once the cycle refused it.
//!
//! An object store — an S3 bucket, an Azure Blob container, a Google
//! Cloud Storage bucket — holds what was dropped under a name until it is
//! deleted. A receive lists, and gets and deletes nothing: each listed
//! object it wins is an [`Arrived`](crate::Arrived) whose body `GET`s it on
//! its first read, so a receive that lists a hundred objects holds none of
//! them in memory and one never read is never fetched. Its acknowledgement
//! deletes it on `Verdict::Accepted` only.
//!
//! **One node wins an object** (ADR-0024, amendments 2026-10-13 and
//! 2026-11-20): its claim, `<name>.xmip-claim` beside it, is written only
//! where none lies — the store's own exclusive step, `If-None-Match: *` on
//! S3 and Azure Blob, `ifGenerationMatch=0` on Google Cloud Storage — and
//! holds the claimed name the file family's claim records, the node's
//! location, which start of it claimed, and the time
//! ([`crate::claim::Claimant::claimed`]). A node that finds another's
//! claim, or loses the write, leaves the object to whoever holds it; the
//! claim is let go however the cycle ends, and a node that starts again
//! lets go of every claim its earlier starts still hold, never one of its
//! own start (ADR-0024, amendment 2026-11-22; [`Claims`]).
//!
//! The get and the delete hold to the object as it was listed: each names
//! the stamp its listing gave it as the store's precondition — S3's and
//! Azure Blob's `ETag` in `If-Match`, Google Cloud Storage's generation in
//! `ifGenerationMatch` — and the store answers [`AsListed::Changed`] where
//! it was written again or deleted since, for no extra request. A body
//! changed so is not read: its read fails, the cycle fails, nothing is
//! deleted, and the next listing takes what lies there now as a new
//! arrival. An accepted object changed so is done with: the delete leaves
//! what lies there now for the next listing, and one deleted since is gone
//! already. So an object written again under its name after it was listed
//! is neither read under the old stamp nor deleted unread.
//!
//! A refusal is not a consumption: a Stream refused at a transport gate was
//! never written to the Ledger, so the object is the only copy, and a store
//! has no place for a refused one. On `Verdict::Refused` it is left where
//! it lies and remembered with the stamp its listing gave it, and no
//! receive lists it again while it lies so (`crate::Refused`); one written
//! again under its name is a new arrival. On `Verdict::Failed` it is left,
//! and the next receive lists and gets it again: at least once, never a
//! loss. What a technology lists, gets, deletes and creates with is its
//! own ([`Store`]), and a store reached through a client that names the
//! bucket in each call is a [`Bucket`] over it ([`Buckets`]):
//!
//! ```text
//!   bucket.rs   one bucket under one prefix through its store's client: the
//!               Store each object-store technology's client is
//!   claims.rs   one Location's claims: the listing won, the recovery of a
//!               starting node, the claims not yet let go, one by address
//!   hold.rs     a claimed object's acknowledgement, its claim let go
//!               however the cycle ends
//! ```

mod bucket;
mod claims;
mod hold;
#[cfg(test)]
mod memory;

use crate::error::{Result, protocol_error};

pub use bucket::{Bucket, Buckets};
pub use claims::Claims;

/// An object as a listing names it: its name and its stamp, which changes
/// whenever it is written again — an `ETag`, Google Cloud Storage's
/// generation.
pub type Object = (String, String);

/// An object as a listing gives it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub name: String,
    /// What changes whenever it is written again ([`Object`]).
    pub stamp: String,
    /// When it was last written, in nanoseconds since the Unix epoch, where the
    /// store says.
    pub modified: Option<i128>,
}

impl Entry {
    /// `name` lying as `stamp`, last written when `written` says, as RFC 3339
    /// or an HTTP date; nothing where it is neither.
    #[must_use]
    pub fn new(name: String, stamp: String, written: Option<&str>) -> Self {
        Self {
            name,
            stamp,
            modified: written
                .and_then(|text| codec::civil::read_rfc3339(text).or_else(|| http_date(text))),
        }
    }
}

/// The moment an HTTP date names (RFC 9110 section 5.6.7), in nanoseconds
/// since the Unix epoch.
#[must_use]
pub fn http_date(text: &str) -> Option<i128> {
    let seconds = net::http::date::read_rfc1123(text.trim())?;
    Some(i128::from(seconds).saturating_mul(codec::civil::NANOS_A_SECOND))
}

/// One answer of a listing: the objects it names and, where it is not the
/// last, the token the next is asked by.
pub type Page = (Vec<Entry>, Option<String>);

/// Every object of a listing followed to its end: `page` asked first by no
/// token, then by the token each answer gives, until one gives none, or an
/// empty one. A service answers a thousand objects at a time or five, and
/// may answer none and a token: only no token ends a listing.
///
/// # Errors
/// Where a page could not be had, or gives the token it was asked by, which
/// would list it for ever: a listing in part is never handed on as a whole.
pub fn followed(mut page: impl FnMut(Option<&str>) -> Result<Page>) -> Result<Vec<Entry>> {
    let (mut objects, mut next) = page(None)?;
    while let Some(token) = next.filter(|token| !token.is_empty()) {
        let (more, after) = page(Some(&token))?;
        if after.as_deref() == Some(token.as_str()) {
            return Err(protocol_error(
                "a listing that gives the token it was asked by, so it never ends",
            ));
        }
        objects.extend(more);
        next = after;
    }
    Ok(objects)
}

/// What a store answers when asked for an object as it was listed: under
/// its name, on the condition that it still bears the stamp the listing
/// gave it.
#[derive(Debug)]
pub enum AsListed<T> {
    /// It still lies as listed, and this is what was asked of it.
    Held(T),
    /// It was written again or deleted since it was listed: nothing was
    /// done to it.
    Changed,
}

impl<T> AsListed<T> {
    /// What was asked of it, read by `f` where it still lies as listed:
    /// the body of an answer, nothing of a delete's.
    #[must_use]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> AsListed<U> {
        match self {
            Self::Held(held) => AsListed::Held(f(held)),
            Self::Changed => AsListed::Changed,
        }
    }
}

/// Why a body the store no longer holds as listed is not read.
const CHANGED: &str = "changed since it was listed: the next listing takes it as a new arrival";

/// An object store as a receive reaches it, in its own words: what each
/// object-store technology implements, and all it implements, for the
/// receive and the claim written once here ([`Claims`]). Open: any store
/// whose writes can be made only where nothing lies implements it.
pub trait Store: Send + Sync {
    /// Every object under the Location's prefix, each with its stamp,
    /// claims included.
    ///
    /// # Errors
    /// Where the store refused or could not be reached.
    fn list(&self) -> Result<Vec<Entry>>;

    /// The object `name` while it bears `stamp`: [`AsListed::Changed`]
    /// where it was written again or deleted since.
    ///
    /// # Errors
    /// Where the store refused for another reason or could not be reached.
    fn get(&self, name: &str, stamp: &str) -> Result<AsListed<Vec<u8>>>;

    /// Delete the object `name` while it bears `stamp`:
    /// [`AsListed::Changed`], and nothing deleted, where it was written
    /// again or deleted since.
    ///
    /// # Errors
    /// Where the store refused for another reason or could not be reached.
    fn delete(&self, name: &str, stamp: &str) -> Result<AsListed<()>>;

    /// Write `bytes` as the object `name` only where no object lies under
    /// it, in one request the store decides alone: the stamp it was written
    /// with, or `None` where one lay there and nothing was written.
    ///
    /// # Errors
    /// Where the store refused for another reason or could not be reached.
    fn create(&self, name: &str, bytes: &[u8]) -> Result<Option<String>>;

    /// The object `name` as an origin says it: `aws-s3://bucket/in/a.edi`.
    fn origin(&self, name: &str) -> String;

    /// Whether a stamp identifies a distinct creation, even for equal bytes.
    fn unique_generation(&self) -> bool {
        false
    }
}

/// Where an XML listing names its objects: the element each object is, the
/// elements inside it that hold its name and its stamp, the one that says it
/// is a folder, and the one that holds the token of the next page. S3 lists
/// `<Contents>` with `<Key>` and `<ETag>`, Azure Blob `<Blob>` with `<Name>`
/// and `<Etag>`; the scan is this one (`codec::xml`, a flat scan).
#[derive(Debug)]
pub struct Listing {
    pub entry: &'static str,
    pub name: &'static str,
    pub stamp: &'static str,
    /// The element that says when it was last written.
    pub modified: &'static str,
    /// The element that says what an entry is, and what it says of a folder;
    /// `None` where the service lists no folder as an object.
    pub folder: Option<(&'static str, &'static str)>,
    pub next: &'static str,
}

impl Listing {
    /// The page `xml` is: [`Listing::objects`], and the token of the next.
    ///
    /// # Errors
    /// As [`Listing::objects`].
    pub fn page(&self, xml: &str) -> Result<Page> {
        Ok((self.objects(xml)?, codec::xml::text(xml, self.next)?))
    }

    /// Every object `xml` names, each its name with its stamp; a folder,
    /// which holds no bytes of its own, is none.
    ///
    /// # Errors
    /// Where an entry names no name or no stamp, a text holds an entity XML
    /// does not define, or the listing is broken or cut short.
    pub fn objects(&self, xml: &str) -> Result<Vec<Entry>> {
        codec::xml::elements(xml, self.entry)
            .map(|entry| {
                let entry = entry?;
                if let Some((kind, folder)) = self.folder
                    && codec::xml::content(entry.content(), kind)? == Some(folder)
                {
                    return Ok(None);
                }
                let named = |name: &str| {
                    codec::xml::text(entry.content(), name)?.ok_or_else(|| {
                        protocol_error(format!("a listed {} without its {name}", self.entry))
                    })
                };
                let written = codec::xml::text(entry.content(), self.modified)?;
                Ok(Some(Entry::new(
                    named(self.name)?,
                    named(self.stamp)?,
                    written.as_deref(),
                )))
            })
            .filter_map(Result::transpose)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn what_lies_as_listed_is_read_and_what_changed_stays_changed() {
        assert_matches!(AsListed::Held("ab").map(str::len), AsListed::Held(2));
        assert_matches!(AsListed::<&str>::Changed.map(str::len), AsListed::Changed);
    }

    #[test]
    fn a_listing_names_each_entry_with_its_stamp_and_an_unstamped_one_is_an_error() {
        const LISTING: Listing = Listing {
            entry: "Blob",
            name: "Name",
            stamp: "Etag",
            modified: "Last-Modified",
            folder: Some(("ResourceType", "directory")),
            next: "NextMarker",
        };
        let xml = "<Blobs><Blob><Name>in/a&amp;b</Name><Properties><Etag>0x1</Etag>\
                   <Last-Modified>Sun, 06 Nov 1994 08:49:37 GMT</Last-Modified>\
                   </Properties></Blob><Blob><Name>b.edi</Name><Etag>0x2</Etag></Blob></Blobs>";
        assert_eq!(
            LISTING.objects(xml).expect("read"),
            [
                Entry {
                    name: "in/a&b".to_string(),
                    stamp: "0x1".to_string(),
                    modified: Some(784_111_777_000_000_000),
                },
                Entry::new("b.edi".to_string(), "0x2".to_string(), None)
            ]
        );
        let short = LISTING
            .objects("<Blobs><Blob><Name>a.edi</Name><Etag>0x1</Etag></Blob><Blob><Name>b")
            .expect_err("a listing cut short is not all there is");
        assert!(short.message.contains("never closed"), "{}", short.message);
        let error = LISTING
            .objects("<Blob><Name>a.edi</Name></Blob>")
            .expect_err("no stamp");
        assert_eq!(error.message, "a listed Blob without its Etag");
        let foldered = "<Blobs><Blob><Name>old</Name><Properties><Etag>0x1</Etag>\
                        <ResourceType>directory</ResourceType></Properties></Blob><Blob>\
                        <Name>old/a</Name><Properties><Etag>0x2</Etag><ResourceType>file\
                        </ResourceType></Properties></Blob></Blobs>\
                        <NextMarker>m&amp;1</NextMarker>";
        let (objects, next) = LISTING.page(foldered).expect("read");
        assert_eq!(
            objects,
            [Entry::new("old/a".to_string(), "0x2".to_string(), None)]
        );
        assert_eq!(next.as_deref(), Some("m&1"));
    }

    #[test]
    fn a_listing_is_followed_past_an_empty_page_and_a_token_given_back_is_refused() {
        let object = |name: &str| Entry::new(name.to_string(), "1".to_string(), None);
        let mut asked = Vec::new();
        let listed = followed(|token| {
            asked.push(token.map(str::to_string));
            Ok(match token {
                None => (vec![object("a")], Some("1".to_string())),
                Some("1") => (Vec::new(), Some("2".to_string())),
                Some(_) => (vec![object("b")], Some(String::new())),
            })
        });
        assert_eq!(listed.expect("listed"), [object("a"), object("b")]);
        assert_eq!(asked, [None, Some("1".to_string()), Some("2".to_string())]);
        let endless = followed(|_| Ok((vec![object("a")], Some("1".to_string()))));
        assert!(endless.expect_err("endless").message.contains("never ends"));
    }
}
