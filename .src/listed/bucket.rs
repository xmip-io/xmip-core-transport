//! One bucket under one prefix, as a receive reaches it through a client of
//! its store: the [`Store`] every object-store technology would otherwise
//! write again, its client asked with the bucket's name and the Receive
//! Location's prefix. A technology implements [`Buckets`] for its client,
//! the store's calls with the bucket named in each, and receives from a
//! [`Bucket`] over it.

use crate::error::Result;

use super::{AsListed, Entry, Store};

/// A client of an object store, which reaches every bucket of it — an S3 or
/// a Google Cloud Storage bucket, an Azure Blob container — the one it asks
/// named in each call: the [`Store`]'s calls, for a [`Bucket`] to make.
pub trait Buckets: Send + Sync {
    /// Every object in `bucket` under `prefix`, each with its stamp, claims
    /// included.
    ///
    /// # Errors
    /// Where the store refused or could not be reached.
    fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<Entry>>;

    /// The object `name` in `bucket` while it bears `stamp`, as
    /// [`Store::get`].
    ///
    /// # Errors
    /// Where the store refused for another reason or could not be reached.
    fn get(&self, bucket: &str, name: &str, stamp: &str) -> Result<AsListed<Vec<u8>>>;

    /// Delete the object `name` in `bucket` while it bears `stamp`, as
    /// [`Store::delete`].
    ///
    /// # Errors
    /// Where the store refused for another reason or could not be reached.
    fn delete(&self, bucket: &str, name: &str, stamp: &str) -> Result<AsListed<()>>;

    /// Write `bytes` as the object `name` in `bucket` only where none lies,
    /// as [`Store::create`].
    ///
    /// # Errors
    /// Where the store refused for another reason or could not be reached.
    fn create(&self, bucket: &str, name: &str, bytes: &[u8]) -> Result<Option<String>>;

    /// The object `name` in `bucket` as an origin says it, as
    /// [`Store::origin`].
    fn origin(&self, bucket: &str, name: &str) -> String;

    /// Whether a stamp identifies a distinct creation, even for equal bytes.
    fn unique_generation(&self) -> bool {
        false
    }
}

/// One bucket under one prefix, spoken to through one client: the store a
/// receive lists, gets, deletes and claims in.
#[derive(Debug)]
pub struct Bucket<C> {
    client: C,
    /// The bucket's own name.
    named: String,
    /// What the name of every object listed starts with: the Receive
    /// Location's prefix.
    prefix: String,
}

impl<C> Bucket<C> {
    /// The bucket `named`, under `prefix`, spoken to through `client`.
    #[must_use]
    pub const fn new(client: C, named: String, prefix: String) -> Self {
        Self {
            client,
            named,
            prefix,
        }
    }
}

impl<C: Buckets> Store for Bucket<C> {
    fn list(&self) -> Result<Vec<Entry>> {
        self.client.list(&self.named, &self.prefix)
    }

    fn get(&self, name: &str, stamp: &str) -> Result<AsListed<Vec<u8>>> {
        self.client.get(&self.named, name, stamp)
    }

    fn delete(&self, name: &str, stamp: &str) -> Result<AsListed<()>> {
        self.client.delete(&self.named, name, stamp)
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<Option<String>> {
        self.client.create(&self.named, name, bytes)
    }

    fn origin(&self, name: &str) -> String {
        self.client.origin(&self.named, name)
    }

    fn unique_generation(&self) -> bool {
        self.client.unique_generation()
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::Mutex;
    use xcore::lock::Locked;

    use super::*;

    /// A client that answers each call with what it was asked, and keeps it.
    #[derive(Default)]
    struct Told(Mutex<Vec<String>>);

    impl Told {
        fn said(&self, call: String) -> String {
            self.0.locked().push(call.clone());
            call
        }
    }

    impl Buckets for Told {
        fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<Entry>> {
            let said = self.said(format!("list {bucket} {prefix}"));
            Ok(vec![Entry::new(said, String::new(), None)])
        }

        fn get(&self, bucket: &str, name: &str, stamp: &str) -> Result<AsListed<Vec<u8>>> {
            Ok(AsListed::Held(
                self.said(format!("get {bucket} {name} {stamp}"))
                    .into_bytes(),
            ))
        }

        fn delete(&self, bucket: &str, name: &str, stamp: &str) -> Result<AsListed<()>> {
            self.said(format!("delete {bucket} {name} {stamp}"));
            Ok(AsListed::Changed)
        }

        fn create(&self, bucket: &str, name: &str, bytes: &[u8]) -> Result<Option<String>> {
            Ok(Some(
                self.said(format!("create {bucket} {name} {}", bytes.len())),
            ))
        }

        fn origin(&self, bucket: &str, name: &str) -> String {
            format!("store://{bucket}/{name}")
        }
    }

    #[test]
    fn a_bucket_asks_its_client_in_its_own_name_and_lists_under_its_prefix() {
        let bucket = Bucket::new(Told::default(), "orders".to_string(), "in/".to_string());
        let store: &dyn Store = &bucket;
        assert_eq!(store.list().expect("listed")[0].name, "list orders in/");
        assert_matches!(
            store.get("in/a.edi", "e1"),
            Ok(AsListed::Held(got)) if got == b"get orders in/a.edi e1"
        );
        assert_matches!(store.delete("in/a.edi", "e1"), Ok(AsListed::Changed));
        assert_eq!(
            store
                .create("in/a.edi.xmip-claim", b"node")
                .expect("created"),
            Some("create orders in/a.edi.xmip-claim 4".to_string())
        );
        assert_eq!(store.origin("in/a.edi"), "store://orders/in/a.edi");
        assert_eq!(bucket.client.0.locked().len(), 4);
    }
}
