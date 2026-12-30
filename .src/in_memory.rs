//! What a far end in this process holds of a service it stands in for:
//! objects by bucket and name, each stamped by the write that made it, as
//! an object store's loopback holds them; messages by queue, each in
//! flight from the receive that took it until it is deleted or released,
//! as a queue's loopback holds them.
//!
//! What differs between the services — the wire, the shapes, the words of
//! a refusal — stays in each technology's session; what each held, and
//! how, is here. Amazon S3, Azure Blob Storage and Google Cloud Storage
//! each wrote the objects, Amazon SQS and Google Pub/Sub the messages,
//! until 2026-12-09.

use std::collections::BTreeMap;
use std::net::TcpListener;

use net::Endpoint;

use crate::error::Result;
use crate::listening::{Served, serving_until_taken};
use crate::loopback::FarEnd;
use crate::{Taken, socket};

/// At most this many objects are answered at a time by a far end in this
/// process, as S3 and Google Cloud Storage answer them.
pub const PAGE: usize = 1000;

/// Objects keyed `bucket/name`, each with its bytes and the number of the
/// write that made it: its `ETag`, its generation.
#[derive(Debug, Clone, Default)]
pub struct Objects {
    bytes: BTreeMap<String, Vec<u8>>,
    stamps: BTreeMap<String, u64>,
    writes: u64,
}

/// What a client did with the objects a far end holds, as each object
/// store's `Session::serve_one` reports it. An Azure Blob container is its
/// bucket, a blob its object. The three stores each wrote this until
/// 2026-12-30.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// It listed `prefix` in `bucket`.
    Listed { bucket: String, prefix: String },
    /// It fetched this object.
    Retrieved(String),
    /// It stored an object; here is the Stream.
    Stored(Taken),
    /// It deleted this object.
    Deleted(String),
    /// It was answered with this error, in the service's own word.
    Refused(String),
}

impl Event {
    /// What it is to a far end that serves until one object is stored.
    fn served(self) -> Served {
        match self {
            Self::Stored(taken) => Served::Taken(taken),
            Self::Refused(why) => Served::Refused(why),
            _ => Served::Next,
        }
    }
}

/// The far end of an object store's loopback at `endpoint`: one request a
/// connection, served with `serve` until an object is stored.
///
/// # Errors
/// Where `endpoint` is no URL, or nothing could be bound at it.
pub fn storing(
    endpoint: &str,
    mut serve: impl FnMut(&TcpListener) -> Result<Event> + Send + 'static,
) -> Result<Box<dyn FarEnd>> {
    let bound = socket::bind_tcp(&Endpoint::parse(endpoint)?.address())?;
    let serving = move |listener: &TcpListener| serve(listener).map(Event::served);
    Ok(serving_until_taken(bound, serving))
}

/// One object a listing found: its name within its bucket, its bytes and
/// its stamp.
pub type Listed<'a> = (&'a str, &'a [u8], u64);

impl Objects {
    /// `bytes` held as `held`, over whatever lay there, stamped anew: the
    /// stamp.
    pub fn write(&mut self, held: String, bytes: Vec<u8>) -> u64 {
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "one a write to a far end in this process, which makes nowhere near 2^64"
        )]
        let stamp = self.writes + 1;
        self.writes = stamp;
        self.stamps.insert(held.clone(), stamp);
        self.bytes.insert(held, bytes);
        stamp
    }

    /// `held` let go, where it lay: whether it did.
    pub fn remove(&mut self, held: &str) -> bool {
        self.stamps.remove(held);
        self.bytes.remove(held).is_some()
    }

    /// The bytes held as `held`.
    #[must_use]
    pub fn get(&self, held: &str) -> Option<&[u8]> {
        self.bytes.get(held).map(Vec::as_slice)
    }

    /// The stamp `held` bears now.
    #[must_use]
    pub fn stamp(&self, held: &str) -> Option<u64> {
        self.stamps.get(held).copied()
    }

    /// Every object held, keyed `bucket/name`.
    #[must_use]
    pub const fn all(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.bytes
    }

    /// How many writes were made.
    #[must_use]
    pub const fn writes(&self) -> u64 {
        self.writes
    }

    /// The objects in `bucket` whose names begin with `prefix`, in name
    /// order, as a listing finds them.
    pub fn listed<'a>(
        &'a self,
        bucket: &'a str,
        prefix: &'a str,
    ) -> impl Iterator<Item = Listed<'a>> + use<'a> {
        self.bytes.iter().filter_map(move |(held, bytes)| {
            let name = held.strip_prefix(bucket)?.strip_prefix('/')?;
            let stamp = self.stamps.get(held).copied().unwrap_or_default();
            name.starts_with(prefix)
                .then_some((name, bytes.as_slice(), stamp))
        })
    }

    /// One page of [`Objects::listed`]: at most [`PAGE`] objects named past
    /// `after`, a page's token, and the token of the next where there is one
    /// — the last name on it, which a client keeps to itself.
    #[must_use]
    pub fn page<'a>(
        &'a self,
        bucket: &'a str,
        prefix: &'a str,
        after: Option<&str>,
    ) -> (Vec<Listed<'a>>, Option<&'a str>) {
        let mut listed = self
            .listed(bucket, prefix)
            .skip_while(|(name, ..)| after.is_some_and(|after| *name <= after));
        let page: Vec<Listed<'a>> = listed.by_ref().take(PAGE).collect();
        let more = listed.next().is_some();
        let next = page.last().filter(|_| more).map(|(name, ..)| *name);
        (page, next)
    }
}

/// Messages held by queue, in the order sent, each with the identifier it
/// was given and whether a receive has it in flight.
#[derive(Debug, Clone)]
pub struct Queues<T> {
    queues: BTreeMap<String, Vec<Held<T>>>,
    sent: u64,
}

#[derive(Debug, Clone)]
struct Held<T> {
    id: String,
    body: T,
    in_flight: bool,
}

impl<T> Default for Queues<T> {
    fn default() -> Self {
        Self {
            queues: BTreeMap::new(),
            sent: 0,
        }
    }
}

impl<T> Queues<T> {
    /// `body` held at the end of `queue`, under the identifier `named`
    /// makes of its number — the first sent `1` — and that identifier.
    pub fn push(&mut self, queue: &str, body: T, named: impl FnOnce(u64) -> String) -> String {
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "one a message sent to a far end in this process, which takes nowhere near \
                      2^64"
        )]
        let sent = self.sent + 1;
        self.sent = sent;
        let id = named(sent);
        self.queues
            .entry(queue.to_string())
            .or_default()
            .push(Held {
                id: id.clone(),
                body,
                in_flight: false,
            });
        id
    }

    /// At most `most` of `queue`'s messages not in flight, in the order
    /// sent, each now in flight: its identifier and its body.
    pub fn receive(&mut self, queue: &str, most: usize) -> Vec<(&str, &T)> {
        let Some(held) = self.queues.get_mut(queue) else {
            return Vec::new();
        };
        held.iter_mut()
            .filter(|one| !one.in_flight)
            .take(most)
            .map(|one| {
                one.in_flight = true;
                let one: &Held<T> = one;
                (one.id.as_str(), &one.body)
            })
            .collect()
    }

    /// The message `id` of `queue`, in flight, deleted: whether one was.
    pub fn delete(&mut self, queue: &str, id: &str) -> bool {
        let Some(held) = self.queues.get_mut(queue) else {
            return false;
        };
        let before = held.len();
        held.retain(|one| !(one.in_flight && one.id == id));
        held.len() < before
    }

    /// The message `id` of `queue`, in flight, offered to the next receive
    /// again: whether one was.
    pub fn release(&mut self, queue: &str, id: &str) -> bool {
        let flying = self
            .queues
            .get_mut(queue)
            .and_then(|held| held.iter_mut().find(|one| one.in_flight && one.id == id));
        let Some(one) = flying else {
            return false;
        };
        one.in_flight = false;
        true
    }

    /// Every message held, in flight or not: its queue, its identifier and
    /// its body.
    pub fn all(&self) -> impl Iterator<Item = (&str, &str, &T)> {
        self.queues.iter().flat_map(|(queue, held)| {
            held.iter()
                .map(move |one| (queue.as_str(), one.id.as_str(), &one.body))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_are_stamped_by_their_write_and_listed_within_a_bucket_and_prefix() {
        let mut objects = Objects::default();
        assert_eq!(objects.write("in/a.edi".into(), b"A".to_vec()), 1);
        assert_eq!(objects.write("in/b.xml".into(), b"B".to_vec()), 2);
        assert_eq!(objects.write("out/a.edi".into(), b"C".to_vec()), 3);
        assert_eq!(objects.write("in/a.edi".into(), b"A2".to_vec()), 4);
        assert_eq!(objects.stamp("in/a.edi"), Some(4));
        assert_eq!(objects.get("in/a.edi"), Some(&b"A2"[..]));
        let listed: Vec<_> = objects.listed("in", "a").collect();
        assert_eq!(listed, [("a.edi", &b"A2"[..], 4)]);
        assert_eq!(objects.listed("in", "").count(), 2);
        assert!(objects.remove("in/a.edi"));
        assert!(!objects.remove("in/a.edi"));
        assert_eq!((objects.stamp("in/a.edi"), objects.all().len()), (None, 2));
        assert_eq!(objects.writes(), 4);
    }

    #[test]
    fn a_message_is_in_flight_from_its_receive_until_deleted_or_released() {
        let mut queues = Queues::default();
        let named = |sent: u64| format!("m{sent}");
        let first = queues.push("orders", "one", named);
        let second = queues.push("orders", "two", named);
        assert_eq!((first.as_str(), second.as_str()), ("m1", "m2"));
        assert_eq!(queues.receive("orders", 1), [("m1", &"one")]);
        assert_eq!(queues.receive("orders", 5), [("m2", &"two")]);
        assert!(queues.receive("orders", 5).is_empty(), "both in flight");
        assert!(queues.receive("elsewhere", 5).is_empty(), "no such queue");
        assert!(queues.release("orders", "m1"));
        assert!(!queues.release("orders", "m1"), "no longer in flight");
        assert!(
            !queues.delete("orders", "m1"),
            "a delete takes only one in flight"
        );
        assert!(queues.delete("orders", "m2"));
        let all: Vec<_> = queues.all().collect();
        assert_eq!(all, [("orders", "m1", &"one")]);
    }
}
