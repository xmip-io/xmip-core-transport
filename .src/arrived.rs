//! One Stream as it arrived: where it came from, its body as a reader the
//! runtime pulls in chunks, the headers its protocol delivered beside it,
//! and how its far end is told the receive cycle ended.

use std::fmt;
use std::io::{Cursor, Read};
use std::net::SocketAddr;

use xcore::Arriving;

use crate::acknowledgement::{Acknowledgement, Refusal, Verdict};
use crate::error::{Result, classify};
use crate::headers::Headers;
use crate::taken::Taken;

/// What a transport hands back from `receive`.
///
/// `origin_uri` is historical fact and never changes, per ADR-0013. It says
/// where the bytes came from, not where they are now — a file that is later
/// consumed by being moved still arrived from the path it was read at.
///
/// **The body is a reader, never a whole buffer where the far end can
/// stream** (the owner, 2026-10-01: *A stream can't be written completely
/// to memory*): the runtime pulls it in chunks into the Ledger. A file, an
/// FTP or SFTP transfer, an SMB or `WebDAV` read is read as the runtime asks;
/// a protocol that hands over a whole message — a queue message, a
/// datagram, a frame — gives a reader over it ([`Arrived::whole`]).
///
/// **Headers travel beside the body** ([`Arrived::with_headers`]): what
/// the protocol delivered with it, handed as it came; the runtime writes
/// them into the Message Context (ADR-0046, amendment 2026-09-25, later).
///
/// **What the transport observed of its sender travels beside it**
/// ([`Arrived::observing`], [`Arrived::observing_peer`]): the socket peer, a TLS
/// peer certificate, an SSH key, each under its `context::property` name,
/// for the identity gates to read (ADR-0019 clause 5, amendment
/// 2026-09-24); and how it got here — pushed, unless the technology says
/// it found it waiting or fetched it (clause 8, [`Arrived::detected`]).
///
/// **Nothing is consumed before the acknowledgement.** The far end keeps
/// what arrived until the runtime gives the [`Acknowledgement`] its
/// [`Verdict`] after the whole receive cycle (runtime-model section 5).
pub struct Arrived {
    /// Reserved locally during the atomic claim, never read from a Stream header.
    pub reserved_message: Option<xcore::MessageId>,
    // Supplied only by the receiving transport, never inferred from client headers.
    record: Option<[u8; 32]>,
    position: Option<String>,
    batched: bool,
    pub origin_uri: String,
    body: Box<dyn Read + Send>,
    headers: Headers,
    observed: Vec<(String, String)>,
    arriving: Arriving,
    acknowledgement: Acknowledgement,
}

impl Arrived {
    /// A Stream whose body is read from `body` as the runtime asks, and
    /// whose far end is told the verdict by `acknowledgement`.
    #[must_use]
    pub fn new(
        origin_uri: impl Into<String>,
        body: impl Read + Send + 'static,
        acknowledgement: Acknowledgement,
    ) -> Self {
        Self {
            origin_uri: origin_uri.into(),
            body: Box::new(body),
            headers: Headers::default(),
            observed: Vec::new(),
            reserved_message: None,
            record: None,
            position: None,
            batched: false,
            arriving: Arriving::Pushed,
            acknowledgement,
        }
    }

    /// Identify an immutable broker record by its authority, scope and record ID.
    /// Missing fields must never create a shared key for anonymous Streams.
    #[must_use]
    pub fn with_record(mut self, fields: &[&str]) -> Self {
        self.record = None;
        if fields.len() >= 2 && fields.iter().all(|field| !field.is_empty()) {
            let mut digest = codec::digest::Sha256::default();
            for field in fields {
                digest.update(&(field.len() as u64).to_be_bytes());
                digest.update(field.as_bytes());
            }
            self.record = Some(digest.finish());
        }
        self
    }

    /// The same arrival, one of a batch its far end hears one answer for
    /// and sends again whole: every arrival of its receive is published in
    /// one write, or, where any failed, none is, so none is published again
    /// when the batch returns. For a protocol whose arrivals carry no record
    /// it assigned; one that does is known when it returns
    /// ([`Arrived::with_record`]).
    #[must_use]
    pub const fn batched(mut self) -> Self {
        self.batched = true;
        self
    }

    /// Whether it is one of a batch published whole ([`Arrived::batched`]).
    #[must_use]
    pub const fn is_batched(&self) -> bool {
        self.batched
    }

    /// Resume after this record once its publication is durable.
    #[must_use]
    pub fn with_position(mut self, next: String) -> Self {
        self.position = Some(next);
        self
    }

    /// Take the broker cursor separately from the immutable record identity.
    pub fn take_position(&mut self) -> Option<String> {
        self.position.take()
    }

    /// The stable source record, independent of delivery attempt and acknowledgement.
    #[must_use]
    pub const fn source_record(&self) -> Option<[u8; 32]> {
        self.record
    }

    /// The same arrival, carrying the `headers` its protocol delivered.
    #[must_use]
    pub fn with_headers(mut self, headers: Headers) -> Self {
        self.headers = headers;
        self
    }

    /// The headers its protocol delivered; none where it delivered none.
    #[must_use]
    pub const fn headers(&self) -> &Headers {
        &self.headers
    }

    /// The headers, taken out for the runtime to write; none are left.
    pub fn take_headers(&mut self) -> Headers {
        std::mem::take(&mut self.headers)
    }

    /// The same arrival, having observed `value` of its sender under
    /// `name`, a `context::property` name.
    #[must_use]
    pub fn observing(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.observed.push((name.into(), value.into()));
        self
    }

    /// The same arrival, having observed each of `observed`: what a
    /// technology riding on another hands on of what that one observed —
    /// the datagram's peer under a sample assembled from it.
    #[must_use]
    pub fn observing_all(mut self, observed: impl IntoIterator<Item = (String, String)>) -> Self {
        self.observed.extend(observed);
        self
    }

    /// The same arrival, having observed the socket peer `peer`
    /// ([`crate::arrival_identity::peer`]).
    #[must_use]
    pub fn observing_peer(self, peer: SocketAddr) -> Self {
        let (name, value) = crate::arrival_identity::peer(peer);
        self.observing(name, value)
    }

    /// The same arrival, having observed the hardware address `mac`
    /// ([`crate::arrival_identity::peer_mac`]).
    #[must_use]
    pub fn observing_peer_mac(self, mac: &impl ToString) -> Self {
        let (name, value) = crate::arrival_identity::peer_mac(mac);
        self.observing(name, value)
    }

    /// What the transport observed of the sender, in the order observed.
    #[must_use]
    pub fn observed(&self) -> &[(String, String)] {
        &self.observed
    }

    /// What was observed, taken out for the runtime to hand the gates;
    /// none is left.
    pub fn take_observed(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.observed)
    }

    /// The same arrival, which the technology found waiting — a file in a
    /// folder, a message on a queue it watches — rather than one pushed to
    /// it (ADR-0019 clause 8).
    #[must_use]
    pub const fn detected(mut self) -> Self {
        self.arriving = Arriving::Detected;
        self
    }

    /// The same arrival, which the technology went and fetched on a
    /// schedule (ADR-0019 clause 8).
    #[must_use]
    pub const fn scheduled(mut self) -> Self {
        self.arriving = Arriving::Scheduled;
        self
    }

    /// Pushed, detected or scheduled.
    #[must_use]
    pub const fn arriving(&self) -> Arriving {
        self.arriving
    }

    /// A Stream the protocol handed over whole — a queue message, a frame,
    /// a datagram — read through a reader over it like any other.
    #[must_use]
    pub fn whole(
        origin_uri: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
        acknowledgement: Acknowledgement,
    ) -> Self {
        Self::new(origin_uri, Cursor::new(bytes.into()), acknowledgement)
    }

    /// Whether the far end waits for the verdict; `false` is an
    /// at-most-once protocol ([`Acknowledgement::at_most_once`]).
    #[must_use]
    pub const fn defers(&self) -> bool {
        self.acknowledgement.defers()
    }

    /// The origin, the body to pull and the acknowledgement to give once
    /// the cycle has ended: what the runtime takes apart.
    #[must_use]
    pub fn into_parts(self) -> (String, Box<dyn Read + Send>, Acknowledgement) {
        (self.origin_uri, self.body, self.acknowledgement)
    }

    /// Read the whole body and accept it: what a far end does with what it
    /// received, and a technology's test with what its receive found. A
    /// Receive Location never does — its runtime pulls the body in chunks
    /// and gives the verdict after the cycle.
    ///
    /// # Errors
    /// Where the body could not be read, which is a failed cycle, or the
    /// far end could not be told.
    pub fn taken(mut self) -> Result<Taken> {
        let observed = self.take_observed();
        let (origin_uri, mut body, acknowledgement) = self.into_parts();
        let mut bytes = Vec::new();
        if let Err(error) = body.read_to_end(&mut bytes) {
            drop(body);
            acknowledgement.acknowledge(Verdict::Failed)?;
            return Err(classify("reading what arrived", &error));
        }
        drop(body);
        acknowledgement.acknowledge(Verdict::Accepted)?;
        let mut taken = Taken::new(origin_uri, bytes);
        taken.observed = observed;
        Ok(taken)
    }

    /// Refuse it unread, for `why`: the far end hears the protocol's
    /// permanent rejection and does not send it again. What a technology's
    /// test does to prove a refused cycle.
    ///
    /// # Errors
    /// Where the far end could not be told.
    pub fn refused(self, why: Refusal) -> Result<()> {
        self.told(Verdict::Refused(why))
    }

    /// Fail it unread: the far end keeps it and sends it again. What a
    /// technology's test does to prove a failed cycle consumes nothing.
    ///
    /// # Errors
    /// Where the far end could not be told.
    pub fn failed(self) -> Result<()> {
        self.told(Verdict::Failed)
    }

    fn told(self, verdict: Verdict) -> Result<()> {
        let (_, body, acknowledgement) = self.into_parts();
        drop(body);
        acknowledgement.acknowledge(verdict)
    }
}

impl fmt::Debug for Arrived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arrived")
            .field("origin_uri", &self.origin_uri)
            .field("headers", &self.headers.fields().len())
            .field("observed", &self.observed)
            .field("arriving", &self.arriving)
            .field("acknowledgement", &self.acknowledgement)
            .finish_non_exhaustive()
    }
}

/// The first of `arrivals`, or the failure `missing` says when there is
/// none: what a far end hands back from a receive that may come up empty —
/// a session's next publish, the rows a read-back found. Nine far ends
/// wrote `.into_iter().next().ok_or_else(..)` until 2026-09-24.
///
/// # Errors
/// Where nothing arrived: a peer that broke the exchange, which saying
/// again will not mend.
pub fn next_arrival<T>(arrivals: impl IntoIterator<Item = T>, missing: &str) -> Result<T> {
    arrivals
        .into_iter()
        .next()
        .ok_or_else(|| crate::error::protocol_error(missing))
}

/// The one of `arrivals`, where exactly one was due, or the failure that
/// says how many came instead: `"<did> <count> messages, not one"`, where
/// `did` is what brought them — `"collected"`, `"the client appended"`.
/// POP3's and IMAP's far ends each wrote it until 2026-09-24.
///
/// # Errors
/// Where none or more than one arrived.
pub fn one_arrival<T>(mut arrivals: Vec<T>, did: &str) -> Result<T> {
    match arrivals.len() {
        1 => Ok(arrivals.remove(0)),
        count => Err(crate::error::protocol_error(format!(
            "{did} {count} messages, not one"
        ))),
    }
}

/// Each of `arrived` read, the first failed and the rest taken: what a
/// receive's test does to prove a failed arrival comes again and the rest
/// are consumed. Every one must defer its verdict. mssql, oracle, mariadb
/// and postgresql each wrote it as `verdicts` until 2026-12-09.
///
/// # Errors
/// Where one does not defer its verdict, a body could not be read, or the
/// far end could not be told.
#[cfg(any(test, feature = "test-support"))]
pub fn first_failed(arrived: Vec<Arrived>) -> Result<Vec<Taken>> {
    let mut taken = Vec::with_capacity(arrived.len());
    for (index, one) in arrived.into_iter().enumerate() {
        if !one.defers() {
            return Err(crate::error::protocol_error(
                "an arrival that does not defer its verdict",
            ));
        }
        if index > 0 {
            taken.push(one.taken()?);
            continue;
        }
        let (origin_uri, mut body, acknowledgement) = one.into_parts();
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes)
            .map_err(|error| classify("reading what arrived", &error))?;
        drop(body);
        acknowledgement.acknowledge(Verdict::Failed)?;
        taken.push(Taken::new(origin_uri, bytes));
    }
    Ok(taken)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use xcore::lock::Locked;

    /// An acknowledgement that writes its verdict where the test reads it.
    fn told() -> (Arc<Mutex<Option<Verdict>>>, Acknowledgement) {
        let verdict = Arc::new(Mutex::new(None));
        let into = Arc::clone(&verdict);
        let acknowledgement = Acknowledgement::deferred(move |given| {
            *into.locked() = Some(given);
            Ok(())
        });
        (verdict, acknowledgement)
    }

    #[test]
    fn one_arrival_is_the_one_or_says_how_many_came() {
        assert_eq!(one_arrival(vec![1], "collected").expect("one"), 1);
        let error = one_arrival(Vec::<u8>::new(), "collected").expect_err("none");
        assert_eq!(error.message, "collected 0 messages, not one");
    }

    #[test]
    fn the_next_arrival_is_the_first_or_says_what_is_missing() {
        assert_eq!(
            next_arrival(["a://1", "a://2"], "none").expect("first"),
            "a://1"
        );
        let error = next_arrival(None::<u8>, "the client closed without one").expect_err("none");
        assert_eq!(error.message, "the client closed without one");
    }

    #[test]
    fn an_arrival_carries_its_origin_and_streams_its_body() {
        let (verdict, acknowledgement) = told();
        let arrived = Arrived::new("file:///in/order.edi", &b"ISA*00*"[..], acknowledgement);
        assert!(arrived.defers());
        let (origin, mut body, acknowledgement) = arrived.into_parts();
        assert_eq!(origin, "file:///in/order.edi");
        let mut chunk = [0u8; 4];
        body.read_exact(&mut chunk).expect("a chunk");
        assert_eq!(&chunk, b"ISA*");
        assert_eq!(*verdict.locked(), None, "nothing told yet");
        acknowledgement
            .acknowledge(Verdict::Accepted)
            .expect("told");
        assert_eq!(*verdict.locked(), Some(Verdict::Accepted));
    }

    #[test]
    fn taken_reads_it_whole_and_accepts_it_and_refused_reads_nothing() {
        let (verdict, acknowledgement) = told();
        let taken = Arrived::whole("q://one", b"row".to_vec(), acknowledgement)
            .taken()
            .expect("taken");
        assert_eq!(
            (taken.origin_uri.as_str(), taken.bytes.as_slice()),
            ("q://one", &b"row"[..])
        );
        assert_eq!(*verdict.locked(), Some(Verdict::Accepted));

        let (verdict, acknowledgement) = told();
        Arrived::whole("q://two", b"row".to_vec(), acknowledgement)
            .refused(Refusal::Unacceptable)
            .expect("refused");
        assert_eq!(
            *verdict.locked(),
            Some(Verdict::Refused(Refusal::Unacceptable))
        );

        let (verdict, acknowledgement) = told();
        Arrived::whole("q://three", b"row".to_vec(), acknowledgement)
            .failed()
            .expect("failed");
        assert_eq!(*verdict.locked(), Some(Verdict::Failed));
    }

    #[test]
    fn a_body_that_breaks_is_a_failed_cycle_not_accepted() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the share went away"))
            }
        }
        let (verdict, acknowledgement) = told();
        let error = Arrived::new("smb://one", Broken, acknowledgement)
            .taken()
            .expect_err("broken");
        assert!(error.message.contains("the share went away"), "{error}");
        assert_eq!(*verdict.locked(), Some(Verdict::Failed));
    }

    #[test]
    fn first_failed_reads_and_fails_the_first_and_takes_the_rest() {
        let (first, failing) = told();
        let (second, accepting) = told();
        let taken = first_failed(vec![
            Arrived::whole("q://one", b"a".to_vec(), failing),
            Arrived::whole("q://two", b"b".to_vec(), accepting),
        ])
        .expect("read");
        let read: Vec<_> = taken.iter().map(|one| one.bytes.as_slice()).collect();
        assert_eq!(read, [&b"a"[..], &b"b"[..]]);
        assert_eq!(*first.locked(), Some(Verdict::Failed));
        assert_eq!(*second.locked(), Some(Verdict::Accepted));
        let at_most_once = Acknowledgement::at_most_once("a datagram has nobody to answer");
        let refused = first_failed(vec![Arrived::whole("udp://one", vec![1], at_most_once)])
            .expect_err("not deferred");
        assert!(refused.message.contains("does not defer"), "{refused}");
    }

    #[test]
    fn an_arrival_says_how_it_is_acknowledged() {
        let arrived = Arrived::whole(
            "udp://127.0.0.1:9",
            vec![1],
            Acknowledgement::at_most_once("a datagram has nobody to answer"),
        );
        assert!(!arrived.defers());
        assert_eq!(
            format!("{arrived:?}"),
            "Arrived { origin_uri: \"udp://127.0.0.1:9\", headers: 0, observed: [], \
             arriving: Pushed, acknowledgement: \
             Acknowledgement::AtMostOnce(\"a datagram has nobody to answer\"), .. }"
        );
    }

    #[test]
    fn only_a_complete_source_record_identifies_a_redelivery() {
        let record = |fields: &[&str]| {
            Arrived::whole("queue", vec![], told().1)
                .with_record(fields)
                .source_record()
        };
        assert_eq!(record(&["queue", ""]), None);
        assert_ne!(record(&["ab", "c"]), record(&["a", "bc"]));
        assert_eq!(record(&["queue", "42"]), record(&["queue", "42"]));
    }

    #[test]
    fn an_arrival_carries_its_headers_until_they_are_taken() {
        let mut arrived = Arrived::whole("http://peer/in", b"{}".to_vec(), told().1)
            .with_headers(Headers::of("http").text([("Content-Type", "application/json")]));
        assert_eq!(arrived.headers().protocol(), "http");
        let headers = arrived.take_headers();
        assert_eq!(headers.fields().len(), 1);
        assert!(arrived.headers().is_empty(), "taken once");
    }

    #[test]
    fn an_arrival_keeps_what_it_observed_of_its_sender_through_taken() {
        let peer: SocketAddr = "192.0.2.10:4711".parse().expect("an address");
        let arrived = Arrived::whole("tcp://192.0.2.10:4711", b"x".to_vec(), told().1)
            .observing_peer(peer)
            .detected();
        assert_eq!(arrived.arriving(), Arriving::Detected);
        assert_eq!(arrived.observed().len(), 1);
        let taken = arrived.taken().expect("taken");
        assert_eq!(
            taken.observation(context::property::PEER_ADDRESS),
            Some("192.0.2.10:4711")
        );
    }
}
