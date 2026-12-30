#![forbid(unsafe_code)]
// Every leaf's far end and many of its codecs live here, and read a Party's
// bytes: arithmetic on them is checked, and every index is a `get`. A test
// indexes the bytes it built itself.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! The Transport capability: one protocol, both directions.
//!
//! Direction-neutral, per ADR-0010. One protocol, one implementation, and the
//! artifact decides whether it receives or sends — HTTP is the same protocol
//! whether Xmip is listening or calling, which is why the receive and send sides
//! are two methods on one trait rather than two repositories.
//!
//! Shaped to mirror `XmipTransportVtable` in `include/xmip_module.h` so that
//! moving an implementation across the C boundary later is mechanical rather
//! than a redesign.
//!
//! # The shape of this crate
//!
//! ```text
//! the contract          what every protocol implements, and nothing protocol-specific
//!   protocol.rs         the Transport trait
//!   direction.rs        which directions an implementation supports
//!   arrived.rs          one Stream, where it came from, its body as a reader; the next
//!                       or the one arrival
//!   arrival_identity.rs what an arrival observed of its sender, under context's names,
//!                       or why it has nothing beyond its origin; held by every round
//!   headers.rs          what a protocol delivered beside the bytes, under its word,
//!                       for the runtime to propagate to the Xmip Stream
//!   arrivals.rs         whether a technology's arrivals are told in order or each
//!                       on its own, and why
//!   waiting.rs          whether a technology's receive waits for what arrives or
//!                       looks and returns at once, and why
//!   carrier.rs          what a Receive Location listens over, TCP or UDP, as its
//!                       technology says: what a firewall opens and a container
//!                       publishes
//!   outgoing.rs         what a send delivers: a body of a known length, read from its
//!                       start a piece at a time as often as asked, and its key
//!                       (outgoing/)
//!     reader.rs         the body so read, held to its length, and a read that failed
//!   file_name.rs        the name a send writes a Message under, for every technology
//!                       that names what it writes: the file family, SMB, NFS, WebDAV
//!                       and the object stores; its Send Location's `name` pattern
//!   sending.rs          whether a technology sends a body as it reads it or gathers
//!                       it whole first, and why
//!   taking.rs           whether a technology hands a Message over as it arrives or
//!                       takes it whole first, and why
//!   acknowledgement.rs  what the far end is told once the receive cycle ended: the
//!                       verdict, or why the protocol could not defer (at-most-once)
//!   taken.rs            what a far end took whole, already answered
//!   together.rs         arrivals a far end settles together, after the last verdict
//!   body.rs             a body opened by its first read, or pulled a chunk at a time
//!   contiguous.rs       a place in an ordered log that only a contiguous acceptance moves
//!   listed.rs           a receive from an object store, over the few calls each store
//!                       implements: its XML listing scanned, each object won by one
//!                       node's claim beside it, fetched as listed when read, deleted
//!                       as listed once accepted, left and remembered once refused, its
//!                       claim let go however the cycle ends (listed/)
//!   refused.rs          what a Location refused and left where it lies, each by its name
//!                       and stamp, left out of a listing while it lies as it was refused
//!   answer.rs           the answer a peer waits for after the cycle: on its connection,
//!                       busy until given and shut when let go, or as a datagram
//!   error.rs            failure, and whether saying it again would help
//!   refusal.rs          whether a send was refused on its way, a firewall's answer,
//!                       for the record of what a node attempted across it
//!   claim.rs            one holder of a collidable artifact at a time; the file
//!                       family's turn and rename, written once (claim/)
//!   configured.rs       the settings a technology declares, and the one way a
//!                       Location's address and settings build it (ADR-0064);
//!                       its `timeout`, declared, read and kept once; what a
//!                       Receive Location keeps for its listener (configured/)
//!   destination.rs      where a send goes when an address names the server and a
//!                       setting the destination on it: the empty target a Send
//!                       Location names, or a target naming another
//!   node.rs             the node a transport is built on, by its location and
//!                       which start of it, given once as the runtime builds it
//!   presenting.rs       the identity a Location presents, whose it is — its own
//!                       secret, a Party's, Xmip's own — by which mechanism, for
//!                       whom, read the one way (ADR-0019 clause 3)
//!   secured.rs          the secret it presents, by name, read as it connects
//!   pinned.rs           the keys far ends presented on first contact, every later
//!                       contact held to them: an SSH server's host key
//!   guard.rs            TLS a node terminates its receives with, presenting its
//!                       `receive` certificate and verifying the client's (`tls`)
//!   sharing.rs          what the Locations of one node share of a thing each names:
//!                       a serial device's one port, by its path, handed to each
//!                       transport as the runtime builds it
//!   line.rs             a serial line: where a protocol's frames go and come from
//!   ieee802154.rs       an IEEE 802.15.4 radio: a frame to a short address, the
//!                       next heard and who sent it; the kernel's interface is one,
//!                       a technology's node in process another
//!   loopback.rs         a transport that is both ends of one exchange, with its
//!                       ceiling and refusals; what the System Tests drive (ADR-0051);
//!                       both ends on two threads, the poke that releases a far end,
//!                       and a name no other far end of this process has
//!
//! the far ends          what a technology's loopback stands up (ADR-0051)
//!   listening.rs        a bound TCP listener waiting for its one connection, or
//!                       serving request after request until one carries it
//!   bound.rs            a bound UDP socket waiting for its one exchange
//!   held.rs             a far end in this process: a bus device, a radio's server, a pipe
//!   standing.rs         in-process sessions stood up by address until taken
//!   concurrent.rs       a bound TCP listener serving every client it accepts at
//!                       once, until stopped: one server several nodes race at
//!   in_memory.rs        what a far end in this process holds of a service: objects
//!                       stamped by their write, messages in flight until deleted
//!
//! the near ends         what a Receive Location keeps between its receives
//!   kept.rs             a listener or socket bound as its Location opens, and kept
//!   serving.rs          a kept listener and the connections its peers keep open on
//!                       it, the next exchange taken from whichever speaks first; a
//!                       caller whose own connection fails turned away, never the
//!                       Location stopped (serving/)
//!     wait.rs           one receive's readiness wait over the listener and the kept
//!                       connections, a new peer accepted and kept
//!   deadline.rs         a connection served there, every read of one caller's turn
//!                       given only what is left of it, a turn past it cut
//!   turned.rs           the callers turned away until the runtime asks, which
//!                       audits each as a refusal of that caller
//!
//! shared machinery      what two technologies both need lives here (ADR-0044)
//!   socket.rs           binding, accepting (waiting on readiness), connecting and
//!                       splitting sockets; a datagram socket bound, a group joined,
//!                       one datagram taken with its sender (socket/)
//!   connected.rs        a client's connection, in the clear or in Xmip's TLS as its
//!                       Location asks, as a reader and a writer (tls)
//!   sender.rs           the datagram socket a UDP technology sends from, bound once
//!                       per address family and kept
//!   pool.rs             the sessions a transport keeps between sends and receives,
//!                       by address: opened and logged in once, reused, replaced
//!                       when broken; a delivery answered on the session it came
//!                       on, or not at all
//!   subscription.rs     what a receive takes from a subscription a pool keeps: what
//!                       has come at once, a wait only where nothing has, and the
//!                       stop that ends it
//!   login.rs            a user and the password it logs in with
//!   left_lying.rs       what a listing leaves where it lies, no claim to be had of it or
//!                       its name no Unicode text: the rest taken, each told once
//!   one_line.rs         what is written into a line protocol's command ends no line: ftp,
//!                       smtp, pop3, nats, and every file name
//!   fragmented.rs       a Stream cut into fragments that name it and their place, put
//!                       together whole or not at all: knx, lorawan, hart
//!   stuffed.rs          the dot-stuffed block mail speaks: smtp, pop3
//!   sql.rs              a send target read, the fixed table a SQL far end serves, and the
//!                       declared payload column: binary, or text in its Unicode form, written
//!                       and read in the dialect `xmip-core-library-sql` names
//!     accept.rs         the rows a query read as arrivals, and the `accept` statement that
//!                       consumes each after its cycle, the row's name bound in; the stamp
//!                       a refused row is remembered by
//!     sql_transport.rs  the one SQL transport, `SqlTransport`, over a technology's wire;
//!                       built from its settings and both ends of a loopback (sql_transport/)
//!     wire.rs           what a SQL technology is to it: its dialect, client and far end
//!     declared.rs       the settings every SQL Location declares, and the default query
//!     plugins.rs        the MySQL family's login through the capability's seams (mariadb)
//!     family.rs         the MySQL family's one wire, `Plugged<F>`, each member naming only
//!                       its own through `Family`; its far end's accept and take (mariadb;
//!                       family/ends.rs, the tests' stand-in ends, test-support)
//!
//! The byte cursor and writer, hex, the CRCs and the varint every binary
//! technology frames with are encoding primitives, not transport: they live in
//! `xmip-core-library-codec`, which each technology depends on itself. They sat
//! here as `cursor.rs`, `crc.rs` and `hex.rs` from 2026-09-14 until 2026-09-24.
//!
//! test support          compiled for tests only, `test-support` from a dev-dependency
//!   payload.rs          the edge and sized payloads a loopback round is exercised with
//!   made.rs             a Message far larger than a chunk, made as it is read, and the
//!                       digest a far end keeps of what it took: a streaming send's test
//!   file_name.rs        `received_as`: a Message's context, received under a name or none
//!   latency.rs          a plain loopback TCP wake beside a round, its spread
//!                       xcore::latency's: near real time, apart from load
//!   lines.rs            a protocol whose exchange is a line, served on a kept listener,
//!                       and the peer that speaks it: driven by serving.rs's tests and
//!                       the timing program, tests/measured
//!   stand_in.rs         a presenter in one form, standing in for a mechanism's
//!                       module, which a transport's tests never link
//!   echo.rs             a far end echoing a byte, and the pooled session that asks
//!                       it: driven by pool.rs's tests and the timing program
//!   unread.rs           a peer that keeps sending while it waits for its answer:
//!                       a far end answering early must end through
//!                       `socket::finish`
//! ```
//!
//! **Nothing here names a protocol.** Each transport technology is its own
//! repository (ADR-0010 decision 3), mounted directly under this one — `file`,
//! `tcp`, `udp`, `http`, `smtp`, `websocket` today — and depends on this crate,
//! never the reverse. The six lived in `src/` from 2026-08-27 until 2026-09-07,
//! kept apart so that lifting them out was a move rather than a rewrite; it was.

pub mod acknowledgement;
pub mod answer;
pub mod arrival_identity;
pub mod arrivals;
pub mod arrived;
pub mod body;
pub mod bound;
pub mod carrier;
pub mod claim;
pub mod concurrent;
pub mod configured;
#[cfg(feature = "tls")]
pub mod connected;
pub mod contiguous;
pub mod deadline;
pub mod destination;
pub mod direction;
#[cfg(any(test, feature = "test-support"))]
pub mod echo;
pub mod error;
pub mod file_name;
pub mod fragmented;
#[cfg(feature = "tls")]
pub mod guard;
pub mod headers;
pub mod held;
pub mod ieee802154;
pub mod in_memory;
pub mod kept;
#[cfg(any(test, feature = "test-support"))]
pub mod latency;
pub mod left_lying;
pub mod line;
#[cfg(any(test, feature = "test-support"))]
pub mod lines;
pub mod listed;
pub mod listening;
pub mod login;
pub mod loopback;
#[cfg(any(test, feature = "test-support"))]
pub mod made;
pub mod node;
pub mod one_line;
pub mod outgoing;
#[cfg(any(test, feature = "test-support"))]
pub mod payload;
pub mod pinned;
pub mod pool;
pub mod presenting;
pub mod protocol;
pub mod refusal;
pub mod refused;
pub mod secured;
pub mod sender;
pub mod sending;
pub mod serving;
pub mod sharing;
pub mod socket;
pub mod sql;
#[cfg(any(test, feature = "test-support"))]
pub mod stand_in;
pub mod standing;
pub mod stuffed;
pub mod subscription;
pub mod taken;
pub mod taking;
pub mod together;
pub mod turned;
#[cfg(any(test, feature = "test-support"))]
pub mod unread;
pub mod waiting;

pub use acknowledgement::{Acknowledgement, Refusal, Verdict};
pub use arrival_identity::ArrivalIdentity;
pub use arrivals::Arrivals;
pub use arrived::Arrived;
pub use carrier::Carrier;
pub use claim::{Artifact, Claimed, NoNativeClaim, ResourceClaim};
pub use configured::{Configured, LEAVE_IN_PLACE, PERSISTENT, TLS, TLS_NAME};
pub use direction::Directions;
pub use error::{Result, TransportError};
#[cfg(feature = "tls")]
pub use guard::Guard;
pub use headers::Headers;
/// The inward side, as a technology's far end reaches it: a client stepped
/// through its mechanism's admission to the gate's claim, the trait the
/// authenticate capability's, each implementation its mechanism's module's.
pub use identity::authenticate::admit;
/// The outward side of a mechanism, as a technology reaches it: where its
/// protocol carries an identity, what it says there, and the channel it is
/// said on — the trait is the authenticate capability's, each
/// implementation its mechanism's module's (ADR-0068, amendment 2026-12-04).
pub use identity::authenticate::present::{Channel, Exchange, Form, Frame, Said, Step};
/// What a password, and each copy a technology makes of one, is held in:
/// wiped as it is dropped.
pub use identity::authenticate::zeroed::Zeroizing;
pub use listening::{Accepting, Listening, Served, serving_until_taken};
pub use login::{Login, login_line};
pub use loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback, UNBLOCK_TIMEOUT};
pub use node::{NodeLocation, NodeStart};
pub use outgoing::Outgoing;
pub use pinned::Pinned;
pub use pool::{Pool, Pooled};
pub use presenting::{Presented, Presenting, Whose};
pub use protocol::Transport;
pub use refused::Refused;
pub use secured::Secured;
pub use sending::Sending;
pub use sharing::{Shared, Sharing};
pub use subscription::Subscribed;
pub use taken::Taken;
pub use taking::Taking;
pub use turned::{Turned, TurnedAway};
pub use waiting::{Heard, Notice, Waiting};

/// What one TCP segment carries over Ethernet: its 1500-byte MTU less the
/// IP and TCP headers' 40. TCP over IP is the major transport, so the
/// Ledger writes a Stream in a whole number of them (the owner,
/// 2026-10-03: *sized according to IP/TCP chunks with a multiple*). A
/// transport whose own unit serves better may declare one when that is
/// useful; none does yet.
pub const TCP_SEGMENT: usize = 1460;
