# Adding a transport

A transport is a technology of this capability: its repository is
`xmip-core-transport-<name>`, declared under `[xmip.core.transport.<name>]` in
`architecture.toml`, mounted at `<name>` directly inside this repository
(ADR-0016, amended 2026-09-07), and it depends on this crate, never the
reverse. How a repository is named, declared, created, mounted and landed is
the estate's and is not repeated here: `doc/architecture/repository-model.md`
sections 2, 7, 8 and 10. What follows is what a transport adds to that.

## The base you implement

`Transport` (`.src/protocol.rs`) — and nothing in it names a protocol:

```rust
pub trait Transport {
    fn name(&self) -> &'static str;                          // the token in the repo name
    fn directions(&self) -> Directions;                      // receive, send, or both
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>>; // at most `most`; the rest stay
    fn arrivals(&self) -> Arrivals;                          // told in order, or each alone
    fn waiting(&self) -> Waiting;                            // waits for an arrival, or polled
    fn sending(&self) -> Sending;                            // streams the body, or gathers it
    fn taking(&self) -> Taking;                              // hands it over as it arrives, or whole
    fn send_from(&self, target: &str, outgoing: Outgoing<'_>) -> Result<()>;
    fn claims(&self) -> Option<&dyn ResourceClaim> { None }  // exactly-once pickup (ADR-0024)
    // provided: receive() is receive_up_to without a bound, send(target, bytes)
    // is send_from over bytes held in memory — what a test or a tool asks;
    // turned_away (callers a kept listener refused), listens_over (TCP or
    // UDP), notice (where a far end tells of a change) and holds_back (a
    // send the far end sees only once its Message is durable)
}
```

`receive_up_to` is how the runtime receives: `most` is the room its
Location's pool and the node have, one at least. Take no more; leave the
rest at the far end — a file unclaimed, a message on its broker, a row in
its table — for a later receive. The shared machinery takes the bound for
you: the file family's claim (`claim::Claiming::take`), an object store's
listing and claim (`listed::Claims::listed`, over the calls a store
implements, `listed::Store`), a SQL query's rows (`sql::accept::arrivals`), a
kept subscription (`Pool::delivered`). A protocol that hands over
one arrival a receive takes one whatever `most` says.

Declare `Taking::Streamed` with why where an arrival's body is read from the
far end as the runtime asks, and `Taking::Whole` with why where the receive
has all of it first — a datagram, a queue's message, a signature checked over
all of it: a node refuses to start a Receive Location that takes large
Messages on one that takes them whole. A receive whose own wait ran out finds
nothing, `transport::turned::waited` where the operating system says so, and
is asked again at once; any other failure rests the Location's backoff.

`send_from` is how the runtime sends: `outgoing` is the Message as the
Ledger keeps it, read a chunk at a time, its length known before its first
byte (`.src/outgoing.rs`), and its key (`Outgoing::key`), the Journey's
identifier, the deduplication key (runtime-model section 15, *Delivery
semantics*). Write the body on as it is read where the protocol allows —
`Outgoing::write_to` into a socket, a file, a data connection, an HTTP
request through the http technology's `endpoint::Connections::exchange_from`
(framed by the Message's length before its first byte), a dot-stuffed block
through `stuffed::Stuffing`, or `Outgoing::pieces` for requests or frames of
the protocol's own size, an SFTP, SMB or NFS `WRITE`, an RFCOMM UIH frame —
and declare `Sending::Streamed` with why; gather it whole
(`Outgoing::gather`) only where the protocol needs all of it first — a
datagram, a frame, a record with its CRC, a signature or an encryption over
the whole, a body inside an envelope the service bounds — and declare
`Sending::Gathered` with why: the runtime's byte budget for sends counts the
whole Message for a send that gathers. Where the protocol needs a digest of
the body before it, read the body twice — once to digest it, once to send
it — rather than hold it, as S3 does for Signature Version 4 (open problem
38, 2026-12-02). Each read opens the
body from its start, so a kept session that fails on reuse and carries the
exchange again on a new one reads it again, never from where the first
attempt left it. A send that streams proves it in a test program of its own,
`tests/bounded.rs`: a Message far larger than a chunk, made as it is read
(`transport::made`), arrives whole at a far end that digests it as it comes,
the process's allocations counted (`xcore::held`) and held under a bound.
Where the protocol has a native identifier its far end
deduplicates by — a message id, a record key, an idempotency header — put
the key there and say so in the README; every other sends at least once.

And `Configured` (`.src/configured.rs`) beside it: the settings the
technology takes beyond the Location's address, declared once, and the one
constructor that takes what that declaration read (ADR-0064, amendment
2026-09-26):

```rust
impl Configured for KafkaTransport {
    const SETTINGS: &'static Settings = &Settings {
        technology: env!("CARGO_PKG_NAME"),
        settings: &[Setting {
            name: "topic",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The topic a Receive Location reads and a Send Location writes.",
            applies: Applies::Both,
        }],
    };

    /// The schemes a Location's address is entered with to choose this technology.
    const SCHEMES: &'static [&'static str] = &["kafka"];

    /// The topic setting: the address names only the broker.
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        Ok(Self::new(address, settings.text("topic")))
    }
}
```

Every send from a Location names the target `Configured::own_target` gives
(ADR-0064, amendment 2026-11-10). Leave the default, the address in the
technology's own terms, where the address is where a send goes: a host and
port, a URL, a path. Where the address names a server and a setting names the
destination on it — a topic, a queue, a subject, an object — return
`transport::destination::OWN`, the empty target, and read it in `send_from`
as that configured destination through `transport::destination::named`,
never a comparison of your own; `transport::destination::on_server` is that
reading for a server and one destination on it. A target naming another
still wins.

A technology whose send writes a named thing — a file in a folder, a file
on a share or an export, a WebDAV member, an object in a bucket — names it
as the file family does, never after its address: declare the capability's
`transport::file_name::PATTERN`, the Send Location's `name`, read it with
`file_name::Naming::read`, and name each send by `Naming::placed`, the name
the Message was received under, else the pattern or its identifier, in the
folder or under the prefix the target names, or the Location's own
(ADR-0024, amendment 2026-12-02).

The declaration is the technology's documentation, its form in VS Code and
the desktop editor, and what `configure` holds a Location's `settings` table
to at start; `open` reads a Location through it and calls `configured`. So:
never parse a setting by hand, write a default once — a constant the code
already holds is `Fixed::Duration(TIMEOUT)` or `Fixed::Integer(…)`, never
the value again — and declare a setting on the side that reads it. A secret
is never a setting: the Location's `secret` names it. A technology that
presents one declares where its protocol carries it, `Configured::FRAMES`
— a login, SASL, an `Authorization` header, a TLS client certificate, an
SSH user authentication, a security token, a login plugin — and, where its
Location's own secret goes out in a form of its own, that form,
`Configured::OWN` (`Configured::own` where a setting chooses it, as Kafka's
`sasl`). It implements `Configured::presenting`, keeping the
`transport::Presenting` it is handed and reading it each time it connects.
That is whichever the runtime chose by ADR-0019 clause 3 (amendments
2026-12-03 and 2026-12-04): the Location's own secret; a Party's identities,
each going out where a linked presenter of its mechanism says it in one of
those frames, each naming a value — the user a login is for, a key's user;
or Xmip's own certificate. What goes on the wire is the presenter's, its
mechanism module's (`identity::authenticate::present::Presenter`), never the
transport's: the transport keeps its framing and depends on the trait
alone (ADR-0068). Present it through the capability, never by hand:
`transport::presenting::logged_in` for a user and a password, `said_in`
for what an identity says in one frame — an `Authorization` value —
`presented` for one text, `holder_of` and `login_for` for the name it goes
out beside as the node starts, `Presenting::certificate` with
`tls::ClientSettings::presenting` for a client certificate, and
`transport::Channel::protected_if` for whether TLS protects what it is said
on. A technology that presents only its Location's own secret declares no
frame, as LoRaWAN's session keys; one that presents nothing leaves the
defaults, and a Location naming a secret for it is refused as the node
starts. A technology that
takes nothing beyond its address declares `Settings::none(env!("CARGO_PKG_NAME"))`.
Its test holds the declaration sound (`SETTINGS.problems()` is empty) and
builds from a Location through `open`.

The runtime then gives the transport its node, once, as it builds it:
`Configured::on_node` with the node's location and this start of it,
`NodeStart` (the owner's *Option A*, 2026-10-03; ADR-0024, amendment
2026-11-22), every Location of one start given the same. A technology that
records at the far end who holds what — a claimed file's name, a lease's
owner — overrides it, keeps the start (`claim::Claimant::of`), and returns
what the node's earlier starts still hold there, since nothing holds that
now, and never what this start holds through another of its Locations
(`claim::Claimant::is_earlier_start`). Every other technology leaves the
default, which keeps nothing. Never take the node through `configured` or a
constructor of your own.

Never bring a protocol name into the transport *capability* — protocol code
lives only in its own technology repository. That is the rule that keeps the
base protocol-agnostic, and what two technologies both need goes up into this
crate, never sideways (ADR-0044).

## The crate

`Cargo.toml` names the package for the repository and depends on the
capability by the keys the estate's root `[workspace.dependencies]` holds,
by path (repository-model.md section 6; ADR-0005, amendment 2026-11-28):

```toml
[package]
name = "xmip-core-transport-<name>"

[dependencies]
transport = { workspace = true }
xcore = { workspace = true }  # the settings shape
```

Implement the trait in `src/lib.rs`. Keep `receive` honest: *nothing there is
not an error* — an absent source returns an empty vector. `cargo test` and
`cargo clippy --all-targets -- -D warnings` pass before the change lands.

Keep `send` to one exchange on a session opened once: a protocol that
connects, handshakes or logs in holds its sessions in a `transport::Pool`
field, keyed by the address a target names, and implements
`transport::Pooled` for its client — `pool::alive` on the socket where
nothing else says the far end hung up. A session that fails on reuse is
replaced and the exchange goes again, so a send is at least once. The far
end that serves a send takes the exchange and does not wait for a goodbye:
the near end keeps its session. A user and a password are the capability's
`Login`, never a type of the technology's own. Only a protocol that frames
a Stream by the connection itself — raw TCP, closed to end it — connects
per message, and says why.

## The declaration

What a Location of the technology is configured with is its declaration,
written once in `src/declaration.rs`: `SETTINGS`, with every default and
limit a setting names, and `SCHEMES`. `Configured` reads them. The crate
builds with its `declaration` feature alone, its code and every dependency
only the code uses behind the default feature, so the library the surfaces
load carries the settings without the code (ADR-0064, amendments
2026-10-22 and 2026-11-26; open problem 48):

```toml
[features]
default = ["declaration", "dep:net", "dep:codec"]
declaration = []
```

- The code is gated `#[cfg(feature = "default")]`, the module
  `#[cfg(feature = "declaration")]`; a feature that is code, such as `tls`,
  turns the default on.
- A technology the code rides on is an optional dependency of the code. One
  whose setting or default the declaration takes is a dependency without
  its default, `declaration = ["<it>/declaration"]`, its default in yours.
- The declaration builds on every platform, where the code cannot.
- The gathering crate, `xmip-core-declaration` in Operation, lists it: a
  dependency without its default and with `declaration`, and one
  `transport!(…)` line in `TRANSPORTS`. Through it the language server, the
  desktop and `xmip validate` suggest and check its settings.

`test/Declaration.Test.ps1` refuses a technology without the feature, one
whose declaration compiles more than its capability and other
declarations, and a transport the gathering crate leaves out. The README
names the schemes and lists every setting in its section "The declaration"
(*The README*, below).

## Reaching a node

A transport reaches a node by being linked into `xmip-service`, never by
being installed beside it: the runtime's Module loader opens a contract's
table and a Work Process unit's, no transport's
([built, in the assembled service](../../../../../doc/architecture/estate-map.md#module-loading)). So a new
transport needs four more edits and a rebuild — a `transport-<name>`
feature in the estate root's `Cargo.toml`, its line in
`.src/service/built.rs`'s `transports()`, its far end in the root's
`.src/test/service/far_ends.rs`, which proves it carrying a file through a
node to the far end its `Loopback` stands, and its repository name in the
`technologies` of each site under `deploy/site` that should carry it — and
then `Build-XmipService -Site <name>` for each of them. Only then may a node's TOML name
it; a Location naming a transport its program was not built with is refused
as the node starts. A far end only one process reaches — a simulated bus, a
radio held in memory — proves nothing through a node, and its transport
stays unlinked (ADR-0015, amendment 2026-11-24).

A far end that needs a device of the machine's — a pseudo-terminal, a CAN
or Ethernet interface, a Bluetooth controller — is stood where the machine
has one, and elsewhere the test says SKIPPED and why. A transport reaching
a link of the kernel's is linked on Linux alone, in `built.rs`'s
`kernel_transports`, its dependency the root's for Linux alone: a CAN or
Ethernet one is proven in a network namespace the service test makes
(`namespaced.rs`), and Bluetooth in the service test's own run, from the
first of two virtual controllers its crate makes over the kernel's
`/dev/vhci` to a far end on the second (`controller`, behind
`test-support`; ADR-0015, amendment 2026-11-27). Where the kernel's socket
takes an address no safe binding writes — Bluetooth's `sockaddr_l2` — that
address is the crate's one unsafe file, listed in `test/Unsafe.Test.ps1`
(ADR-0050, amendment 2026-09-25).

A technology above an IEEE 802.15.4 MAC rides the capability's
`ieee802154::Radio` (`.src/ieee802154.rs`) and writes no MAC header of
its own: a Location's address names an interface of Linux's kernel, which
`ieee802154::interface` opens, or the technology's own node in process,
`loopback`. It is linked on Linux alone, in `built.rs`'s
`kernel_transports()`, and its far end stands on the machine's other
interface (`.src/test/service/far_ends/radio.rs`), carried one technology
at a time (`aired.rs`), since every socket on an interface hears every
frame sent to it (ADR-0015 and ADR-0051, amendments 2026-11-27).

## Prove it

A transport is its own far end (ADR-0051): the technology ships the
capability's `Loopback`, its payload ceiling and its refusals, and the
System Tests drive it through one adapter over that, by every content contract
at once, timed, sized and fault-injected. A new transport is its own loopback
and a line in the list, not a new scenario — ADR-0028 and
`test/core/system-test/README.md`.

The far end is the capability's, never a struct of the technology's own: a
TCP protocol stands up `listening::Listening` over its `Accepting` — the
transport type, or a closure over the session it serves — a datagram protocol
`bound::Bound` over its `Reading`, and anything held in this process — a
device on a simulated bus, a radio's server, a pipe — `held::Held` with an
address and the one take. A protocol whose two ends meet in process keeps
its sessions in `standing::Standing`. `loopback::both_ends` and
`loopback::poke` are the two-thread dance and the bounded poke for a far
end that delivers onward, and `net::ceiling::within`, in
`xmip-core-library-net`, is the one refusal of a payload over the ceiling. What stays in the technology is its protocol: what
the far end does with the exchange once it has it (ADR-0051, amendment
2026-09-24).

Do not override `round` or `unblock` to say what the trait already knows
(ADR-0051, amendment 2026-09-25). A protocol whose far end answers as the
near end sends — a bus, a line with one master, a radio held in process, a
directory — declares `exchanges_in_order` and the round goes in order on one
thread. A datagram far end is `bound::Bound`, which says so, and is left to
its own timeout. The default `unblock` pokes a TCP listener; override it only
where a far end is released some other way — a path to connect to, a frame
that ends a transfer.

## The README

A transport's README is read by a developer using or changing it. True to
its code, it says:

- what one Stream is, what a Receive Location receives and what a Send
  Location sends;
- how each verdict acknowledges an arrival, and where a send carries its
  deduplication key;
- under `## Security`, what protects its wire on each side, what a Location
  presents, and what its standard defines that it does not speak yet,
  agreeing with open problem 278's table;
- under `## The declaration`, its schemes and a table of every setting: its
  side, its default and what it sets;
- under `## Not built yet`, what its own account says is missing.

What the capability does for every technology is said here and in the
capability's README; a transport's README links them rather than repeat
them.
