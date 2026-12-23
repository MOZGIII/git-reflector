# Rust style

Each rule has a stable ID (`R-<GROUP>-<n>`) for citing in reviews and commit
messages. IDs are never reused or renumbered; a withdrawn rule leaves a gap.

Anything rustfmt, clippy or the other configured checks enforce is not
repeated here.

This is this project's copy of the shared guide in
[styleguide-rust](https://github.com/MOZGIII/styleguide-rust), which also
holds the tool configs. Rules keep the IDs they have there.

## Naming

### R-NAME-1: Don't repeat the module path in the item name

Don't put a qualifier in an item's name when the crate or module path that
holds the item already gives it. This is not a reason to split names into
modules: a compound name is fine as long as it doesn't repeat its path.

**Why:** Workspace crates are always referred to by full path (R-USE-1), so
the path is always visible where the item is used. A qualifier the path
already gives only adds noise.

**Example:**

```rust
// yes
vnc::PixelFormat
// no
vnc::VncPixelFormat
```

**Exceptions:** An item can be named after the module that exists to hold it,
as in `framebuffer::Framebuffer`. The parent module re-exports such an item,
and callers refer to it through the parent, so the name appears in the path
only once:

```rust
// in the parent
mod framebuffer;
pub use self::framebuffer::Framebuffer;

// at the use site
// yes
display::Framebuffer
// no
display::framebuffer::Framebuffer
```

```rust
// in the parent, where the module is `pub` for its other items
pub mod address;
pub use self::address::Address;

// at the use site
// yes
acme_url::Address
acme_url::address::ParseError
// no
acme_url::address::Address
```

### R-NAME-2: Workspace crates share a common prefix

Give every workspace crate the same name prefix, usually the name of the
project, as in `acme-`. The crate's directory can leave the prefix out:
`crates/transport` holds the `acme-transport` crate.

Tooling doesn't rely on the prefix to tell workspace crates apart; it gets
the list of workspace members from `cargo metadata`.

**Why:** Code refers to crates by full path (R-USE-1), and among other things
the prefix makes it easy to tell internal crates apart from external ones at
a glance. Tooling has an exact source for the list instead: a crate without
the prefix, or an external crate that happens to share it, would make a
prefix-based filter wrong.

**Example:**

```rust
// yes
acme_transport::tcp::connect(addr)
// no
transport::tcp::connect(addr)
```

### R-NAME-3: The item's own name says what the item is

Give an item a name that tells the reader what kind of thing it is, with as
many qualifiers as that takes: `LogicPlugin`, not `Logic`; `ConnectError`,
not `Connect`. The module path narrows where the item belongs (R-NAME-1); it
is the last segment that has to say what the item is.

**Why:** At the use site the reader sees the path and the name, and nothing
else: no definition, no derive list, no `impl`. A name that only names the
role leaves them guessing whether `tcp::Connect` is a function, a type, a
trait or a message; `tcp::ConnectError` and `tcp::LogicPlugin` need no
looking up.

**Example:**

```rust
// yes
acme_game::cannon::LogicPlugin
acme_net::tcp::ConnectError
// no
acme_game::cannon::Logic
acme_net::tcp::Connect
```

### R-NAME-4: Generic parameters have full names

Don't name a type or const parameter with a single letter or an
abbreviation. Give it a full name, which usually is the name of the trait it
is bound by. Where the parameter and the trait then share a name, write the
trait with its path in the bound: `Log: self::Log`, or
`Log: other::path::Log`.

**Why:** A parameter's name is all the reader has wherever the bounds aren't
in sight: in a field's type, further down a long signature, in an `impl`
block's methods. `L` sends them back to the bounds to learn what it stands
for, while `Log` says it in place, and with several parameters single letters
are easy to mix up.

**Example:**

```rust
// yes
pub async fn serve<Log: self::Log>(log: Log)

pub struct Policy<Credential> {
    pub access: Vec<Rule<Credential>>,
}

// no
pub async fn serve<L: Log>(log: L)

pub struct Policy<C> {
    pub access: Vec<Rule<C>>,
}
```

## Imports

### R-USE-1: `use` only for crate-local paths

`use` is allowed only for paths that start with `crate`, `self` or `super`.
Refer to items from workspace crates by their full path. Items from `std`,
`core`, `alloc` and third-party crates are also referred to by full path,
with the exceptions listed below. Macros follow the same rule.

**Why:** For workspace crates, the module path is part of the item's name
(R-NAME-1), so importing the item strips away the context its name relies on.
Other crates don't follow R-NAME-1, but a full path still shows at the use
site where an item comes from.

**Example:**

```rust
// yes
let reader = std::sync::Arc::new(zip::archive::Reader::new());
// no
use std::sync::Arc;
use zip::archive::Reader;
let reader = Arc::new(Reader::new());
```

**Exceptions:**

- Traits, from any crate, may be imported for their methods with
  `use path::Trait as _;`. This is the only allowed form; importing a trait
  by name is not allowed.
- `tracing` macros (`trace!`, `debug!`, `info!`, `warn!`, `error!`, …).
- Prelude modules, from any crate, as a glob import: `use bevy::prelude::*;`.
  A crate publishes a prelude so that its API is used through it, and
  its items are designed to be recognisable without a path; the names stay
  readable because the prelude is the only glob import in the file.
- Whole-crate re-exports, as R-USE-2 describes.

### R-USE-2: Avoid re-exports

Don't re-export other crates. When a consumer needs a crate's API, add that
crate to the consumer's dependencies instead of reaching it through another
crate. Re-export only when there's a real need to keep the dependency out of
consumers' dependency graphs, and then re-export the whole crate as a module
under its short name, never individual items.

The same holds inside a crate: don't re-export the crate's own items. An item
is public at one path, the path of the module that defines it. To make an
item part of the crate's API, make its module `pub`; don't lift the item into
a parent module with `pub use self::module::Item`. The re-export that the
exception to R-NAME-1 describes, `pub use self::framebuffer::Framebuffer;`
there, is allowed, exactly as that exception defines it and no further.

**Why:** A re-export hides a dependency that exists: the consumer uses a
crate's API without depending on it, and the dependency graph no longer shows
that. Hiding the dependency is the only thing a re-export achieves, so it's
justified only by a concern that requires hiding it. Most of the time the
reason is convenience alone, and that isn't valid. When a re-export is
justified, re-exporting the whole crate keeps every path below it the same as
in the original crate.

Inside a crate, a re-export strips the module path that the item's name
relies on (R-NAME-1): the item then needs a qualifier in its own name to stay
readable at the shorter path, such as `acme_ssh::AgentConnectError` for what
is `agent::ConnectError`, and the name repeats its module where it is defined.

**Example:**

```rust
// yes: the consumer depends on acme-ssh itself
acme_ssh::Hop
// no: the consumer reaches acme-ssh through acme-core
acme_core::SshHop

// when hiding the dependency is required
// yes
pub use ::acme_transport as transport;
// no
pub use ::acme_transport::BoxedTransport;

// inside a crate
// yes: the module is public, and its items keep their path
pub mod agent; // acme_ssh::agent::ConnectError
// yes: R-NAME-1's exception
mod framebuffer;
pub use self::framebuffer::Framebuffer;
// yes: the same, from a module that is `pub` for its other items
pub mod address; // acme_url::address::ParseError
pub use self::address::Address;
// no: items lifted out of their module
mod agent;
pub use self::agent::{AgentConnectError, AgentListError};
```

## Visibility

### R-VIS-1: `pub` and the module tree, not `pub(crate)`

Mark items `pub` and control how far they reach with module visibility
(`mod` vs. `pub mod`); an item is public at the path of its module, not
lifted out of it by a re-export (R-USE-2). Use `pub(crate)` only when the
module structure can't express the restriction.

**Why:** Visibility is decided in one place, the module tree, so what a crate
exposes can be read from its module declarations instead of item by item. A
`pub` item in a private module is already crate-visible, so `pub(crate)`
there adds nothing, and it has to be revisited whenever the module is moved,
made public or split into its own crate.

**Example:**

```rust
// yes
mod codec {
    pub struct Decoder;
}
// no
mod codec {
    pub(crate) struct Decoder;
}
```

**Exceptions:** An item that has to live in a public module but must not be
part of the crate's API, such as a crate-internal constructor on a public
type, uses `pub(crate)`.

## Types

### R-TYPE-1: Open structs over private fields with constructors and accessors

Make struct fields `pub` and let callers build and read the struct directly.
Don't make fields private only to add a constructor and getters/setters back.

**Why:** It's far less code. The main reason to close internal state is to
block improper access, and in Rust the borrow checker already controls that:
a `&T` only lets you read the fields, and mutating them takes a `&mut T`.
Exposing a struct's internal structure is harmless in most cases.

**Example:**

```rust
// yes
pub struct Size {
    pub width: u32,
    pub height: u32,
}
// no
pub struct Size {
    width: u32,
    height: u32,
}
impl Size {
    pub fn new(width: u32, height: u32) -> Self { Self { width, height } }
    pub fn width(&self) -> u32 { self.width }
    pub fn height(&self) -> u32 { self.height }
}
```

**Exceptions:** Types whose purpose is to offer a limited interface that
enforces checks keep their fields private. Examples are newtypes for
"checked" values, which can only be built through validation, and types built
around a collection to give it a higher-level interface. Hiding fields only
to hide them is not a reason.

### R-TYPE-2: Make invalid states unrepresentable

Model states and values with types so that invalid ones can't be built.
Wrap checked values in newtypes that can only be built through the check.
Use enums for mutually exclusive states instead of combinations of flags and
`Option`s. For values that can't be zero or empty, use the types that say
so: `std::num::NonZeroU16` and the other `NonZero*` types for integers (sizes,
counts, ports, IDs), and `mitsein`'s non-empty types (`Vec1`, `String1`, and
the unsized `Slice1` and `Str1`) for sequences and strings, and a checked
non-zero newtype over `std::time::Duration` for durations. Where zero or
empty used to mean "none", use `Option` of the non-zero or non-empty type
instead. Give each function an error enum that lists exactly the failures
that function can produce, not a shared catch-all error type.

**Why:** A check that the type system encodes is done once, where the value
is built, and the compiler enforces it everywhere else. Code that receives
the value doesn't re-validate it or handle cases that can't
happen.[^parse-once] A narrow error enum tells the caller exactly which
failures to handle, and `match` stays exhaustive without wildcard arms for
variants that never occur. `Option<std::num::NonZeroU16>` is the same size as
`u16`, so leaving out the zero has no cost.

**Example:**

```rust
// yes
pub struct Port(std::num::NonZeroU16);

pub enum Connection {
    Disconnected,
    Connected { session: Session },
}

pub enum ParsePortError {
    Empty,
    NotANumber,
    Zero,
}
pub fn parse_port(s: &str) -> Result<Port, ParsePortError>;

// no
pub struct Endpoint {
    pub port: u16, // 0 means "not set"
}

pub struct Connection {
    pub connected: bool,
    pub session: Option<Session>,
}

pub fn parse_port(s: &str) -> Result<u16, crate::Error>; // crate-wide error
```

[^parse-once]: A consequence: raw input is parsed once, where it comes in, and
    what follows takes the parsed type. A function that takes a `&str` and
    parses it, when its caller could have passed the parsed value, re-validates,
    and two parses of one input are two readings of it that can disagree.

## Derives

### R-DERIVE-1: Derive helper crates over hand-written impls

Where a derive helper crate covers a trait implementation, derive it instead
of writing it by hand:

- `thiserror` for error types (`Display`, `Error`, `source`, `From`);
- `derive_where` for standard traits that need different bounds on generic
  parameters than `#[derive]` adds;
- `strum` for operations on enums (iterating variants, conversion to and from
  strings, counting, discriminant enums).

**Why:** A derive is shorter than the impl it replaces, and it stays in sync
with the type when variants or fields change. The stock `#[derive]` puts a
`T: Trait` bound on every generic parameter, even one that doesn't need it,
such as `T` in `std::sync::Arc<T>` for `Clone`; `derive_where` states the
bounds that are actually needed.

**Example:**

```rust
// yes
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("TLS handshake failed")]
    Tls(#[source] std::io::Error),
    #[error("authentication rejected")]
    Auth,
}

#[derive_where::derive_where(Clone)]
pub struct Handle<T> {
    pub inner: std::sync::Arc<T>,
}

// no
impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls(_) => f.write_str("TLS handshake failed"),
            Self::Auth => f.write_str("authentication rejected"),
        }
    }
}
impl std::error::Error for ConnectError { /* source() by hand */ }

impl<T> Clone for Handle<T> {
    fn clone(&self) -> Self {
        Self { inner: std::sync::Arc::clone(&self.inner) }
    }
}
```

## Dependencies

### R-DEP-1: Workspace dependencies first, in their own group

In every dependency table of a `Cargo.toml` (`[dependencies]`,
`[dev-dependencies]`, `[build-dependencies]`, their `target.*` forms, and
`[workspace.dependencies]`), list the workspace crates first, then a blank
line, then all other dependencies. Each group is sorted by name; taplo's key
reordering sorts within blank-line-separated groups, so it keeps the order
inside each group but doesn't move an entry between them.

**Why:** Workspace dependencies and external ones are read differently:
workspace crates change together with the code, while external crates bring
in versions, licences and audits. Separate groups show at a glance what a
crate pulls in from outside. Whether a crate belongs to the workspace is
decided by membership, not by its name prefix (R-NAME-2).

**Example:**

```toml
# yes
[dependencies]
acme-framebuffer = { workspace = true }
acme-transport = { workspace = true }

thiserror = { workspace = true }
tokio = { workspace = true }

# no
[dependencies]
acme-framebuffer = { workspace = true }
thiserror = { workspace = true }
acme-transport = { workspace = true }
tokio = { workspace = true }
```

### R-DEP-2: Versions only in `[workspace.dependencies]`

Declare every dependency, workspace crates included, once in the
`[workspace.dependencies]` table of the workspace `Cargo.toml`, with its
version or path and its default features. A crate's manifest refers to it
with `{ workspace = true }` and adds only what that crate needs on top, such
as `features` or `optional`.

**Why:** Each dependency then has one version for the whole workspace, and
an upgrade is a one-line change in one file. Crates can't drift onto
different versions of the same dependency, and the workspace manifest lists
everything the workspace pulls in.

**Example:**

```toml
# yes
# Cargo.toml
[workspace.dependencies]
tokio = { version = "1", default-features = false }

# crates/transport/Cargo.toml
[dependencies]
tokio = { workspace = true, features = ["net"] }

# no
# crates/transport/Cargo.toml
[dependencies]
tokio = { version = "1", default-features = false, features = ["net"] }
```

## Layout

### R-LAYOUT-1: A blank line between fields and between variants

Separate the fields of a struct, the variants of an enum, and the members of
any other braced item list of the same kind (union fields, trait and impl
items) with a blank line, each member with its doc comment directly above
it.

**Why:** Every member carries a doc comment, so without blank lines the
comment of one member runs into the line of the previous one and the
boundaries are hard to tell apart at a glance. The blank line makes each
member a block of its own.

**Example:**

```rust
// yes
pub struct Connection {
    /// The peer's address.
    pub addr: std::net::SocketAddr,

    /// Seconds to wait before giving up a read.
    pub timeout: u64,
}

// no
pub struct Connection {
    /// The peer's address.
    pub addr: std::net::SocketAddr,
    /// Seconds to wait before giving up a read.
    pub timeout: u64,
}
```

**Exceptions:** A list whose members carry no doc comments may stay compact.

## Documentation

### R-DOC-1: No far-away invariants in doc comments

Do not state in an item's doc comment properties that other code
establishes elsewhere, such as what some other module guarantees, who the
callers are and what they do with the result, or how the item fits a wider
story. Where the reader needs that context, link the item that owns it
instead of restating it.

**Why:** A far-away property stated in a doc comment goes stale as soon as
the code that establishes it changes, and a false statement is worse than
none. One change in the code then drags a chain of comment changes through
unrelated files, which also makes it hard to keep commits atomic.

**Example:**

```rust
// yes
/// How long a request may wait for a connection, in seconds.
pub timeout: u64,

// no
/// How long a request may wait for a connection, in seconds. The pool in
/// `acme_db` never hands out more than eight connections, so under the
/// gateway's rate limit this is only reached during a failover.
pub timeout: u64,
```

### R-DOC-2: Don't restate the code in doc comments

Do not document what follows from the code itself: do not walk through
what a function does step by step, and do not say what a field, a type
or a constant is when its name and its type already say it. A doc comment
says what the item is for and what the code cannot say: the meaning of a
value, a unit, a choice and its reason.

**Why:** A description of the code is a second copy of it that is not
checked by the compiler. It goes stale the moment the body changes, and
until then it only makes the reader read everything twice.

**Example:**

```rust
// yes
/// Retries the request until it succeeds or the deadline passes.
pub fn retry(request: Request, deadline: Instant) -> Result<Response, Error> {

// no
/// Loops while the time is before `deadline`, calling `send` on the
/// request and returning the response on the first `Ok`; on `Err` it
/// sleeps for the backoff and doubles it, then returns the last error.
pub fn retry(request: Request, deadline: Instant) -> Result<Response, Error> {
```

## Lints

### R-LINT-1: One lint set for the workspace

Configure lints once, in the `[workspace.lints]` tables of the workspace
`Cargo.toml`, starting from the set in styleguide-rust's
[`config/lints.toml`](https://github.com/MOZGIII/styleguide-rust/blob/master/config/lints.toml).
Every crate takes them with `[lints] workspace = true` and declares no lints
of its own. A project may add to the set or allow a lint in it, in the
workspace table, with a comment that says why. Don't pass lints as `-W`/`-D`
flags in `rustflags`, in `.cargo/config.toml` or `RUSTFLAGS`.

**Why:** Every crate is then checked the same way, and a new crate is
covered from its first line. A lint configured in one crate's manifest, or
with a crate-level `#![warn(...)]`, is easy to miss when reading the
workspace's policy, and easy to forget in the next crate.

`rustflags` is the older way to set lints for a whole workspace, and it
holds up worse:

- The flags go to every crate in the build, dependencies included, so
  changing one lint rebuilds every dependency. `[lints]` applies to the
  workspace crates only, and only they rebuild.
- `rustflags` has one source at a time: `RUSTFLAGS` replaces the config's
  flags, and `[target.<triple>] rustflags` replaces `[build] rustflags`. A
  CI job that sets `RUSTFLAGS`, or a target that needs its own linker flags,
  silently drops the lints.
- `[lints]` is part of the manifest, so every tool that reads the manifest
  sees the same set, and a published crate carries it.

**Example:**

```toml
# yes
# crates/transport/Cargo.toml
[lints]
workspace = true

# no
# crates/transport/Cargo.toml
[lints.clippy]
clone_on_ref_ptr = "warn"
```

**Exceptions:** A `#[allow(...)]` or `#[expect(...)]` on a single item, for a
case the lint gets wrong, stays where it applies.
