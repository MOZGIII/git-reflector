# git-reflector

A git proxy for git over SSH: clients log in with their own keys, and the reflector reaches the
upstream with credentials only its host holds. `README.md` describes what it does, and each
crate's top doc comment what the crate is for.

## Code style

Rust code follows [`crates/STYLE.md`](crates/STYLE.md), this project's copy of the shared
[styleguide-rust](https://github.com/MOZGIII/styleguide-rust) guide. Every change must follow it,
whoever or whatever makes it; reviews cite its rule IDs (`R-NAME-1`, `R-TYPE-2`, …). The lints in
`Cargo.toml` and `clippy.toml` enforce what a tool can, and the guide covers the rest.

On top of the guide:

- Library crates carry the `gr-` prefix (R-NAME-2), short for git-reflector:
  `crates/lib/repo-url` holds `gr-repo-url`. The binary keeps the project's full name,
  `git-reflector`, the one exception to the shared prefix.
- Data types do no I/O. Types that hold data, such as those in `gr-config`, `-policy`,
  `-repo-url`, `-audit-log`, `-ssh-core`, `-ssh-client-core`, `-control-state` and
  `-control-http-types`, don't touch the file system, the
  clock, the environment or the network; the code that uses them does, and passes in what they
  need.
- The configuration stops at the bringups. `gr-config` holds the configuration: one value to a
  key, the same however a file spells it, and one that is right on its own. The ways a key can
  be written stay inside the small type that reads it, built of the `gr-serde-*` crates: a
  value read by the form it has (`-shaped`), a table that is a certain key with its value or
  else another table (`-key-or`), one value or a list (`-one-or-many`), text read as what it
  says (`-parsed`). Nothing made of
  a configuration is kept in it: a `-bringup` crate takes the parts it needs and makes its own
  runtime value of them, as `gr-policy-bringup` makes the policy, looking up what the rules
  name, and `gr-ssh-server-bringup` the server's parameters. Putting included files into a
  configuration is `gr-config-build`'s, which reads nothing, and reading the files is
  `gr-config-loader`'s. A command that goes by a configuration loads it with
  `gr_config_bringup::load`, which refuses one the server wouldn't take.
- Setup lives in bringup crates. A `-bringup` crate takes configuration types, makes the runtime
  values and spawns the tasks; `gr-bringup` chains the others in startup order. The
  crates that do the work, such as `gr-ssh-server` and `gr-ssh-client`, hold no setup and don't
  depend on `gr-config`, and the binary holds the command line and what each subcommand prints.
- A subsystem owns the trait for what it reports. The server's events are
  `gr_ssh_server::Metrics` and the reloader's are `gr_config_reload::Metrics`, each with only its
  own events, so no part can report another's; a recorder such as the one in
  `gr-metrics-prometheus` implements them all. A new subsystem that reports events gets a trait
  of its own, not a method on a shared one.
- A crate's prelude is imported whole, as preludes are meant to be, an exception to R-USE-1:
  `use mitsein::prelude::*;` in each module that needs it, then `Vec1` and `Slice1` by their bare
  names, not `mitsein::vec1::Vec1` or `mitsein::prelude::Vec1`.
- `unsafe` lives in a crate of its own. The workspace denies it; where a platform leaves no
  other way, a small crate that does nothing else holds it behind functions that are safe to
  call, with each block's reasoning beside it: `gr-windows-sid`, `gr-launchd-sockets`. Each
  function with `unsafe` in it says so with its own `#[expect(unsafe_code, reason = "…")]`; the
  crate declares no lint of its own (R-LINT-1). A crate that does the work never has any.
- Nothing is specific to VMs. The reflector serves clients, which log in as identities; a client
  can be another host, a container, a VM or a CI job.
- Comments, docs and commit messages describe in the indicative mood: "Maps the path", not "Map
  the path".

## Checks

A change is done when all of these pass, with every warning an error:

```sh
CARGO_BUILD_WARNINGS=deny cargo clippy --locked --workspace --all-targets
cargo test --locked --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --document-private-items --no-deps
cargo fmt -- --check
taplo format --check
cargo sort --check --workspace --grouped
cargo shear
typos
cargo deny check
shellcheck install.sh build-utils/archive-binaries build-utils/homebrew-formula \
  crates/lib/e2e/src/*.sh crates/lib/e2e/tests/*.sh
hadolint crates/lib/e2e/images/*.Dockerfile
```

A cargo command is for the whole workspace, with `--workspace`, and never for a package of it: `-p`
and `--package` are not used, by hand, in a script, in a Dockerfile, in CI or in what a message
tells someone to run. A build of one package has its dependencies with other features than the
workspace's, so it is another build, with a cache of its own. What is to be less than all is said
another way: a test by its name, `cargo test --locked --workspace signed_push`, or a target with
`--test` or `--bin`.

The last two are for the shell scripts and the Dockerfiles, which are files of their own, and
not text in Rust code, so that these see them: a script or a Dockerfile a test needs is put in a
file and taken in with `include_str!`.

A bug in the server, the relay or the upstream client gets a regression test in
`crates/lib/testkit/tests`, which runs the real server against a fake upstream and a client that
can send anything (`gr_testkit::Scenario`). A bug in how the reflector starts, reloads or stops
gets one in `crates/lib/bringup/tests`, which brings a whole reflector up from files.

Changes to the server, the upstream client, the configuration, the command line, SSH algorithms or
keys, the service commands, or how the reflector stops on a signal also need the end-to-end tests:
`GR_E2E=true cargo test --locked --workspace` (Docker required). They run on the host and what they
test runs in Docker, each test in a throwaway container of its own, so one runs by its name. A new
scenario is a test in `crates/lib/e2e/tests`.

The tests that need only a world (`access`, `lifecycle`, `operations`) also run with the world on
the host, in a directory of its own and without root, for a build that runs in no Linux container:
`GR_E2E_ON_HOST=true cargo test --locked --workspace`, which is how a macOS build is tested end to
end. A test of these reaches what it needs through its `World` (`world.at`, `world.upstream`,
`world.metrics_port`, `world.sh_within`, `world.mode`), and names no path, port or tool that only a
container has.

An end-to-end test that can't run in a container, and changes the machine it runs on instead, never
runs on `GR_E2E=true`. Each such test has an environment variable of its own, named after what it
does, and starts with `gr_e2e::alters_host("GR_E2E_…")`: asking for one asks for no other. The ones
there are so far are the service tests against a real launchd, which changes to the service commands
also need where a Mac is at hand: `GR_E2E_LAUNCHD_SERVICE=true cargo test --locked --workspace
--test launchd`, on the Mac.
