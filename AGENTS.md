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
```

A bug in the server, the relay or the upstream client gets a regression test in
`crates/lib/testkit/tests`, which runs the real server against a fake upstream and a client that
can send anything (`gr_testkit::Scenario`). A bug in how the reflector starts, reloads or stops
gets one in `crates/lib/bringup/tests`, which brings a whole reflector up from files.

Changes to the server, the upstream client, the configuration or the command line also need the
end-to-end tests, which run stock `git` and `ssh` against an OpenSSH upstream, each test in a
throwaway container of its own: `GR_E2E=1 cargo test -p gr-e2e` (Docker required), with a
debug build of the binary made first. A new scenario is a test in `crates/lib/e2e/tests`. Changes to SSH algorithms or keys also need
the post-quantum interop test against OpenSSH 10.6 or later: `test/pq-interop-in-docker.sh`.
Changes to the service commands, or to how the reflector stops on a signal, also need the service
test against a real systemd: `test/service-in-docker.sh`, and, where a Mac is at hand, the one
against a real launchd, run on the Mac: `test/service-macos.sh`.
