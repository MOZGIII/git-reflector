# git-reflector

A **git proxy** for git over SSH. It gives **identities** (other hosts, containers, VMs, CI jobs,
…) git access to exactly the repositories you allow. Upstream it uses **credentials only the host
holds**: keys in your SSH agent, or key files. Identity keys are never added to GitHub or GitLab;
they work only against the reflector. A client is anything that connects with an identity's key,
on this machine or another.

Unlike an SSH jump host or port forward, the reflector is the endpoint clients log in to. It runs
only the git services (fetch, clone, archive, push), checks each request against its policy, and
relays the git protocol to the upstream over a connection of its own.

```
identity (client)                   git-reflector (host)                          upstream
─────────────────                   ────────────────────                          ────────
git clone ssh://git@gw:2222/github/myorg/backend
  └─ own key ──────────────────────▶ 1. key → identity            [identities]
                                     2. path → upstream repo      [[rewrites]]
                                     3. identity × repo → allowed? which credential?   [[repositories]]
                                     4. on push: check refs (push_refs, allow_delete)
                                     5. connect with credential ──▶ git@github.com:myorg/backend
                                        (agent key / key file)      host key checked per [hosts]
```

- **Unmodified tooling.** To a client the reflector is an ordinary git-over-SSH host: `git`, shell
  aliases, libgit2- and Go-based clients, SSH built into agent apps. Nothing is installed or patched on
  the identity side; its remotes point at the reflector.
- **One self-contained binary**, with its own SSH server and client: no dependency on the system
  `sshd` or `ssh`, or on `~/.ssh/config`.
- **Host credentials stay on the host.** The SSH agent (`SSH_AUTH_SOCK`; on Windows the OpenSSH agent
  pipe or Pageant) only signs the upstream login, and is never exposed to identities.
- **Policy:** read-only or read-write per repository, ref patterns a push may change, no ref
  deletion unless allowed. The first matching rule wins, and nothing is allowed unless a rule allows
  it. A push with one refused ref update is refused whole.
- **Upstream hosts are configured, not built in.** Each entry under `[hosts]` pins a host's SSH keys and
  says how it treats paths. The starter config has entries for github.com, gitlab.com and
  bitbucket.org; other hosts can use a `known_hosts` file.
- **Live config.** The config is read again for each connection, so keys, rewrites and rules change
  without a restart.
- **Limits.** `[limits]` caps the open connections in total (512) and per identity (64), and
  disconnects a client that hasn't logged in within 30 seconds.
- **Audit log.** One JSON line per request: identity, repository, rule, credential, decision, refs
  pushed, exit status. It can be rotated by renaming it, as logrotate does by default: the
  reflector notices and starts a new file.

## Quick start

```bash
git-reflector init                  # writes a starter config and generates the reflector's host keys
git-reflector agent-keys            # fingerprints of the keys in your SSH agent
git-reflector identities add dev-box dev-box.pub   # a client's public key, as identity dev-box
$EDITOR ~/.config/git-reflector/config.toml   # add identities, credentials, rewrites and repositories
git-reflector validate
git-reflector check dev-box /github/myorg/backend write --ref refs/heads/main
git-reflector serve                 # or just `git-reflector`
```

The config can be JSONC (JSON with comments and trailing commas, in a `.json` or `.jsonc` file),
TOML (`.toml`) or YAML (`.yaml` or `.yml`); the file's extension says which. It lives in the OS config
directory (`~/.config/git-reflector/` on Linux, `~/Library/Application Support/git-reflector/` on
macOS, `%APPDATA%\git-reflector\` on Windows), where the first of `config.json`, `config.toml`,
`config.yaml`, `config.yml` and `config.jsonc` is used, with a warning about any later ones.
`-c FILE` or `GIT_REFLECTOR_CONFIG` names a file instead. `init` writes a TOML starter config.

For example, in TOML:

```toml
listen = "192.0.2.10:2222"
audit_log = "audit.jsonl"

[identities]
dev-box = ["ssh-ed25519 AAAA… dev-box"]
ci-runner = ["ssh-ed25519 AAAA… ci"]

[upstream_credentials]
me         = [{ agent = "SHA256:…" }]               # one key from the SSH agent
any-agent  = [{ agent = "*" }]                      # any key in the agent
lib-deploy = [{ key_file = "~/.ssh/deploy_their_lib" }]
me-or-file = [{ agent = "SHA256:…" }, { key_file = "~/.ssh/id_ed25519" }]   # tried in order

[hosts."github.com"]
case = "insensitive"      # paths match regardless of case
leading_slash = "ignored" # `host:path` and `host:/path` are the same repository
keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]

[[rewrites]]
path = "/github/*"
url = "git@github.com:*"

[[repositories]]
identities = ["dev-box"]
url = "git@github.com:myorg/backend"
allow = "rw"
push_refs = ["refs/heads/agent/*"]
upstream_credential = "me"

[[repositories]]
identities = ["dev-box", "ci-runner"]
url = "git@github.com:someone/their-lib"
allow = "ro"
upstream_credential = "lib-deploy"
```

Each credential name maps to a list, tried in order on one upstream connection until a login
works. Hosts limit the attempts per connection (GitHub gives up after about six keys), and
`agent = "*"` counts every key in the agent.

Repository patterns: `*` and `?` match within one path segment, and a final `**` matches any depth
(for GitLab subgroups). `push_refs` globs match across `/`.

Paths match exactly, case and leading `/` included, unless the host's entry under `[hosts]` says otherwise. Set
`case = "insensitive"` for every host that ignores case: with exact matching, a client that spells a
path in another case slips past the rules written for that path and may hit a broader one.

A host with `keys` must present one of them, and `known_hosts` doesn't count for it. A host without
keys is checked against the `known_hosts` file, if one is configured, and refused otherwise.

A `[hosts]` key is a host, or a host and port: `[hosts."git.example:2222"]` applies to that port
only, and wins over `[hosts."git.example"]` there.

The reflector's own SSH host keys are `host_keys`: by default one Ed25519 key, generated on first
run. List several to serve clients that need another key type, or to rotate keys without breaking
clients' `known_hosts`. A missing key is generated, of the type its file name says, as in
OpenSSH's `ssh_host_ed25519_key`, `ssh_host_ecdsa_key` and `ssh_host_rsa_key`.

## Running as a service

`git-reflector service install` runs the reflector as a service of your own user, with the
configuration it found or the one `--config` names, and starts it; `service status` and
`service uninstall` do what they say. Running `install` again updates the service.

- **Linux:** a systemd user unit, `~/.config/systemd/user/git-reflector.service`, logging to the
  journal (`journalctl --user -u git-reflector`). A user service doesn't get your login's
  `SSH_AUTH_SOCK`, so `install` writes the current one into the unit unless the configuration
  sets `agent`; it warns when the socket looks like it ends with your login. User services stop
  at logout unless lingering is on (`loginctl enable-linger`).
- **macOS:** a launchd agent, `~/Library/LaunchAgents/git-reflector.plist`, logging to
  `~/Library/Logs/git-reflector.log`.
- **Windows:** not supported yet.

## On each client

1. Give it its own key pair, and add the public key to an identity:
   `git-reflector identities add dev-box dev-box.pub`. That keeps the rest of the configuration
   file, comments included, as it is; in a YAML configuration, it prints the lines to add.
2. Trust the reflector: `git-reflector host-key "[192.0.2.10]:2222" >> ~/.ssh/known_hosts` (run
   it on the reflector's host, then copy the lines over, one per host key).
3. Point git at the reflector, in one of two ways:
   - Use remotes that name it: `ssh://git@192.0.2.10:2222/github/myorg/backend.git`.
   - Keep the upstream URLs, and let git rewrite them. On the reflector's host,
     `git-reflector client-git-config --host 192.0.2.10` prints `git config --global` commands that
     reverse the `[[rewrites]]` with `insteadOf` rules, for every spelling of each upstream
     (`git@github.com:`, `ssh://git@github.com/`, …). Run them on the client, and
     `git clone git@github.com:myorg/backend` goes through the reflector. Running them again
     changes nothing. They need git 2.30 or later. With `--https`, `https://github.com/…` URLs
     go through the reflector too, which assumes the host serves the same paths over HTTPS as
     over SSH, as the big forges do.

## Layout

| Crate | Role |
|---|---|
| `crates/bin/git-reflector` | The command line: `serve`, `init`, `validate`, `check`, `host-key`, `agent-keys`, `identities`, `service`, `client-git-config`. |
| `crates/lib/repo` | Repository URLs (`user@host:path`, `ssh://…`), URL prefixes, patterns, globs. |
| `crates/lib/policy` | Identities, rewrites, access rules, push rules. |
| `crates/lib/config` | The configuration's data model (`file`), its checks and warnings. |
| `crates/lib/config-loader` | Finding and reading the configuration file; the starter config. |
| `crates/lib/push` | Push inspection: holds a push back until every ref update is allowed. |
| `crates/lib/upstream` | The SSH client to upstreams: host key checks, agent and key-file logins. |
| `crates/lib/server` | The SSH server for identities, and the relay to the upstream. |
| `crates/lib/audit` | Audit log entries, and the interface an audit log implements. |
| `crates/lib/audit-file` | The audit log kept in a file, which follows log rotation. |

## Build

Release builds go through [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), so the
Linux binaries need nothing newer than glibc 2.17:

```bash
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17
cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.17
```

CI installs the Zig and cargo-zigbuild versions pinned in `build-utils/zig-release-asset` and
`build-utils/cargo-zigbuild-release-asset`, and checks each download against the SHA-256 pinned
there.
macOS and Windows build for the runner's own target.

## Test

`cargo test` runs the unit tests. `test/e2e.sh [binary]` runs the whole path: stock `git` and `ssh` →
reflector → an OpenSSH upstream, logged in through a real `ssh-agent`. It covers clone, fetch,
protocol v0 and v2, shallow clones, pushes, ref rules, deletions, key-file credentials, a wrong agent
key, known_hosts and pinned host keys, case-sensitive paths, no shell, exec, forwarding or sftp, path
and quote injection, live config reload and the audit log. It needs root and adds a user `up`, so
`test/e2e-in-docker.sh [binary]` runs it in a throwaway Debian container.

## Scope and limits

- SSH only; HTTPS remotes are out of scope for now.
- Force-push protection is left to the upstream (branch protection). The reflector never sees the
  object graph.
- Signed pushes (`git push --signed`) are refused on repositories with ref rules.
- Upstream host certificates aren't supported, only plain host keys.
- If the agent asks for confirmation on every use (1Password, `ssh-add -c`, hardware keys), every
  fetch and push through the reflector prompts.
