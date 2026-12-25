<h1 align="center"><img src="assets/hero.svg" width="720" alt="git-reflector"></h1>

A **git proxy** for git over SSH. It gives **identities** (other hosts, containers, VMs, CI jobs,
…) git access to exactly the repositories you allow. Upstream it uses **credentials only the host
holds**: keys in your SSH agent, or key files. Identity keys are never added to GitHub or GitLab;
they work only against the reflector. A client is anything that connects with an identity's key,
on this machine or another.

Unlike an SSH jump host or port forward, the reflector is the endpoint clients log in to. It runs
only the git services (fetch, clone, archive, push), checks each request against its policy, and
relays the git protocol to the upstream over a connection of its own.

```
identity (client)              git-reflector (host)                        upstream
─────────────────              ────────────────────                        ────────
git clone ssh://git@gw:2222/github/myorg/backend
  └─ own key ─────────────────▶ 1. key → identity         [identities]
                                2. path → upstream repo   [[rewrites]]
                                3. allowed? credential?   [[repositories]]
                                4. on push: check each ref  push = [...]
                                5. connect ───────────────▶ git@github.com:myorg/backend
                                   with the credential      host key checked per [hosts]
```

- **Unmodified tooling.** To a client the reflector is an ordinary git-over-SSH host: `git`, shell
  aliases, libgit2- and Go-based clients, SSH built into agent apps. Nothing is installed or
  patched on the identity side; its remotes point at the reflector.
- **One self-contained binary**, with its own SSH server and client: no dependency on the system
  `sshd` or `ssh`, or on `~/.ssh/config`.
- **Host credentials stay on the host.** The SSH agent only signs the upstream login, and is never
  exposed to identities.
- **Policy.** Per repository, whether an identity may fetch, and for each ref what a push may
  do to it: create it, move it, delete it. Nothing is allowed unless a rule allows it, and a
  push with one refused ref update is refused whole.
- **Post-quantum.** Hybrid ML-KEM key exchange on every connection, and ML-DSA keys, working with
  OpenSSH 10.6 and later.
- **Live config.** Edits apply without a restart, and the reflector reads nothing from disk
  between reloads.
- **Audit log.** One JSON line per request.
- **Metrics.** For Prometheus, on a listener of its own, off unless asked for.
- **Control API.** What it is doing now, ending a transfer, and confirming requests that a rule
  wants confirmed, over HTTP on a local socket.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/MOZGIII/git-reflector/master/install.sh | sh
```

That downloads the latest release's binary for this machine, checks it against the checksum the
release has for it, and puts it in `~/.local/bin`, as the user who runs it: nothing is run as
root. There are binaries for Linux on x86-64 and on ARM, with glibc 2.17 or later, and for macOS
on Apple silicon. [`install.sh`](install.sh) goes by these, from the environment:

- `GIT_REFLECTOR_VERSION`: the release to install, as its tag says it, such as `v1.2.3`.
- `GIT_REFLECTOR_INSTALL_DIR`: where the binary goes.
- `GIT_REFLECTOR_RELEASES`: where the releases are downloaded from, for a mirror.

Running it again installs the latest release over the one that is there. Each release has the
archives the script takes, and a `.sha256` beside each, for installing by hand; that is the way
on Windows.

With [cargo-binstall](https://github.com/cargo-bins/cargo-binstall), which takes the binary
of the release that the version in the repository names, and builds it where there is none
for the machine:

```bash
cargo binstall --git https://github.com/MOZGIII/git-reflector git-reflector
```

With Homebrew, on macOS on Apple silicon and on Linux:

```bash
brew install MOZGIII/tap/git-reflector
```

The formula installs the same binaries. The tap writes it for a release, with a workflow of
its own that a release here asks for, or that is started by hand. `git-reflector service
install` runs the reflector as a service; `brew services` doesn't.

## Quick start

```bash
git-reflector init                  # writes a starter config and generates the host keys
git-reflector agent-keys            # fingerprints of the keys in your SSH agent
git-reflector identities add dev-box --key-file dev-box.pub   # a client's public key, as identity dev-box
$EDITOR "$(git-reflector config-path)"             # credentials, rewrites and repositories
git-reflector validate
git-reflector check-policy dev-box /github/myorg/backend write --ref refs/heads/main
git-reflector check-policy dev-box /github/myorg/backend write --ref refs/heads/main --change delete
git-reflector serve                 # or just `git-reflector`
```

## Configuration

The config can be JSONC (JSON with comments and trailing commas, in a `.json` or `.jsonc` file),
TOML (`.toml`) or YAML (`.yaml` or `.yml`); the file's extension says which. It lives in
`~/.git-reflector/`, where the first of `config.json`, `config.toml`, `config.yaml`,
`config.yml` and `config.jsonc` is used, with a warning about any later ones. The OS config
directory is looked in too, after that one, for a configuration that is kept there:
`~/.config/git-reflector/` on Linux, `~/Library/Application Support/git-reflector/` on macOS
and `%APPDATA%\git-reflector\` on Windows. `-c FILE` or `GIT_REFLECTOR_CONFIG` names a file
instead. `init` writes a TOML starter config, in `~/.git-reflector/`. `config-path` prints the
path of the file in use, and with `--default` the path a new one goes to.

A configuration that is wrong is refused by every command that goes by one, as it is by the
server. What is wrong with a value is said with the key it is at, with the keys and the places
in lists that lead there, counted from 0, as in `rewrites[1]: …` and
`upstream_credentials.me[0]: …`, and with where that is in the file, as the format's parser
says it. What a rule names that there is none of is said by the rule, as in
`repositories[2]: unknown identity "bob"`. `validate` checks all of it, with the files the
configuration names.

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
keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]

[[upstream_paths]]
url = "git@github.com:**"
mode = "forge"            # or "filesystem", for a git server over a file system

[[rewrites]]
path = "/github/*"
url = "git@github.com:*"

[[repositories]]
identities = ["dev-box"]
url = "git@github.com:myorg/backend"
upstream_credential = "me"
push = ["refs/heads/agent/*"]      # may push to these refs, and fetch

[[repositories]]
identities = ["dev-box", "ci-runner"]
url = "git@github.com:someone/their-lib"
upstream_credential = "lib-deploy"  # no `push`: read-only
```

### Identities

An identity is a name with the public keys of whoever logs in as it, and a key is of one
identity. The keys can be in other files as well, and identities can be in other files
themselves:

```toml
identities_from = "teams/identities.toml"   # or a list of files

[identities]
dev-box = ["ssh-ed25519 AAAA… dev-box"]
ci = [
  "ssh-ed25519 AAAA… ci-1",
  { keys_from = "keys/ci.pub" },            # or a list of files
]
```

A file that `keys_from` names holds keys, and how it is read goes by its extension. One with
an extension of a configuration format, `.json`, `.jsonc`, `.yaml`, `.yml` or `.toml`, is a
list of keys, or a table with the list as its `keys`, which is how TOML says one. Any other
is read as `authorized_keys` is: a key to a line, with empty lines and those that start with
`#` left out. A line with options before its key is refused, as the reflector goes by none of
them.

A file that `identities_from` names holds `identities`, written as here, and
`identities_from` for files of more, and nothing else. An identity that more than one file
has is one identity with the keys of each, and a key that two identities have is refused,
with the files that list it. A path is relative to the file that names it, files of
identities go eight deep at most and none comes back to itself, and a change to any of these
files is picked up as a change to the configuration is.

The `identities` commands edit these by an identity's name, for a script as well as by hand:

```bash
git-reflector identities add ci --key "ssh-ed25519 AAAA… ci-2"   # more keys for it, or a new identity
git-reflector identities set ci --key-file keys/ci.pub           # these keys, in place of those listed
git-reflector identities remove ci --key SHA256:…                # one key, by its line or fingerprint
git-reflector identities remove ci                               # the identity
```

Each writes to the configuration file itself, or with `--file` to a file of identities it
names, and changes what that one file lists: `set` and `remove` leave what other files list
for the identity. The file is checked with the whole configuration before it is written, so an
identity that a rule still names isn't taken out, and a configuration the server wouldn't take
is put right first.

### Upstream credentials

Each credential name maps to a list, tried in order on one upstream connection until a login
works. Hosts limit the attempts per connection (GitHub gives up after about six keys), and
`agent = "*"` counts every key in the agent. The agent is `SSH_AUTH_SOCK`, or on Windows the
OpenSSH agent pipe or Pageant, unless `agent` names another.

### Repositories and paths

The first `[[repositories]]` rule that matches decides. In repository patterns, `*` and `?` match
within one path segment, and a final `**` matches any depth (for GitLab subgroups). A rule is
for the repositories of one pattern, `url`, or of several, `urls`, when the same identities
get the same of each:

```toml
[[repositories]]
identities = ["dev-box"]
urls = ["git@github.com:myorg/backend", "git@github.com:myorg/frontend"]
upstream_credential = "me"
push = true
```

A repository URL is `user@host:path` or `ssh://user@host[:port]/path`; `git+ssh://` and
`ssh+git://` are read as `ssh://`. In a pattern, `*` in the place of the user matches any
user: `*@github.com:myorg/*`. The host and the port are always as written.

A rule lets its identities fetch, and push nothing, unless it says otherwise:

- `fetch = false` takes fetching away, for a write-only rule. A push begins with the upstream
  listing its refs, so such an identity still sees ref names and commit ids, and gets no
  objects.
- `push = true` lets them push anything to any ref.
- `push = [...]` says what they may push, by ref. The first entry that is for a ref says what
  may be done to it, and a ref that none is for can't be pushed to.

```toml
push = [
  { refs = ["refs/heads/main"], create = false, delete = false },  # moved, and no more
  { refs = ["refs/tags/*"], write = false },                       # deleted, and no more
  { refs = ["refs/heads/release/*"], readonly = true },            # not pushed to at all
  "refs/heads/*",                                                  # anything, the rest
]
```

An entry is a glob over refs, which a push may then create, move and delete, or a table with
`refs` that takes some of that away: `create = false`, `update = false`, `delete = false`, or
`write = false` for both of the first two. `readonly = true` takes all of it away, and so takes
its refs out of what an entry after it is for: above, the release branches are under
`refs/heads/*` and can't be pushed to. Ref globs match across `/`. A push says of each ref
whether it creates, moves or deletes it, and the upstream holds it to that; the reflector
can't tell a move that loses commits from one that doesn't, since it never has the commits.
A push with one refused ref is refused whole. An empty `push` list, an entry for no refs, and
an entry or a rule that allows nothing are errors.

Rules that would say the same of what may be pushed can share it as a preset, a list of
entries under a name in `[push_presets]`:

```toml
[push_presets]
branches-only = [
  { refs = ["refs/heads/main", "refs/heads/master"], readonly = true },
  "refs/heads/*",
]

[[repositories]]
identities = ["dev-box"]
urls = ["git@github.com:myorg/backend", "git@github.com:myorg/frontend"]
upstream_credential = "me"
push.preset = "branches-only"
```

`push.preset = "..."` is the preset as it is, which is TOML's short way to write the table
`push = { preset = "..." }`; YAML and JSONC write that table their own way. As an entry of a
list, `push = ["refs/tags/*", { preset = "branches-only" }]`, the preset's entries go in that
entry's place, so what comes before them in the list is looked at first. A preset is made of
entries of its own and names no other. The starter configuration has `branches-only`.

Rules can be kept in other files, which an entry of `repositories` includes:

```toml
[[repositories]]
include = "team-a.toml"                 # or a list: ["team-a.toml", "team-b.yaml"]
```

The rules of an included file go where the entry is, in the file's order, so what is before
the entry is looked at first and what is after it last. An included file holds `repositories`
and nothing else: its rules name the identities, credentials and push presets of the
configuration file. It can include files in turn, eight files deep at most, and a file that
comes to include itself is refused, with the files that lead there named. A path is relative
to the file that names it, a file's format is the one its extension names, whichever the
including file's is, and a change to any of them is picked up as a change to the configuration
is. `check-policy` names a rule by the file it is written in; the audit log has its place
among all the rules, in the order they are looked at.

The `repositories` commands show and edit the rules as the files write them, for a script as
well as by hand. A rule has too many parts for flags, so one is given as JSON, as a JSON
configuration would write the entry, whatever format the file is in:

```bash
git-reflector repositories show                      # every rule, in the order they are looked at
git-reflector repositories insert --json '{"identities":["dev-box"],"url":"git@github.com:myorg/docs","upstream_credential":"me"}'
git-reflector repositories insert --json-file rule.json --before --deciding dev-box git@github.com:myorg/docs
git-reflector repositories replace --index 2 --json-file rule.json
git-reflector repositories remove --match '{"url":"git@github.com:myorg/docs"}'
```

`show` prints JSON: each entry with its `file` and its `index`, its place among that file's
`repositories`, counted from 0. `insert` puts an entry at the end of the list, or `--first`, or
`--before` or `--after` another; since the first rule that matches decides, where a rule goes
is part of what it means. `replace` and `remove` are about one entry, which is named in one of
three ways:

- `--index N`: the entry at that place. With `--expect '<json>'` it has to be that entry, as
  the file writes it, or nothing is done: a place means another entry once the file has
  changed.
- `--match '<json>'`: the one entry that says all of the JSON, each key with that value as the
  file writes it. None or several is an error that names them.
- `--deciding <identity> <url>`: the rule that decides what that identity may do with that
  repository, in whichever file it is.

`--file` names the file to edit, the configuration file or one it includes, which is the
configuration file unless `--deciding` finds the rule in another. As with `identities`, the
rest of the file stays as it is, comments included, a YAML file is not edited, and nothing is
written unless the whole configuration is one the server would take: a rule that names an
identity, a credential or a preset there isn't is not put in.

### What kind of upstream a repository is on

A client chooses how it spells a repository's path, and the upstream decides which repository
a spelling opens. The reflector's rules sit between the two, so a rule has to cover every
spelling that opens its repository: one it misses goes by a later, broader rule.

How spellings count depends on what the upstream is, which `[[upstream_paths]]` says for the
repositories its `url` pattern covers. The first entry that covers a repository holds for it,
and every rewrite has to lead to repositories some entry covers: the reflector doesn't guess.

```toml
[[upstream_paths]]
url = "git@github.com:**"
mode = "forge"

[[upstream_paths]]
url = "ssh://git@git.example/srv/git/**"
mode = "filesystem"
case = "sensitive"
```

- `mode = "forge"`: the upstream names repositories and has no file system to show, so a
  leading `/` in a path makes no difference: `host:org/repo` and `ssh://host/org/repo` are one
  repository. The starter config says it for github.com, gitlab.com and bitbucket.org.
- `mode = "filesystem"`: a git server over a file system. `host:path` is under the login
  directory, and `host:/path` (also `ssh://host/path`) is under the root.
- `case = "sensitive"`: two paths that differ only by case are two repositories. Without it,
  on either kind of upstream, case makes no difference to which rule matches. That is the safe
  guess, since where case does count it only makes such repositories share their rules. Say
  it only where they need rules of their own.

- `git_suffix = "significant"`: `x` and `x.git` are two repositories. Without it they are one,
  as on a forge, and as a git server over a file system has it when only one of them exists:
  asked for `x`, it serves `x.git`. Say it only for an upstream that has both, since anywhere
  else it lets a request for `x` past the rule for `x.git`. Where the suffix counts, it is part
  of the name, and wildcards match it as they match the rest: `org/*` covers `org/x` and
  `org/x.git`, and `org/*.git` only the names with the suffix. A `**` takes names with the
  suffix too, so a pattern with `.git` after it, such as `org/**.git`, is refused.

An upstream that is itself a proxy, such as another reflector, may be a forge under one prefix
and a file system under the next, which is why this is said by URL pattern and not by host.

### Upstream hosts

Nothing about any host is built in: each entry under `[hosts]` pins the host's SSH keys. The
starter config has entries for github.com, gitlab.com and bitbucket.org. A host with `keys`
must present one of them, and `known_hosts` doesn't count for it. A host without keys is
checked against the `known_hosts` file, if one is configured, and refused otherwise.

A `[hosts]` key is a host, or a host and port: `[hosts."git.example:2222"]` applies to that port
only, and wins over `[hosts."git.example"]` there.

### Host keys

The reflector's own SSH host keys are `host_keys`: in the starter config an ML-DSA-87 key with
P-384, an ML-DSA-44 key with Ed25519 for clients with OpenSSH 10.6 or later, and an Ed25519 key for
the rest, generated on first run. List others to serve clients that need another key type, or to
rotate keys without breaking clients' `known_hosts`. A missing key is generated, of the type its
file name says, as in OpenSSH's `ssh_host_ed25519_key`: `mldsa44`, `mldsa87`, `ed25519`, `ecdsa` or
`rsa`. An ECDSA key is over P-384, or over the curve its name has too, `p256`, `p384` or `p521`, as
in `ssh_host_ecdsa-p521_key`.

### Key exchange and algorithms

Every SSH connection, client to reflector and reflector to upstream, prefers a post-quantum hybrid
key exchange: `mlkem1024nistp384-sha384` with a peer that has it, then `mlkem768x25519-sha256`, as
OpenSSH 10 does by default, or `sntrup761x25519-sha512` for older OpenSSH. A peer with none of
them gets a classical one, over P-384 or P-521 before Curve25519, and never Diffie-Hellman over a
finite field. With `key_exchange = "post-quantum-only"` the reflector takes nothing but the
hybrids, so a peer without a post-quantum key exchange can't connect: that is the setting that
leaves no classical fallback. Ciphers have 256-bit keys: AES-256-GCM, then ChaCha20-Poly1305,
then AES-256-CTR. Host keys, client keys and upstream keys, in key files or in the SSH agent,
can be ML-DSA-44 with Ed25519 (`ssh-mldsa44-ed25519`) or ML-DSA-87 with P-384.

An upstream is asked for a host key of a type that is pinned for it or in `known_hosts` before
any other, and among those for a post-quantum one first: an upstream with an ML-DSA key and an
Ed25519 key is known by whichever of them is known here, and by the ML-DSA one if both are.

What the CNSA 2.0 suite names is ML-KEM-1024 for key exchange and ML-DSA-87 for signatures, and
of the curves P-384 and P-521; the NSA's advisory of December 2026 asks to look for what is
outside it. Here that is `mlkem1024nistp384-sha384` and an ML-DSA-87 key with P-384. OpenSSH 10.6
has neither, so a connection with it uses ML-KEM-768 with X25519 and an ML-DSA-44 key with
Ed25519: post-quantum, and not of that suite.

### Reload

The reflector loads its config again, with every file it includes or names, the files of rules, of
identities and of keys, the upstream key files and `known_hosts`, when one of those files changes
or, on Unix, on SIGHUP. A file that is a symlink is followed, so a change behind it counts too, as
does a swap of a symlink on the way, as when Kubernetes updates a mounted ConfigMap. Identities,
keys, rewrites and rules change without a restart; `listen`, `metrics_listen`, `control_socket`,
`host_keys` and `limits` take one, and a reload that finds one of them changed says so. A config
that fails to load leaves the one in use.

### Limits and the audit log

`[limits]` caps the open connections in total (512) and per identity (64), and disconnects a client
that hasn't logged in within 30 seconds. One connection runs at most 16 commands at once, which
isn't configurable. `upstream_timeout_seconds` (30) is how long an upstream gets to connect, to log
the reflector in, and to start a command; unlike the other limits it changes without a restart. The
largest values allowed are a million connections and a day.

`audit_log` gets one JSON line per request, written once the request is over: identity,
repository, decision (`allow`, `deny` or `error`), the rule and credential that applied, a reason
unless it went through, refs pushed, exit status. It can be rotated by renaming it, as logrotate
does by default: the reflector notices and starts a new file.

### Metrics

`metrics_listen = "127.0.0.1:9464"` serves metrics for Prometheus at `/metrics` on that address,
over plain HTTP. There is no login and no TLS, and the page names the identities and how much
each one does, so the address should be one only the scraper reaches. Without the key nothing
listens and nothing is counted. A change to it takes a restart.

| Metric | Labels | |
|---|---|---|
| `git_reflector_requests_total` | `service`, `decision`, `identity` | Requests that ended; `decision` is `allow`, `deny` or `error`, as in the audit log, and `service` is `none` for a command that names no git service |
| `git_reflector_request_duration_seconds` | `service` | Histogram of how long requests took |
| `git_reflector_connections_open` | | Client connections open now |
| `git_reflector_connections_total` | `result` | `accepted`, or `refused` for one over the limit |
| `git_reflector_logins_total` | `result` | `accepted`, `unknown_key`, `identity_over_limit` or `timed_out`; a client that offers several keys counts once for each |
| `git_reflector_upstream_connect_duration_seconds` | | Histogram of connecting and logging in to an upstream |
| `git_reflector_upstream_failures_total` | `reason` | `timed_out`, `unreached`, `host_key`, `login`, `not_started` or `vanished` |
| `git_reflector_relayed_bytes_total` | `direction` | `to_upstream` or `to_client` |
| `git_reflector_config_reloads_total` | `result` | `applied` or `failed` |
| `git_reflector_config_last_reload_timestamp_seconds` | | When the configuration in use was loaded |
| `git_reflector_build_info` | `version` | Always 1 |

No metric carries a repository: the audit log has those.

[`grafana/git-reflector.json`](grafana/git-reflector.json) is a Grafana dashboard for these
metrics: requests by decision, service and identity, their durations, connections and logins,
upstream connects and failures, relayed data and configuration reloads. It is imported as it is,
and asks for the Prometheus data source; it filters by job, instance and identity.

### Control API

`control_socket = "control.sock"` serves the control API on a Unix socket at that path, and
`control_socket = true` on one where a client looks without being told:
`git-reflector/control.sock` in the user's runtime directory (`$XDG_RUNTIME_DIR` on Linux), or
`~/.git-reflector/control.sock` where there is no such directory, as on macOS. It is served over
HTTP, to the user the reflector runs as and nobody else: the socket has mode 0600 and each
connection's user is checked. Without the key there is no socket, and a change to it takes a
restart.

On Windows the API is on a named pipe: `control_socket` names it if it starts with `\\.\pipe\`, and
any other path is turned into a pipe's name, the same way by the reflector and by its clients. The
pipe is for the user that runs the reflector and nobody else: its security names that user as its
owner and as the only one with access, whether the reflector runs elevated or not, so nobody else
can open it, and it refuses clients on other machines. Another user can still make a pipe of that
name while the reflector isn't running. The reflector then doesn't start, and a client checks that
the pipe it reached belongs to its own user before it sends anything. That side is built and
type-checked, and hasn't run on a Windows machine.

The reflector has one state document. It holds the transfers in progress (who asked, from
where, for which service and repository, since when, and how many bytes have gone each way) and
the settings the reflector runs from. Every change to the state has a revision, one more than
the change before.

It also holds the keys clients offered of late that belong to no identity, each with its
fingerprint, how often and when it was offered, and from where: the last 32, so that someone can
decide whether one should belong to an identity. Once the configuration file gives such a key
to an identity, it is off that list.

And it holds the requests the access rules refused of late: which identity asked for which
repository, whether to fetch, to push or both, how often and when, and from where. Each has its
reason: `unknown_repository` where no rule names the identity for the repository, and
`not_allowed` where one does and allows only the other of fetching and pushing. These are the
last 32 too, so that someone can decide whether a rule should allow one. Once the configuration
file has a rule that does, it is off that list; a request for a path that no rewrite maps names
no repository, and isn't on it.

And it holds the prompts: requests that wait for someone to say whether they may go ahead. An access
rule with `confirm = true` allows what it allows only once that is confirmed. Such a request waits,
for a minute at most (`confirm_timeout_seconds` under `[limits]`), as a prompt in the state with who
asks for what, and goes ahead or is refused by the first answer. It waits only while a client is
there that answers prompts, which a client says by opening the stream with `?prompts=true`; with
none, and with no control API at all, the request is refused at once. A client that answers prompts
says of each one that it has it, with `POST /prompts/{id}/seen`, as soon as it gets it. An open
stream doesn't show that its client still takes in what it is sent, so a prompt that no client says
this of within five seconds is closed as `unseen`, and its request refused as with nobody to ask,
without waiting out the minute.

The settings in the state are what the reflector runs by, as it made them of its configuration file
and the files that one includes: the identities and their keys, the access rules, the rewrites, the
upstream hosts and the lists of upstream credentials, which name keys and hold none. They are shown
as they hold, not as they were typed: a path is whole, a rewrite is as a file would say it, and a
rule has what a push preset it names says. The API shows them and changes none of them. The
reflector runs from its configuration file and nothing else, and reads it again when it changes;
what is to change goes into the file, by hand, by whatever manages it, or for a client's key with
`git-reflector identities add`.

| Request | |
|---|---|
| `GET /state` | The state as it is now, as one JSON snapshot |
| `GET /state/stream` | A snapshot, then every change, a JSON message to a line, for as long as the connection stays open |
| `DELETE /transfers/{id}` | Cuts a transfer off; the client is told, and the audit log records it as an error |
| `GET /state/stream?prompts=true` | The same stream, from a client that answers prompts |
| `POST /prompts/{id}/seen` | Says this client has the prompt and can answer it |
| `POST /prompts/{id}` | Answers a prompt, with `{"answer": "allow"}` or `{"answer": "deny"}` |
| `DELETE /unknown-keys/{id}` | Stops keeping an unknown key; offered again, it is kept again |
| `DELETE /access-refusals/{id}` | Stops keeping an access refusal; refused again, it is kept again |
| `GET /metrics` | The metrics, in the Prometheus text format, whether or not `metrics_listen` is set |
| `GET /openapi.json` | The API's description |

A client that applies the stream's changes to its snapshot in order holds the reflector's state.
One that sees a revision skipped, or the stream end, asks again and starts from the new
snapshot; a client 1024 changes behind is dropped for that. The `instance` in a snapshot names
one run of the reflector, and revisions and transfer names mean nothing across runs.

[`api/control.openapi.json`](api/control.openapi.json) is the same description, for clients not
built from this code. The `git-reflector control` subcommands use the API and print JSON: `state`,
`follow [--prompts]`, `terminate <id>`, `answer <id> allow|deny`, `forget-key <id>`,
`forget-refusal <id>`, `openapi` (the description a running reflector serves), and `metrics`; and
`curl --unix-socket control.sock http://localhost/state` reads it with no client at all.

What the state shows of unknown keys and access refusals is enough to act on with the commands
that edit the files: `identities add <name> --key "<the key>"` for a key, `repositories insert`
with a rule for an `unknown_repository`, and for a `not_allowed` one `repositories show
--deciding <identity> <repository>` to see the rule that decides, then `replace` it or `insert
--before` it. The reflector reads the files again, and what they now allow is off the lists.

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
- **Windows:** a Task Scheduler task named `git-reflector`, registered with `schtasks`, which
  takes no administrator. It starts when you log on, runs as you, so it has your SSH agent and
  your `git-reflector control` reaches it, and is started again a minute after it ends badly.
  It logs to `git-reflector\git-reflector.log` in your local application data, by the
  `--log-file` option, which any run of the reflector takes. The reflector runs under
  `conhost --headless`, so that it has a console and no window. Logging off stops it
  gracefully; `service uninstall`, and an `install` over a task that runs, end it at once, with
  transfers in progress cut. That side is built for Windows, and hasn't run on a Windows
  machine.

### Socket activation

The reflector serves on sockets that whatever started it listens on already, when it is handed
any. A socket is known by its name: `ssh` for the SSH server, `metrics` for the metrics,
`control` for the control API, which takes a Unix socket. What is handed down is used as it is,
in place of the configuration's `listen`, `metrics_listen` and `control_socket`; a socket for
the metrics or the control API turns that part on, and what isn't handed down is listened on as
the configuration says.

- **systemd's protocol** (`LISTEN_FDS`, `LISTEN_PID`, `LISTEN_FDNAMES`), from systemd or
  anything else that speaks it, on any Unix. A single socket with a name that isn't one of the
  three, or with none, is the SSH server's.
- **launchd** on macOS: the sockets under `Sockets` in the job's property list, by those names,
  one socket for a name.

`git-reflector service install --socket-activation` sets this up, with each socket where the
configuration says to listen. With systemd it writes `git-reflector.socket` beside the service,
and `git-reflector-metrics.socket` and `git-reflector-control.socket` if the configuration has
those; with launchd the sockets go into the agent's property list. The sockets are the service
manager's, so they stay open while the reflector restarts or is stopped: a client that comes
then waits for the reflector, or starts it, and isn't refused. An `install` without the option
takes the sockets away again. The addresses are written at install, so a change to them in the
configuration needs another `install`. The control socket the service manager makes is its
user's alone, like the one the reflector makes.

## On Windows

The reflector is the same program on Windows, with these differences:

- **Configuration:** in `.git-reflector` in your user directory, or in
  `%APPDATA%\git-reflector\`. Paths in it take `\` or `/`.
- **Private files:** a host key the reflector generates, and the audit log it makes, are for
  the user it runs as, the system and the administrators, whatever their directory would let
  others do. `icacls` sets that, before anything is in the file.
- **SSH agent:** the OpenSSH agent's pipe, or Pageant; there is no `SSH_AUTH_SOCK`.
- **Control API:** on a named pipe for the user the reflector runs as; see above.
- **Reload:** when the files change. There is no SIGHUP.
- **Stopping:** Ctrl-C, Ctrl-Break, closing the console window, logging off, and the system
  shutting down stop it gracefully.
- **Service:** a Task Scheduler task that starts when you log on; see above.
- **Socket activation:** there is none.

None of this has run on a Windows machine. The whole of it, the tests included, is built and
linked for Windows on Linux, and the parts that aren't Windows' own are what the tests on Linux
run.

## On each client

1. Give it its own key pair, and add the public key to an identity:
   `git-reflector identities add dev-box --key-file dev-box.pub`. That keeps the rest of the
   configuration file, comments included, as it is; in a YAML configuration, it prints the lines
   to add. The file holds a key to a line, as `authorized_keys` does, and `-` in its place is
   standard input; `--key "ssh-ed25519 AAAA… dev-box"` takes a key as it is, with no file. Either
   may be given more than once, and the keys are added together or not at all. A configuration
   the server wouldn't take is put right first: nothing is added to one.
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

## Build

Release builds go through [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), so the
Linux binaries need nothing newer than glibc 2.17:

```bash
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17
cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.17
```

CI installs the Zig and cargo-zigbuild versions pinned in `build-utils/zig-release-asset` and
`build-utils/cargo-zigbuild-release-asset`, and checks each download against the SHA-256 pinned
there. macOS and Windows build for the runner's own target.

## Test

`cargo test --workspace` runs the unit tests, and the tests in `crates/lib/testkit`, which drive the
real server in one process: a fake upstream each test scripts (one that ignores EOF, refuses the
command, closes without an exit status, turns every key down), and a client that sends what stock
`ssh` won't (data before a command, floods of requests, hand-built pushes, a connection that just
goes).

Property tests check the matchers, parsers and push inspector over generated inputs, and
`crates/lib/git-push-inspection/tests/git_agrees.rs` feeds thousands of generated command lists
to both the inspector and a real `git receive-pack`: git must read no ref update the inspector
didn't check.

`GR_E2E=true cargo test --workspace` runs the end-to-end tests along with the rest. The tests run on
the host and what they test runs in Docker: each test has a throwaway container of its own, so any
one runs by itself, as in `GR_E2E=true cargo test --workspace signed_push`, and all of them run side
by side. Without `GR_E2E=true`, or where there is no Docker, they say so and pass. They test the
workspace's debug build of the binary, which they build first, or the one `GIT_REFLECTOR_BIN` names;
it has to be one that runs on Debian. They are in `crates/lib/e2e/tests`:

- `access`, `lifecycle` and `operations` run the whole path: stock `git` and `ssh` → reflector →
  an OpenSSH upstream, logged in through a real `ssh-agent`. They cover clone, fetch, protocol v0
  and v2, shallow clones, pushes, signed pushes, ref rules, deletions, an identity's keys in a
  file, key-file credentials, a wrong agent key, known_hosts and pinned host keys, paths in
  another case, no shell, exec, forwarding or sftp, path and quote injection, live config reload,
  post-quantum-only key exchange, stopping, the limits, the metrics, the control API and the audit
  log.
- `post_quantum` checks post-quantum interop with OpenSSH 10.6 or later, in Debian sid, both
  ways: ML-DSA host and login keys, upstream logins from a key file and from `ssh-agent`, and
  ML-KEM key exchange.
- `service` runs `service install`, `status` and `uninstall` against a real systemd, as a user
  with a user manager of their own: the unit is valid and enabled, the reflector answers on its
  port, a second install restarts it, systemd restarts a killed one and stops it cleanly, and
  an uninstall leaves nothing behind. With `--socket-activation`, the sockets are systemd's,
  each part answers on the one it was handed, a client that comes while the reflector is
  stopped starts it, and an install without the option goes back. Its containers boot systemd,
  for which they get `CAP_SYS_ADMIN` and no AppArmor profile.

Where there is no Docker, or the binary is one that runs in no Linux container, such as a build for
macOS, `GR_E2E_ON_HOST=true cargo test --workspace` runs `access`, `lifecycle` and `operations` with
their worlds on the host itself, and skips the rest. A world is then a directory of its own under
`/tmp`, made new and for its user alone, with everything of the test in it. Its upstream is an
`sshd` the test starts as the user who runs it, without root, on a port of its own on 127.0.0.1,
with a configuration, a host key and a list of keys of its own: it lets in only the keys the test
made, each for git, for the repositories of that world, and nothing else. Nothing of the system's is
used or changed, and nothing of the user's is read: the programs the tests run get the world's
directory as their home and an environment with nothing of the user's agent or settings in it, and
`ssh` is told to leave the user's configuration alone. The `sshd` and the agent run as programs of
the test, so what ends the test ends them, and the directory goes with them; if the test is killed
outright, something that stands by each world takes it away within a second or two. The two switches
don't go together: it is one or the other.

A test that can't run in a container changes the machine it runs on, and is asked for by
itself, with a variable of its own: `GR_E2E=true` asks for none of them, and asking for one asks
for no other. There is one set: `launchd`, the service tests against a real launchd, for a Mac,
asked for with `GR_E2E_LAUNCHD_SERVICE=true`. They install the launch agent of the user who is
logged in, under the reflector's own name, so they refuse to run where one is installed
already, keep their configuration and their control socket in a directory of their own under
`/tmp`, run one at a time, and each takes away what it put in place when it ends. They cover
what `service` covers for systemd: install, status, restart, a clean stop, socket activation
and uninstall.

## Scope and limits

- SSH only; HTTPS remotes are out of scope for now.
- A signed push (`git push --signed`) goes through with its certificate, but the certificate's
  `pushee` names the reflector, where the client pushed, not the upstream.
- Upstream host certificates aren't supported, only plain host keys.
- If the agent asks for confirmation on every use (1Password, `ssh-add -c`, hardware keys), every
  fetch and push through the reflector prompts.

## Licence

git-reflector is free software, under the GNU General Public License, version 3 and no other:
[`LICENSE`](LICENSE) has its terms. It comes with no warranty. One crate of it is under the MIT
license instead, with its own [`LICENSE`](crates/lib/nonzero-duration/LICENSE):
`gr-nonzero-duration`, which is of use by itself.
