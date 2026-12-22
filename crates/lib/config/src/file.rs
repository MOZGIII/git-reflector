//! The configuration as written: what a configuration file holds, in whatever format, before
//! [`crate::Config::check`] checks it.

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The address the SSH server listens on.
    #[serde(default = "default_listen")]
    pub listen: std::net::SocketAddr,

    /// The SSH host keys of the reflector itself.
    #[serde(default = "default_host_keys")]
    pub host_keys: Vec<String>,

    /// Where to append the audit log, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub audit_log: Option<String>,

    /// The address to serve metrics on over HTTP, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub metrics_listen: Option<std::net::SocketAddr>,

    /// The local socket to serve the control API on, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub control_socket: Option<ControlSocket>,

    /// A `known_hosts` file with more upstream host keys.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub known_hosts: Option<String>,

    /// The SSH agent: a socket, a Windows named pipe, or `pageant`.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub agent: Option<String>,

    /// Which SSH key exchanges the reflector takes.
    #[serde(default)]
    pub key_exchange: KeyExchange,

    /// Limits on clients.
    #[serde(default)]
    pub limits: Limits,

    /// Identity names and their public keys, in OpenSSH form.
    #[serde(default)]
    pub identities: std::collections::BTreeMap<String, Vec<String>>,

    /// Named lists of upstream credentials, each tried in order.
    #[serde(default)]
    pub upstream_credentials: std::collections::BTreeMap<String, Vec<Credential>>,

    /// Upstream hosts, by host name or address as repository URLs spell it.
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, Host>,

    /// What may be pushed, under names that rules refer to in their `push`: lists of entries,
    /// as a rule's `push` is one, for rules that would say the same.
    #[serde(default)]
    pub push_presets: std::collections::BTreeMap<String, Vec<PushEntry>>,

    /// How upstreams treat repository paths, in order: the first entry whose `url` covers a
    /// repository says how its path is matched.
    #[serde(default)]
    pub upstream_paths: Vec<UpstreamPaths>,

    /// Rewrites from request paths to upstream URLs, in order.
    #[serde(default)]
    pub rewrites: Vec<Rewrite>,

    /// Repositories and who may use them how: access rules, in order.
    #[serde(default)]
    pub repositories: Vec<Repository>,
}

/// Limits on clients; each one left out takes its default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// How many client connections may be open at once.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub connections: Option<std::num::NonZeroUsize>,

    /// How many connections one identity may have open at once.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub connections_per_identity: Option<std::num::NonZeroUsize>,

    /// How long a client has from connecting to logging in.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub login_timeout_seconds: Option<std::num::NonZeroU64>,

    /// How long an upstream has to connect, to log the reflector in, and to start a command.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub upstream_timeout_seconds: Option<std::num::NonZeroU64>,

    /// How long a request that is to be confirmed waits for its answer.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub confirm_timeout_seconds: Option<std::num::NonZeroU64>,
}

/// Where the control API's socket is.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum ControlSocket {
    /// `true` for the place a client looks in without being told, `false` for nowhere.
    Default(bool),

    /// A path.
    Path(String),
}

/// The `listen` address when the file names none.
fn default_listen() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 2222))
}

/// The `host_keys` when the file names none.
fn default_host_keys() -> Vec<String> {
    vec!["host_ed25519_key".to_owned()]
}

/// An upstream credential: `agent`, or `key_file` with an optional `passphrase_env`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    /// `*` for any key in the agent, or the `SHA256:` fingerprint of one key.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub agent: Option<String>,

    /// A private key file in OpenSSH form.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub key_file: Option<String>,

    /// The environment variable that holds the key file's passphrase.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub passphrase_env: Option<String>,
}

/// An entry of `upstream_paths`: what kind of upstream some repositories are on, and with it
/// how their paths are treated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPaths {
    /// A pattern over the URLs of the repositories the entry is for.
    pub url: String,

    /// What kind of upstream they are on.
    pub mode: UpstreamMode,

    /// Whether the case of their paths counts; it doesn't if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub case: Option<Case>,

    /// Whether `x` and `x.git` are different repositories among them; they aren't if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub git_suffix: Option<GitSuffix>,
}

/// What kind of upstream repositories are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamMode {
    /// A forge, which names repositories and has no file system to show: a leading `/` in a
    /// path makes no difference.
    Forge,

    /// A git server over a file system: `host:path` is under the login directory, and
    /// `host:/path` is under the root.
    Filesystem,
}

/// What the reflector knows about one upstream host.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Where `case` was, before how paths are treated got a list of its own. Read so that a
    /// file that still has it can be told where it goes now.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub case: Option<Case>,

    /// Where `leading_slash` was, read for the same reason.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub leading_slash: Option<LeadingSlash>,

    /// Where `git_suffix` was, read for the same reason.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub git_suffix: Option<GitSuffix>,

    /// The host's SSH host keys, in OpenSSH form.
    #[serde(default)]
    pub keys: Vec<String>,
}

/// Which SSH key exchanges the reflector takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchange {
    /// Post-quantum hybrids first, then classical ones.
    #[default]
    PostQuantumFirst,

    /// Post-quantum hybrids only.
    PostQuantumOnly,
}

/// How a host treats the case of repository paths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Case {
    /// Case matters.
    #[default]
    Sensitive,

    /// Case doesn't matter.
    Insensitive,
}

/// Whether a leading `/` changes which repository a path names on a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeadingSlash {
    /// It does: `host:path` and `host:/path` are different repositories.
    #[default]
    Significant,

    /// It doesn't: they are the same repository.
    Ignored,
}

/// Whether a `.git` suffix changes which repository a path names on a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GitSuffix {
    /// It does: `x` and `x.git` can be different repositories.
    #[default]
    Significant,

    /// It doesn't: they are the same repository.
    Ignored,
}

/// A rewrite from request paths to upstream URLs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    /// The request path: `/name`, `/prefix/*`, or `/*`.
    pub path: String,

    /// A repository URL, or for a wildcard path a URL whose path is `*` or ends in `/*`.
    pub url: String,
}

/// An entry of `repositories`: an access rule.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repository {
    /// The identities the rule is for.
    pub identities: Vec<String>,

    /// A pattern over the URLs of the repositories the entry is for, where it is one.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub url: Option<String>,

    /// Patterns over the URLs of the repositories the entry is for, in place of `url`, where
    /// they are several: the entry is for a repository that any of them matches.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub urls: Option<Vec<String>>,

    /// The name of the upstream credential list.
    pub upstream_credential: String,

    /// Whether the identities may fetch; they may if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub fetch: Option<bool>,

    /// What the identities may push; nothing if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub push: Option<Push>,

    /// Where a rule said read-only or read-write, before `fetch` and `push`. Read so that a
    /// file that still has it can be told what says it now.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub allow: Option<Permission>,

    /// Where a rule had the refs a push may change, read for the same reason.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub push_refs: Option<Vec<String>>,

    /// Where a rule said whether a push may delete refs, read for the same reason.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub allow_delete: Option<bool>,

    /// Whether someone is asked, through the control API, before a request the rule allows
    /// goes ahead; nobody is if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub confirm: Option<bool>,
}

/// What a rule lets its identities push.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum Push {
    /// `true` for anything to any ref, and `false` for nothing.
    Any(bool),

    /// What the preset of this name says.
    Preset(PresetRef),

    /// What may be done to which refs, in order: the first entry that is for a ref says what
    /// a push may do to it.
    Rules(Vec<PushEntry>),
}

/// An entry of a rule's `push`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum PushEntry {
    /// A glob over refs that a push may do anything to.
    Refs(String),

    /// The entries of the preset of this name, in this entry's place.
    Preset(PresetRef),

    /// Refs, and what a push may do to them.
    Rule(PushRule),
}

/// The name of one of the configuration's `push_presets`, said as a table with the one key
/// `preset`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "std::collections::BTreeMap<String, String>")]
pub struct PresetRef {
    /// The name.
    pub preset: String,
}

/// A table that names no preset: it has other keys than `preset`, or not that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected a table with the one key `preset`")]
pub struct NoPresetRefError;

/// Read from a table, and from nothing else: a list of one string is not a preset's name,
/// which is what a struct would also be read from.
impl TryFrom<std::collections::BTreeMap<String, String>> for PresetRef {
    type Error = NoPresetRefError;

    fn try_from(
        mut table: std::collections::BTreeMap<String, String>,
    ) -> Result<Self, Self::Error> {
        match (table.remove("preset"), table.is_empty()) {
            (Some(preset), true) => Ok(Self { preset }),
            _ => Err(NoPresetRefError),
        }
    }
}

/// Refs, and what a push may do to them. What it doesn't say a push may not do, it may.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRule {
    /// Globs over the refs.
    pub refs: Vec<String>,

    /// Whether a push may create one of them.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub create: Option<bool>,

    /// Whether a push may move one of them.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub update: Option<bool>,

    /// Whether a push may create or move one of them: both of the two above at once, in
    /// place of them.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub write: Option<bool>,

    /// Whether a push may delete one of them.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub delete: Option<bool>,

    /// Whether no push may touch them, in place of the four above: `true` also takes them out
    /// of what an entry after this one is for.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub readonly: Option<bool>,
}

/// What an access rule allowed, when a rule said it in one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    /// Fetching only.
    Ro,

    /// Fetching and pushing.
    Rw,
}

/// An optional field that is there. A null, as YAML reads an empty value and JSON writes `null`,
/// is an error rather than the field left out, so a value commented out isn't silently none.
fn deserialize_present<'de, Deserializer, Deserialize>(
    deserializer: Deserializer,
) -> Result<Option<Deserialize>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    Deserialize: serde::Deserialize<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}
