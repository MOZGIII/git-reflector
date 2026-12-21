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

    /// Whether the control API may write this file; it may if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub control_config_edits: Option<bool>,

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

/// What a layer adds to a configuration: settings from somewhere other than the
/// configuration's own file, kept apart from it so that either can change without the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    /// Public keys for identities, in OpenSSH form: more keys for an identity the
    /// configuration has, or an identity of the layer's own.
    pub identities: std::collections::BTreeMap<String, Vec<String>>,

    /// Access rules, in order, which come before the configuration's own.
    pub repositories: Vec<Repository>,

    /// Rewrites from request paths to upstream URLs, in order, which come before the
    /// configuration's own.
    pub rewrites: Vec<Rewrite>,

    /// Upstream hosts, by name: a host of the layer's own, or one in place of the
    /// configuration's entry of that name.
    pub hosts: std::collections::BTreeMap<String, Host>,

    /// Named lists of upstream credentials: a list of the layer's own, or one in place of the
    /// configuration's list of that name.
    pub upstream_credentials: std::collections::BTreeMap<String, Vec<Credential>>,
}

impl Config {
    /// This configuration with `layer` over it. An identity gets the layer's keys after its
    /// own, less the ones it has already, and the layer's access rules and rewrites come
    /// first, so that where both have one for a request, the layer's decides. A host or a
    /// credential list of the layer takes the place of the configuration's of the same name.
    #[must_use]
    pub fn with_layer(mut self, layer: &Layer) -> Self {
        for (name, keys) in &layer.identities {
            let own = self.identities.entry(name.clone()).or_default();
            for key in keys {
                if !own.contains(key) {
                    own.push(key.clone());
                }
            }
        }
        let mut repositories = layer.repositories.clone();
        repositories.append(&mut self.repositories);
        self.repositories = repositories;
        let mut rewrites = layer.rewrites.clone();
        rewrites.append(&mut self.rewrites);
        self.rewrites = rewrites;
        for (name, host) in &layer.hosts {
            self.hosts.insert(name.clone(), host.clone());
        }
        for (name, credentials) in &layer.upstream_credentials {
            self.upstream_credentials
                .insert(name.clone(), credentials.clone());
        }
        self
    }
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

/// What the reflector knows about one upstream host.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Whether the host treats repository paths case-insensitively.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub case: Option<Case>,

    /// Whether `host:path` and `host:/path` are different repositories there.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub leading_slash: Option<LeadingSlash>,

    /// Whether `x` and `x.git` are different repositories there.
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

    /// A pattern over the URLs of the repositories the entry is for.
    pub url: String,

    /// Read-only or read-write.
    pub allow: Permission,

    /// The name of the upstream credential list.
    pub upstream_credential: String,

    /// Globs over the refs a push may change; any ref if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub push_refs: Option<Vec<String>>,

    /// Whether a push may delete refs; it may not if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub allow_delete: Option<bool>,

    /// Whether someone is asked, through the control API, before a request the rule allows
    /// goes ahead; nobody is if absent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub confirm: Option<bool>,
}

/// What an access rule allows.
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
