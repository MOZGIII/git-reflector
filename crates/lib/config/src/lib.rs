//! The reflector's configuration, as its file says it: [`Config`] has the file's keys, each
//! read as the thing it says, and is no more than that. What the reflector runs by, the policy
//! and the parameters of its parts, is made of the parts of this by the bringup crates, each
//! of what it needs; putting the files a configuration includes into it is
//! `gr-config-build`'s.

pub mod credential;
pub mod repositories;

use mitsein::prelude::*;

/// A configuration: the keys of a configuration file. `Repositories` is what `repositories`
/// holds: entries that may include other files as the file is read, [`FileConfig`], and
/// the rules of all the files in the order they are looked at, [`Rules`], once those are read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "Repositories: serde::Deserialize<'de> + Default")
)]
pub struct Config<Repositories = Rules> {
    /// The address the SSH server listens on.
    #[serde(default = "default_listen")]
    pub listen: std::net::SocketAddr,

    /// The SSH host keys of the reflector itself.
    #[serde(default = "default_host_keys")]
    pub host_keys: Vec1<PathText>,

    /// Where to append the audit log, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub audit_log: Option<PathText>,

    /// The address to serve metrics on over HTTP, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub metrics_listen: Option<std::net::SocketAddr>,

    /// The local socket to serve the control API on, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub control_socket: Option<ControlSocket>,

    /// A `known_hosts` file with more upstream host keys.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub known_hosts: Option<PathText>,

    /// The SSH agent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub agent: Option<Agent>,

    /// Which SSH key exchanges the reflector takes.
    #[serde(default)]
    pub key_exchange: KeyExchange,

    /// Limits on clients.
    #[serde(default)]
    pub limits: Limits,

    /// The identities and their public keys.
    #[serde(default)]
    pub identities: Identities,

    /// Named lists of upstream credentials, each tried in order.
    #[serde(default)]
    pub upstream_credentials: UpstreamCredentials,

    /// Upstream hosts, and what is known of each.
    #[serde(default)]
    pub hosts: Hosts,

    /// What may be pushed, under names that rules refer to in their `push`.
    #[serde(default)]
    pub push_presets: PushPresets,

    /// How upstreams treat repository paths, in order: the first entry that covers a
    /// repository says how its path is matched.
    #[serde(default)]
    pub upstream_paths: Vec<UpstreamPaths>,

    /// Rewrites from request paths to upstream URLs, in order.
    #[serde(default)]
    pub rewrites: Vec<Rewrite>,

    /// Repositories and who may use them how: access rules, in order.
    #[serde(default)]
    pub repositories: Repositories,
}

/// A value that is written as text and is read as what the text says, so that there is no
/// text left to be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Parsed<Value>(pub Value);

impl<'de, Value> serde::Deserialize<'de> for Parsed<Value>
where
    Value: std::str::FromStr<Err: std::fmt::Display>,
{
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        text.parse().map(Self).map_err(serde::de::Error::custom)
    }
}

impl<Value> std::borrow::Borrow<Value> for Parsed<Value> {
    fn borrow(&self) -> &Value {
        &self.0
    }
}

impl<Value: std::fmt::Display> std::fmt::Display for Parsed<Value> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The `host_keys` when a configuration names none: one in its directory.
fn default_host_keys() -> Vec1<PathText> {
    Vec1::from_one(PathText("host_ed25519_key".to_owned()))
}

/// The `listen` address when a configuration names none.
fn default_listen() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 2222))
}

/// An optional key that is there. A null, as YAML reads an empty value and JSON writes `null`,
/// is an error and not the key left out, so a value commented out isn't silently none.
pub fn deserialize_present<'de, Deserializer, Deserialize>(
    deserializer: Deserializer,
) -> Result<Option<Deserialize>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    Deserialize: serde::Deserialize<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

impl<Repositories> Config<Repositories> {
    /// This configuration with its `repositories` replaced by what `map` makes of them, and
    /// all else as it was.
    pub fn try_map_repositories<To, Error>(
        self,
        map: impl FnOnce(Repositories) -> Result<To, Error>,
    ) -> Result<Config<To>, Error> {
        let Self {
            listen,
            host_keys,
            audit_log,
            metrics_listen,
            control_socket,
            known_hosts,
            agent,
            key_exchange,
            limits,
            identities,
            upstream_credentials,
            hosts,
            push_presets,
            upstream_paths,
            rewrites,
            repositories,
        } = self;
        Ok(Config {
            listen,
            host_keys,
            audit_log,
            metrics_listen,
            control_socket,
            known_hosts,
            agent,
            key_exchange,
            limits,
            identities,
            upstream_credentials,
            hosts,
            push_presets,
            upstream_paths,
            rewrites,
            repositories: map(repositories)?,
        })
    }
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

/// An entry of `upstream_paths`: what kind of upstream some repositories are on, and with it
/// how their paths are treated.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "deserialize_present")])]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPaths {
    /// A pattern over the URLs of the repositories the entry is for.
    pub url: Parsed<gr_repo_url::Pattern>,

    /// What kind of upstream they are on.
    pub mode: UpstreamMode,

    /// Whether the case of their paths counts; it doesn't if absent.
    pub case: Option<Case>,

    /// Whether `x` and `x.git` are different repositories among them; they aren't if absent.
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

/// A configuration as one file says it. `Inclusion` is what an entry of `repositories` that
/// includes files holds: their names, [`repositories::RepositoriesInclude`], as the file is
/// read, and what they hold, [`repositories::IncludedRepositories`], once they are read too.
pub type FileConfig<Inclusion = repositories::RepositoriesInclude> =
    Config<Vec<repositories::RepositoryEntry<Inclusion>>>;

/// The access rules of a configuration and of the files it includes, in the order they are
/// looked at, each with where it was written.
pub type Rules = Vec<Sourced<repositories::Repository>>;

/// The named lists of upstream credentials, each tried in order.
pub type UpstreamCredentials =
    std::collections::BTreeMap<Parsed<credential::Name>, Vec<Credential>>;

/// An upstream credential: `agent`, or `key_file` with an optional `passphrase_env`.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "deserialize_present")])]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    /// `*` for any key in the agent, or the `SHA256:` fingerprint of one key.
    pub agent: Option<String>,

    /// A private key file.
    pub key_file: Option<PathText>,

    /// The environment variable that holds the key file's passphrase.
    pub passphrase_env: Option<Parsed<gr_ssh_client_core::EnvVarName>>,
}

/// Where the paths a configuration names lead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bases {
    /// The directory relative paths are relative to: the configuration file's.
    pub dir: std::path::PathBuf,

    /// The home directory a leading `~/` stands for, if there is one.
    pub home: Option<std::path::PathBuf>,
}

impl Bases {
    /// Where `path` leads: a leading `~/` is the home directory, and a relative path is
    /// relative to the directory.
    pub fn resolve(&self, path: &PathText) -> std::path::PathBuf {
        let path = path.as_str();
        let expanded = match (path.strip_prefix("~/"), &self.home) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => std::path::PathBuf::from(path),
        };
        self.dir.join(expanded)
    }
}

/// What may be pushed, under the names rules refer to it by: lists of entries, as a rule's
/// `push` is one.
pub type PushPresets = std::collections::BTreeMap<String, Vec<repositories::PushEntry>>;

/// The identities, each with its public keys, in OpenSSH form.
pub type Identities = std::collections::BTreeMap<Parsed<gr_policy::IdentityName>, Vec<Parsed<Key>>>;

/// A rewrite from request paths to upstream URLs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    /// The request path: `/name`, `/prefix/*`, or `/*`.
    pub path: String,

    /// A repository URL, or for a wildcard path a URL whose path is `*` or ends in `/*`.
    pub url: String,
}

/// A public key, as a line in OpenSSH form says one, with its comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key(pub ssh_key::PublicKey);

impl std::ops::Deref for Key {
    type Target = ssh_key::PublicKey;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A line isn't an OpenSSH public key.
#[derive(Debug, thiserror::Error)]
#[error("invalid public key: {0}")]
pub struct KeyError(ssh_key::Error);

impl std::str::FromStr for Key {
    type Err = KeyError;

    fn from_str(line: &str) -> Result<Self, Self::Err> {
        ssh_key::PublicKey::from_openssh(line.trim())
            .map(Self)
            .map_err(KeyError)
    }
}

/// What is known of upstream hosts, by host, or host and port, as repository URLs spell it.
pub type Hosts = std::collections::BTreeMap<String, Host>;

/// What the reflector knows about one upstream host.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "deserialize_present")])]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Where how the host treats the case of paths was said once. Read so that a file that
    /// still has it can be told what says it now.
    pub case: Option<Moved>,

    /// Where whether a leading `/` counts was said once, read for the same reason.
    pub leading_slash: Option<Moved>,

    /// Where whether a `.git` suffix counts was said once, read for the same reason.
    pub git_suffix: Option<Moved>,

    /// The host's SSH host keys, in OpenSSH form.
    #[serde(default)]
    pub keys: Vec<Parsed<Key>>,
}

/// What a key that is no longer read holds: anything, since only that the key is there is
/// looked at, to say where it went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moved;

impl<'de> serde::Deserialize<'de> for Moved {
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        <serde::de::IgnoredAny as serde::Deserialize>::deserialize(deserializer).map(|_| Self)
    }
}

/// Where an entry of `repositories`, such as an access rule, was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// In the configuration file itself.
    Entry {
        /// The rule's place among the file's `repositories`, counted from 0.
        index: usize,
    },

    /// In a file the configuration file includes.
    Included {
        /// The place among the configuration file's `repositories` of the entry that
        /// includes the file, counted from 0.
        index: usize,

        /// The file.
        file: std::path::PathBuf,

        /// The rule's place among that file's `repositories`, counted from 0.
        rule: usize,
    },
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entry { index } => write!(f, "repositories[{index}]"),
            Self::Included { index, file, rule } => write!(
                f,
                "repositories[{rule}] of {}, which repositories[{index}] includes",
                file.display()
            ),
        }
    }
}

/// A value with where it was written: a rule, or what is wrong with one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sourced<Value> {
    /// Where it was written.
    pub origin: Origin,

    /// The value.
    pub value: Value,
}

impl<Value: std::fmt::Display> std::fmt::Display for Sourced<Value> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.origin, self.value)
    }
}

impl<Value: std::error::Error> std::error::Error for Sourced<Value> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // The value's own message is part of this one's, so what is behind this is what is
        // behind the value.
        self.value.source()
    }
}

/// Limits on clients; each one left out takes its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// How many client connections may be open at once.
    pub connections: Connections,

    /// How many connections one identity may have open at once.
    pub connections_per_identity: Connections,

    /// How long a client has from connecting to logging in, SSH handshake included.
    pub login_timeout_seconds: Timeout,

    /// How long an upstream has for each of connecting, logging the reflector in and starting
    /// a command.
    pub upstream_timeout_seconds: Timeout,

    /// How long a request that is to be confirmed waits for its answer.
    pub confirm_timeout_seconds: Timeout,
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Limits {
    /// The limits a configuration gets for what it leaves out.
    pub const DEFAULT: Self = Self {
        connections: Connections(std::num::NonZeroUsize::new(512).unwrap()),
        connections_per_identity: Connections(std::num::NonZeroUsize::new(64).unwrap()),
        login_timeout_seconds: Timeout(std::num::NonZeroU64::new(30).unwrap()),
        upstream_timeout_seconds: Timeout(std::num::NonZeroU64::new(30).unwrap()),
        confirm_timeout_seconds: Timeout(std::num::NonZeroU64::new(60).unwrap()),
    };
}

/// A number of connections that may be open at once: at least one, and no more than the
/// reflector supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "std::num::NonZeroUsize")]
pub struct Connections(std::num::NonZeroUsize);

impl Connections {
    /// The most connections a configuration may allow, in total or per identity.
    pub const MAX: std::num::NonZeroUsize = std::num::NonZeroUsize::new(1_000_000).unwrap();

    /// The number.
    pub fn get(self) -> std::num::NonZeroUsize {
        self.0
    }
}

/// A timeout in seconds: at least one, and no longer than a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "std::num::NonZeroU64")]
pub struct Timeout(std::num::NonZeroU64);

impl Timeout {
    /// The longest timeout a configuration may set: a day.
    pub const MAX_SECONDS: std::num::NonZeroU64 = std::num::NonZeroU64::new(24 * 60 * 60).unwrap();

    /// The time it is.
    pub fn duration(self) -> gr_nonzero_duration::NonZeroDuration {
        gr_nonzero_duration::NonZeroDuration::from_nonzero_secs(self.0)
    }
}

/// A limit is larger than the reflector supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("at most {0}")]
pub struct TooLargeError(u64);

impl TryFrom<std::num::NonZeroUsize> for Connections {
    type Error = TooLargeError;

    fn try_from(number: std::num::NonZeroUsize) -> Result<Self, Self::Error> {
        if number > Self::MAX {
            return Err(TooLargeError(Self::MAX.get() as u64));
        }
        Ok(Self(number))
    }
}

impl TryFrom<std::num::NonZeroU64> for Timeout {
    type Error = TooLargeError;

    fn try_from(seconds: std::num::NonZeroU64) -> Result<Self, Self::Error> {
        if seconds > Self::MAX_SECONDS {
            return Err(TooLargeError(Self::MAX_SECONDS.get()));
        }
        Ok(Self(seconds))
    }
}

/// Something in a configuration that is allowed but likely a mistake.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Warning {
    /// There are identities, but no rule lets them do anything.
    #[error("no [[repositories]] entries: every request will be refused")]
    NoAccessRules,

    /// An identity has no keys, so nobody can connect as it.
    #[error("identity {0} has no keys")]
    IdentityWithoutKeys(gr_policy::IdentityName),

    /// No access rule names an identity.
    #[error("identity {0} is in no [[repositories]] entry")]
    UnusedIdentity(gr_policy::IdentityName),

    /// No access rule names a credential.
    #[error("upstream_credentials.{0} is used by no [[repositories]] entry")]
    UnusedCredential(credential::Name),
}

/// Where the control API's socket is.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged, expecting = "true, false, or a path, which isn't empty")]
pub enum ControlSocket {
    /// `true` for the place a client looks in without being told, `false` for nowhere.
    Default(bool),

    /// At this path.
    Path(PathText),
}

/// A path as a file says one: text, and not none of it. Where it leads is not said yet: a
/// relative one is relative to the file it is in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct PathText(String);

/// A path that is said is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the path is empty")]
pub struct EmptyPathError;

impl TryFrom<String> for PathText {
    type Error = EmptyPathError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        // An empty path is none: joined to a directory it would be the directory itself.
        if text.is_empty() {
            return Err(EmptyPathError);
        }
        Ok(Self(text))
    }
}

impl PathText {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PathText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where the SSH agent is: a socket or a Windows named pipe at a path, or Pageant.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "String")]
pub enum Agent {
    /// Pageant, the agent that comes with PuTTY.
    Pageant,

    /// At this path.
    Path(PathText),
}

/// Why what `agent` says is no agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    /// It names Pageant, which there is none of on this platform.
    #[error("Pageant is an agent on Windows only")]
    PageantElsewhere,

    /// It is no path.
    #[error(transparent)]
    Path(#[from] EmptyPathError),
}

impl TryFrom<String> for Agent {
    type Error = AgentError;

    fn try_from(written: String) -> Result<Self, Self::Error> {
        match written.as_str() {
            // Pageant is a Windows program: elsewhere there is none to ask.
            "pageant" if cfg!(windows) => Ok(Self::Pageant),
            "pageant" => Err(AgentError::PageantElsewhere),
            _ => Ok(Self::Path(written.try_into()?)),
        }
    }
}

impl Config {
    /// What in the configuration is allowed but likely a mistake, as far as the configuration
    /// itself shows: nothing here looks at the file system.
    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        let access = &self.repositories;
        if !self.identities.is_empty() && access.is_empty() {
            warnings.push(Warning::NoAccessRules);
        }
        for (Parsed(identity), keys) in &self.identities {
            if keys.is_empty() {
                warnings.push(Warning::IdentityWithoutKeys(identity.clone()));
            }
            let named = |rule: &Sourced<repositories::Repository>| {
                rule.value.identities.iter().any(|name| name.0 == *identity)
            };
            if !access.is_empty() && !access.iter().any(named) {
                warnings.push(Warning::UnusedIdentity(identity.clone()));
            }
        }
        for Parsed(name) in self.upstream_credentials.keys() {
            if !access
                .iter()
                .any(|rule| rule.value.upstream_credential.0 == *name)
            {
                warnings.push(Warning::UnusedCredential(name.clone()));
            }
        }
        warnings
    }
}
