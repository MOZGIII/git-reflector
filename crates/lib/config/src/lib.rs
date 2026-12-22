//! The reflector's configuration: one shape, [`Config`], for what a configuration file holds
//! as it is written and for what the reflector runs by. What each part of it holds at each of
//! the two is a [`Stage`]: the one the reflector runs by, [`Resolved`], is here, and the one
//! that is written is `gr-config-file`'s. Making the second of the first is
//! `gr-config-build`'s.

pub mod credential;
mod read;
pub mod written;

use mitsein::prelude::*;

/// What can be held in a configuration: something that can be shown, copied and compared.
pub trait Held: std::fmt::Debug + Clone + PartialEq + Eq {}

impl<Value: std::fmt::Debug + Clone + PartialEq + Eq> Held for Value {}

/// What each part of a configuration holds at one stage of its making. A stage holds nothing
/// itself: it is a name for the types.
pub trait Stage {
    /// A path.
    type Path: Held;

    /// The access rules.
    type Repositories: Held;
}

/// A configuration, at a stage of its making: as it is written, or as the reflector runs by
/// it. Its parts are the keys of a configuration file.
#[derive(serde::Deserialize)]
#[derive_where::derive_where(Debug, Clone, PartialEq, Eq)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "
        At::Path: serde::Deserialize<'de> + TryFrom<String>,
        <At::Path as TryFrom<String>>::Error: std::fmt::Display,
        At::Repositories: serde::Deserialize<'de> + Default,
    ")
)]
pub struct Config<At: Stage = Resolved> {
    /// The address the SSH server listens on.
    #[serde(default = "default_listen")]
    pub listen: std::net::SocketAddr,

    /// The SSH host keys of the reflector itself.
    #[serde(
        default = "read::default_host_keys",
        deserialize_with = "read::host_keys"
    )]
    pub host_keys: Vec1<At::Path>,

    /// Where to append the audit log, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub audit_log: Option<At::Path>,

    /// The address to serve metrics on over HTTP, if anywhere.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub metrics_listen: Option<std::net::SocketAddr>,

    /// The local socket to serve the control API on, if anywhere.
    #[serde(default, deserialize_with = "read::control_socket")]
    pub control_socket: Option<ControlSocket<At::Path>>,

    /// A `known_hosts` file with more upstream host keys.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub known_hosts: Option<At::Path>,

    /// The SSH agent.
    #[serde(default, deserialize_with = "deserialize_present")]
    pub agent: Option<Agent<At::Path>>,

    /// Which SSH key exchanges the reflector takes.
    #[serde(default, deserialize_with = "read::key_exchange")]
    pub key_exchange: gr_ssh_core::KeyExchangePolicy,

    /// Limits on clients.
    #[serde(default, deserialize_with = "read::limits")]
    pub limits: Limits,

    /// The identities and their public keys.
    #[serde(default, deserialize_with = "read::identities")]
    pub identities: Identities,

    /// Named lists of upstream credentials, each tried in order.
    #[serde(default, deserialize_with = "read::upstream_credentials")]
    pub upstream_credentials: UpstreamCredentials<At::Path>,

    /// Upstream hosts, and what is known of each.
    #[serde(default, deserialize_with = "read::hosts")]
    pub hosts: Hosts,

    /// What may be pushed, under names that rules refer to in their `push`.
    #[serde(default, deserialize_with = "read::push_presets")]
    pub push_presets: PushPresets,

    /// How upstreams treat repository paths, in order: the first entry that covers a
    /// repository says how its path is matched.
    #[serde(default, deserialize_with = "read::upstream_paths")]
    pub upstream_paths: Vec<gr_policy::UpstreamPaths>,

    /// Rewrites from request paths to upstream URLs, in order.
    #[serde(default, deserialize_with = "read::rewrites")]
    pub rewrites: Vec<gr_policy::Rewrite>,

    /// Repositories and who may use them how: access rules, in order.
    #[serde(default)]
    pub repositories: At::Repositories,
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

impl<Value: std::fmt::Display> std::fmt::Display for Parsed<Value> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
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

impl<At: Stage> Config<At> {
    /// This configuration with its `repositories` replaced by what `map` makes of them, which
    /// is then at a stage that differs in what `repositories` holds and in nothing else.
    pub fn try_map_repositories<To, Error>(
        self,
        map: impl FnOnce(At::Repositories) -> Result<To::Repositories, Error>,
    ) -> Result<Config<To>, Error>
    where
        To: Stage<Path = At::Path>,
    {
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

/// The stage a configuration is at when the reflector runs by it: every name in it looked up,
/// every path whole, and what a key leaves out filled in.
#[derive(Debug)]
pub struct Resolved;

impl Stage for Resolved {
    type Path = std::path::PathBuf;
    type Repositories = Vec<Sourced<gr_policy::access::Rule<std::sync::Arc<credential::Chain>>>>;
}

/// The named lists of upstream credentials: each a chain, which the rules that name it share.
pub type UpstreamCredentials<Location = std::path::PathBuf> =
    std::collections::BTreeMap<credential::Name, std::sync::Arc<credential::Chain<Location>>>;

/// What may be pushed, under the names rules refer to it by.
pub type PushPresets = std::collections::BTreeMap<String, Vec1<gr_policy::access::PushRule>>;

/// The identities, each with its public keys.
pub type Identities = std::collections::BTreeMap<gr_policy::IdentityName, Vec<ssh_key::PublicKey>>;

/// The SSH host keys known for upstream hosts, by host, or host and port.
pub type Hosts = std::collections::HashMap<gr_repo_url::HostSelector, Vec<ssh_key::PublicKey>>;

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

/// Limits on clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How many client connections may be open at once.
    pub connections: std::num::NonZeroUsize,

    /// How many connections one identity may have open at once.
    pub connections_per_identity: std::num::NonZeroUsize,

    /// How long a client has from connecting to logging in, SSH handshake included.
    pub login_timeout: gr_nonzero_duration::NonZeroDuration,

    /// How long an upstream has for each of connecting, logging the reflector in and starting
    /// a command.
    pub upstream_timeout: gr_nonzero_duration::NonZeroDuration,

    /// How long a request that is to be confirmed waits for its answer.
    pub confirm_timeout: gr_nonzero_duration::NonZeroDuration,
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Limits {
    /// The limits a configuration gets for what it leaves out.
    pub const DEFAULT: Self = Self {
        connections: std::num::NonZeroUsize::new(512).unwrap(),
        connections_per_identity: std::num::NonZeroUsize::new(64).unwrap(),
        login_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap(),
        upstream_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap(),
        confirm_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap(),
    };

    /// The most connections a configuration may allow, in total or per identity.
    pub const MAX_CONNECTIONS: std::num::NonZeroUsize =
        std::num::NonZeroUsize::new(1_000_000).unwrap();

    /// The longest timeout a configuration may set: a day.
    pub const MAX_TIMEOUT_SECONDS: std::num::NonZeroU64 =
        std::num::NonZeroU64::new(24 * 60 * 60).unwrap();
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlSocket<Location = std::path::PathBuf> {
    /// In the place a client looks in without being told.
    Default,

    /// At this path.
    Path(Location),
}

/// Where the SSH agent is: a socket or a Windows named pipe at a path, or Pageant.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(
    try_from = "String",
    bound(deserialize = "Location: TryFrom<String>, Location::Error: std::fmt::Display")
)]
pub enum Agent<Location = std::path::PathBuf> {
    /// Pageant, the agent that comes with PuTTY.
    Pageant,

    /// At this path.
    Path(Location),
}

/// Why what `agent` says is no agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AgentError<Path> {
    /// It names Pageant, which there is none of on this platform.
    #[error("Pageant is an agent on Windows only")]
    PageantElsewhere,

    /// It is no path.
    #[error("{0}")]
    Path(Path),
}

impl<Location: TryFrom<String>> TryFrom<String> for Agent<Location> {
    type Error = AgentError<Location::Error>;

    fn try_from(written: String) -> Result<Self, Self::Error> {
        match written.as_str() {
            // Pageant is a Windows program: elsewhere there is none to ask.
            "pageant" if cfg!(windows) => Ok(Self::Pageant),
            "pageant" => Err(AgentError::PageantElsewhere),
            _ => written.try_into().map(Self::Path).map_err(AgentError::Path),
        }
    }
}

impl From<Agent> for gr_ssh_client_core::AgentLocation {
    fn from(agent: Agent) -> Self {
        match agent {
            Agent::Pageant => Self::Pageant,
            Agent::Path(path) => Self::Path(path),
        }
    }
}

impl Config<Resolved> {
    /// Who may reach what, and with which credential: what the server decides by, made of
    /// this configuration's identities, upstream paths, rewrites and access rules.
    pub fn policy(&self) -> gr_policy::Policy<std::sync::Arc<credential::Chain>> {
        gr_policy::Policy {
            identities: self
                .identities
                .iter()
                .flat_map(|(identity, keys)| {
                    let owned =
                        |key: &ssh_key::PublicKey| (key.key_data().clone(), identity.clone());
                    keys.iter().map(owned)
                })
                .collect(),
            upstream_paths: self.upstream_paths.clone(),
            rewrites: self.rewrites.clone(),
            access: self
                .repositories
                .iter()
                .map(|rule| rule.value.clone())
                .collect(),
        }
    }

    /// What in the configuration is allowed but likely a mistake, as far as the configuration
    /// itself shows: nothing here looks at the file system.
    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        let access = &self.repositories;
        if !self.identities.is_empty() && access.is_empty() {
            warnings.push(Warning::NoAccessRules);
        }
        for (identity, keys) in &self.identities {
            if keys.is_empty() {
                warnings.push(Warning::IdentityWithoutKeys(identity.clone()));
            }
            if !access.is_empty()
                && !access
                    .iter()
                    .any(|rule| rule.value.identities.contains(identity))
            {
                warnings.push(Warning::UnusedIdentity(identity.clone()));
            }
        }
        for (name, chain) in &self.upstream_credentials {
            if !access
                .iter()
                .any(|rule| std::sync::Arc::ptr_eq(&rule.value.upstream_credential, chain))
            {
                warnings.push(Warning::UnusedCredential(name.clone()));
            }
        }
        warnings
    }
}
