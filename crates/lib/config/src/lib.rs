//! The reflector's configuration: the data model a configuration file holds, and the checks
//! that turn it into a policy. This crate reads no files.

pub mod credential;
pub mod file;

use mitsein::prelude::*;

/// A checked configuration.
#[derive(Debug)]
pub struct Config {
    /// The address the SSH server listens on.
    pub listen: std::net::SocketAddr,

    /// The reflector's own SSH host keys.
    pub host_keys: Vec1<std::path::PathBuf>,

    /// Where to append the audit log, if anywhere.
    pub audit_log: Option<std::path::PathBuf>,

    /// The address to serve metrics on over HTTP, if anywhere.
    pub metrics_listen: Option<std::net::SocketAddr>,

    /// The local socket to serve the control API on, if anywhere.
    pub control_socket: Option<ControlSocket>,

    /// A `known_hosts` file with more upstream host keys.
    pub known_hosts: Option<std::path::PathBuf>,

    /// The SSH agent, if not the platform's default.
    pub agent: Option<gr_ssh_client_core::AgentLocation>,

    /// Which SSH key exchanges the reflector takes, from clients and with upstreams.
    pub key_exchange: gr_ssh_core::KeyExchangePolicy,

    /// Limits on clients.
    pub limits: Limits,

    /// Every identity, including those without keys.
    pub identities: std::collections::BTreeSet<gr_policy::IdentityName>,

    /// Every upstream credential chain.
    pub credentials:
        std::collections::BTreeMap<credential::Name, std::sync::Arc<credential::Chain>>,

    /// The SSH host keys pinned for each upstream host, or port of one.
    pub upstream_host_keys:
        std::collections::HashMap<gr_repo_url::HostSelector, Vec1<ssh_key::public::KeyData>>,

    /// Who may reach what, and with which credential.
    pub policy: gr_policy::Policy<std::sync::Arc<credential::Chain>>,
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

    /// The limits `raw` sets, with the defaults for the rest.
    fn from_file(raw: file::Limits) -> Result<Self, LimitError> {
        let connections = |field, value: Option<std::num::NonZeroUsize>, default| match value {
            Some(value) if value > Self::MAX_CONNECTIONS => Err(LimitError::Connections {
                field,
                max: Self::MAX_CONNECTIONS,
            }),
            value => Ok(value.unwrap_or(default)),
        };
        let timeout = |field, value: Option<std::num::NonZeroU64>, default| match value {
            Some(seconds) if seconds > Self::MAX_TIMEOUT_SECONDS => Err(LimitError::Timeout {
                field,
                max: Self::MAX_TIMEOUT_SECONDS,
            }),
            seconds => Ok(seconds.map_or(
                default,
                gr_nonzero_duration::NonZeroDuration::from_nonzero_secs,
            )),
        };
        let login_timeout = timeout(
            "login_timeout_seconds",
            raw.login_timeout_seconds,
            Self::DEFAULT.login_timeout,
        )?;
        let upstream_timeout = timeout(
            "upstream_timeout_seconds",
            raw.upstream_timeout_seconds,
            Self::DEFAULT.upstream_timeout,
        )?;
        let confirm_timeout = timeout(
            "confirm_timeout_seconds",
            raw.confirm_timeout_seconds,
            Self::DEFAULT.confirm_timeout,
        )?;
        Ok(Self {
            connections: connections("connections", raw.connections, Self::DEFAULT.connections)?,
            connections_per_identity: connections(
                "connections_per_identity",
                raw.connections_per_identity,
                Self::DEFAULT.connections_per_identity,
            )?,
            login_timeout,
            upstream_timeout,
            confirm_timeout,
        })
    }
}

/// What is wrong with a configuration.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// `host_keys` names no key.
    #[error("host_keys is empty; the reflector needs a host key")]
    NoHostKeys,

    /// A key that takes a path has an empty one.
    #[error("{key}: the path is empty")]
    EmptyPath {
        /// The key.
        key: &'static str,
    },

    /// `agent` names Pageant, which there is none of on this platform.
    #[error("agent: Pageant is an agent on Windows only")]
    PageantElsewhere,

    /// A limit is larger than the reflector supports.
    #[error(transparent)]
    Limit(#[from] LimitError),

    /// An identity has an invalid name.
    #[error("identities: {0}")]
    IdentityName(#[from] gr_policy::identity_name::ParseError),

    /// An identity key isn't an OpenSSH public key.
    #[error("identities.{identity}: invalid public key: {error}")]
    Key {
        /// The identity the key is listed for.
        identity: gr_policy::IdentityName,

        /// Why the key is invalid.
        error: ssh_key::Error,
    },

    /// One key is listed for two identities.
    #[error("identities: the same key is listed for {first} and {second}")]
    DuplicateKey {
        /// The identity listed first.
        first: gr_policy::IdentityName,

        /// The other identity.
        second: gr_policy::IdentityName,
    },

    /// A credential has an invalid name.
    #[error("upstream_credentials: {0}")]
    CredentialName(#[from] credential::ParseNameError),

    /// A credential chain is empty.
    #[error("upstream_credentials.{0} is empty")]
    EmptyCredentials(credential::Name),

    /// A credential is invalid.
    #[error("upstream_credentials.{name}[{index}]: {error}")]
    Credential {
        /// The chain the credential is in.
        name: credential::Name,

        /// The credential's index in the chain.
        index: usize,

        /// What is wrong with it.
        error: credential::ParseError,
    },

    /// A host entry is invalid.
    #[error("hosts.{host:?}: {error}")]
    Host {
        /// The entry's key, as written.
        host: String,

        /// What is wrong with it.
        error: HostError,
    },

    /// Two host entries are for the same host and port, spelled differently.
    #[error("hosts.{host:?}: {selector} has another entry, spelled differently")]
    DuplicateHost {
        /// The later entry's key, as written.
        host: String,

        /// The host and port both entries are for.
        selector: gr_repo_url::HostSelector,
    },

    /// An entry of `upstream_paths` is invalid.
    #[error("upstream_paths[{index}]: url: {error}")]
    UpstreamPaths {
        /// The entry's place in the list, counted from 0.
        index: usize,

        /// What is wrong with its URL pattern.
        error: gr_repo_url::pattern::ParseError,
    },

    /// A rewrite leads to an upstream that no entry of `upstream_paths` covers.
    #[error(
        "rewrites[{index}]: no [[upstream_paths]] entry covers {url}: add one that says whether \
         its upstream is a forge or a git server over a file system, with `mode = \"forge\"` \
         or `mode = \"filesystem\"`"
    )]
    UnknownUpstream {
        /// The rewrite's place in the list, counted from 0.
        index: usize,

        /// A repository the rewrite leads to.
        url: gr_repo_url::Url,
    },

    /// A rewrite is invalid.
    #[error("rewrites[{index}]: {error}")]
    Rewrite {
        /// The rewrite's index.
        index: usize,

        /// What is wrong with it.
        error: RewriteError,
    },

    /// An entry of a push preset is invalid.
    #[error("push_presets.{name}[{index}]: {error}")]
    PushPreset {
        /// The preset's name.
        name: String,

        /// The entry's place in the preset, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: PushError,
    },

    /// A push preset has no entries.
    #[error("push_presets.{name} is empty")]
    EmptyPushPreset {
        /// The preset's name.
        name: String,
    },

    /// An entry of `repositories` is invalid.
    #[error("repositories[{index}]: {error}")]
    Access {
        /// The rule's index.
        index: usize,

        /// What is wrong with it.
        error: AccessError,
    },
}

/// A limit is larger than the reflector supports.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LimitError {
    /// A limit on connections is too large.
    #[error("limits.{field}: at most {max}")]
    Connections {
        /// The limit's key under `limits`.
        field: &'static str,

        /// The most connections it may allow.
        max: std::num::NonZeroUsize,
    },

    /// A timeout is too long.
    #[error("limits.{field}: at most {max}")]
    Timeout {
        /// The limit's key under `limits`.
        field: &'static str,

        /// The longest it may be, in seconds.
        max: std::num::NonZeroU64,
    },
}

/// What is wrong with a host entry.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The host, or its port, is invalid.
    #[error(transparent)]
    Host(#[from] gr_repo_url::host_selector::ParseError),

    /// A host key isn't an OpenSSH public key.
    #[error("invalid host key: {0}")]
    Key(ssh_key::Error),

    /// The entry says how the host treats paths, which is no longer said per host.
    #[error(
        "`{key}` is no longer set under [hosts]: an [[upstream_paths]] entry says what kind of \
         upstream repositories are on, with `mode = \"forge\"` or `mode = \"filesystem\"` and \
         a `url` that covers them, such as `url = \"git@HOST:**\"`; `case` goes there too"
    )]
    Moved {
        /// The key.
        key: &'static str,
    },
}

/// What is wrong with a rewrite.
#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    /// The request path is invalid.
    #[error("path: {0}")]
    Path(gr_repo_url::url::ParsePathError),

    /// The path is a wildcard, and the URL isn't.
    #[error("path ends in `*`, so url must too, as in `git@github.com:*`")]
    UrlNotWildcard,

    /// The URL is a wildcard, and the path isn't.
    #[error("url ends in `*`, so path must too, as in `/github/*`")]
    PathNotWildcard,

    /// The URL is invalid.
    #[error("url: {0}")]
    Url(gr_repo_url::url::ParseError),

    /// The address part of the URL prefix is invalid.
    #[error("url: {0}")]
    PrefixAddress(gr_repo_url::address::ParseError),

    /// The path part of the URL prefix is invalid.
    #[error("url: {0}")]
    PrefixPath(gr_repo_url::url::ParsePathError),
}

/// What is wrong with an access rule.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// The rule names no identities.
    #[error("identities is empty")]
    NoIdentities,

    /// The rule names an identity the configuration doesn't define.
    #[error("unknown identity {0:?}")]
    UnknownIdentity(String),

    /// The rule names a credential the configuration doesn't define.
    #[error("unknown upstream_credential {0:?}: define it under [upstream_credentials]")]
    UnknownCredential(String),

    /// The URL pattern is invalid.
    #[error("url: {0}")]
    Pattern(gr_repo_url::pattern::ParseError),

    /// One of the URL patterns is invalid.
    #[error("urls[{index}]: {error}")]
    PatternOf {
        /// The pattern's place in the list, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: gr_repo_url::pattern::ParseError,
    },

    /// The rule names no repository.
    #[error("the rule names no repository: set `url`, or `urls` for several")]
    NoUrl,

    /// The rule names its repositories in both keys.
    #[error("`url` is for one pattern and `urls` for several: set one of them")]
    UrlAndUrls,

    /// `urls` lists nothing.
    #[error("urls is empty")]
    NoUrls,

    /// The rule says what it allows in a key that no longer says it.
    #[error(
        "`{key}` is no longer a key of a rule. A rule lets its identities fetch unless it says \
         `fetch = false`, and lets them push what `push` says: `push = true` for any ref, or a \
         list such as `push = [\"refs/heads/agent/*\"]`. To keep a push from deleting, an \
         entry of the list says so: `{{ refs = [\"refs/heads/agent/*\"], delete = false }}`"
    )]
    Moved {
        /// The key.
        key: &'static str,
    },

    /// The rule allows neither fetching nor any push.
    #[error("the rule allows nothing: it has `fetch = false` and no `push`")]
    AllowsNothing,

    /// `push` lists nothing, so no push could change anything.
    #[error("push is empty; leave it out to allow no push, or say `push = true` for any ref")]
    EmptyPush,

    /// `push` names a preset the configuration doesn't have.
    #[error("push: there is no push preset {0:?}")]
    UnknownPreset(String),

    /// Every entry of `push` refuses its refs, so no push could change anything.
    #[error("every entry of push is read-only; leave push out to allow no push")]
    PushRefusesAll,

    /// An entry of `push` is invalid.
    #[error("push[{index}]: {error}")]
    Push {
        /// The entry's place in the list, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: PushError,
    },
}

/// What is wrong with an entry of a rule's `push`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The entry is for no refs.
    #[error("refs is empty")]
    NoRefs,

    /// A ref glob is invalid.
    #[error("refs: {0}")]
    Ref(#[from] gr_policy::ref_glob::ParseError),

    /// `write` is set next to one of the two it stands for.
    #[error("`write` says both `create` and `update`: set it, or them")]
    WriteAndItsParts,

    /// The entry names a preset the configuration doesn't have.
    #[error("there is no push preset {0:?}")]
    UnknownPreset(String),

    /// The entry of a preset names a preset.
    #[error("a preset's entries name no other preset")]
    PresetInPreset,

    /// `readonly` is on next to a key that says what a push may do.
    #[error(
        "`readonly = true` says a push may do nothing to these refs: leave out `create`, \
         `update`, `write` and `delete`"
    )]
    ReadonlyAndChanges,

    /// The entry lets a push do nothing to its refs, one thing at a time.
    #[error(
        "the entry allows nothing; say `readonly = true` to keep pushes from these refs, which \
         also keeps them from an entry after this one"
    )]
    AllowsNothing,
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
pub enum ControlSocket {
    /// In the place a client looks in without being told.
    Default,

    /// At this path.
    Path(std::path::PathBuf),
}

/// Where the paths in a configuration lead.
#[derive(Debug, Clone, Copy)]
pub struct PathBases<'a> {
    /// The directory relative paths are relative to.
    pub dir: &'a std::path::Path,

    /// The home directory a leading `~/` stands for, if there is one.
    pub home: Option<&'a std::path::Path>,
}

/// What turns an empty path under `key` into the error that names the key.
fn empty(key: &'static str) -> impl Fn(EmptyPathError) -> CheckError {
    move |EmptyPathError| CheckError::EmptyPath { key }
}

/// A path the configuration names is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the path is empty")]
pub struct EmptyPathError;

impl PathBases<'_> {
    /// Expands a leading `~/` to the home directory, and resolves a relative path against the
    /// directory.
    /// An empty path is none: joined to the directory it would be the directory itself.
    fn resolve(&self, path: &str) -> Result<std::path::PathBuf, EmptyPathError> {
        if path.is_empty() {
            return Err(EmptyPathError);
        }
        let expanded = match (path.strip_prefix("~/"), self.home) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => std::path::PathBuf::from(path),
        };
        Ok(self.dir.join(expanded))
    }
}

impl Config {
    /// Checks a configuration as written, resolving its paths with `bases`.
    pub fn check(raw: file::Config, bases: PathBases<'_>) -> Result<Self, CheckError> {
        let mut identities = std::collections::BTreeSet::new();
        let mut keys = std::collections::HashMap::new();
        for (name, lines) in raw.identities {
            let identity: gr_policy::IdentityName = name.parse()?;
            for line in lines {
                let key = ssh_key::PublicKey::from_openssh(line.trim()).map_err(|error| {
                    CheckError::Key {
                        identity: identity.clone(),
                        error,
                    }
                })?;
                if let Some(first) = keys.insert(key.key_data().clone(), identity.clone()) {
                    return Err(CheckError::DuplicateKey {
                        first,
                        second: identity,
                    });
                }
            }
            identities.insert(identity);
        }

        let mut credentials = std::collections::BTreeMap::new();
        for (name, raw) in raw.upstream_credentials {
            let name: credential::Name = name.parse()?;
            let chain = raw
                .into_iter()
                .enumerate()
                .map(|(index, raw)| {
                    credential::parse(raw, bases).map_err(|error| CheckError::Credential {
                        name: name.clone(),
                        index,
                        error,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
                .try_into()
                .map_err(|_| CheckError::EmptyCredentials(name.clone()))?;
            let chain = std::sync::Arc::new(credential::Chain {
                name: name.clone(),
                credentials: chain,
            });
            credentials.insert(name, chain);
        }

        let mut hosts = std::collections::HashSet::new();
        let mut upstream_host_keys = std::collections::HashMap::new();
        for (name, raw) in raw.hosts {
            let (host, keys) = parse_host(&name, &raw).map_err(|error| CheckError::Host {
                host: name.clone(),
                error,
            })?;
            if !hosts.insert(host.clone()) {
                return Err(CheckError::DuplicateHost {
                    host: name,
                    selector: host,
                });
            }
            if let Ok(keys) = Vec1::try_from(keys) {
                upstream_host_keys.insert(host, keys);
            }
        }

        let upstream_paths = raw
            .upstream_paths
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_upstream_paths(&raw)
                    .map_err(|error| CheckError::UpstreamPaths { index, error })
            })
            .collect::<Result<_, _>>()?;

        let rewrites = raw
            .rewrites
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_rewrite(raw).map_err(|error| CheckError::Rewrite { index, error })
            })
            .collect::<Result<_, _>>()?;

        let mut presets = PushPresets::new();
        for (name, entries) in raw.push_presets {
            let rules = entries
                .into_iter()
                .enumerate()
                .map(|(index, entry)| {
                    parse_push_entry(entry).map_err(|error| CheckError::PushPreset {
                        name: name.clone(),
                        index,
                        error,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let Ok(rules) = Vec1::try_from(rules) else {
                return Err(CheckError::EmptyPushPreset { name });
            };
            presets.insert(name, rules);
        }

        let access = raw
            .repositories
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_access(raw, &identities, &credentials, &presets)
                    .map_err(|error| CheckError::Access { index, error })
            })
            .collect::<Result<_, _>>()?;

        let host_keys = raw
            .host_keys
            .iter()
            .map(|path| bases.resolve(path).map_err(empty("host_keys")))
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| CheckError::NoHostKeys)?;

        let policy = gr_policy::Policy {
            identities: keys,
            upstream_paths,
            rewrites,
            access,
        };
        // Every repository a rewrite leads to is on an upstream whose kind is said: how its
        // paths are treated is what the rules for it are matched by.
        let probe: gr_repo_url::url::Path = "probe".parse().expect("a valid segment");
        for (index, rewrite) in policy.rewrites.iter().enumerate() {
            let url = match rewrite {
                gr_policy::Rewrite::Exact { url, .. } => url.clone(),
                gr_policy::Rewrite::Prefix { url, .. } => url.join(&probe, false),
            };
            if policy.match_options(&url).is_none() {
                return Err(CheckError::UnknownUpstream { index, url });
            }
        }

        Ok(Self {
            listen: raw.listen,
            limits: Limits::from_file(raw.limits)?,
            host_keys,
            audit_log: raw
                .audit_log
                .map(|path| bases.resolve(&path).map_err(empty("audit_log")))
                .transpose()?,
            metrics_listen: raw.metrics_listen,
            control_socket: match raw.control_socket {
                None | Some(file::ControlSocket::Default(false)) => None,
                Some(file::ControlSocket::Default(true)) => Some(ControlSocket::Default),
                Some(file::ControlSocket::Path(path)) => {
                    let path = bases.resolve(&path).map_err(empty("control_socket"))?;
                    Some(ControlSocket::Path(path))
                }
            },
            known_hosts: raw
                .known_hosts
                .map(|path| bases.resolve(&path).map_err(empty("known_hosts")))
                .transpose()?,
            agent: raw
                .agent
                .map(|agent| match agent.as_str() {
                    // Pageant is a Windows program: elsewhere there is none to ask.
                    "pageant" if cfg!(windows) => Ok(gr_ssh_client_core::AgentLocation::Pageant),
                    "pageant" => Err(CheckError::PageantElsewhere),
                    path => {
                        let path = bases.resolve(path).map_err(empty("agent"))?;
                        Ok(gr_ssh_client_core::AgentLocation::Path(path))
                    }
                })
                .transpose()?,
            key_exchange: match raw.key_exchange {
                file::KeyExchange::PostQuantumFirst => {
                    gr_ssh_core::KeyExchangePolicy::PostQuantumFirst
                }
                file::KeyExchange::PostQuantumOnly => {
                    gr_ssh_core::KeyExchangePolicy::PostQuantumOnly
                }
            },
            identities,
            credentials,
            upstream_host_keys,
            policy,
        })
    }

    /// What in the configuration is allowed but likely a mistake, as far as the configuration
    /// itself shows: nothing here looks at the file system.
    pub fn warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        let access = &self.policy.access;
        if !self.identities.is_empty() && access.is_empty() {
            warnings.push(Warning::NoAccessRules);
        }
        for identity in &self.identities {
            if !self.policy.identities.values().any(|i| i == identity) {
                warnings.push(Warning::IdentityWithoutKeys(identity.clone()));
            }
            if !access.is_empty() && !access.iter().any(|r| r.identities.contains(identity)) {
                warnings.push(Warning::UnusedIdentity(identity.clone()));
            }
        }
        for (name, chain) in &self.credentials {
            if !access
                .iter()
                .any(|r| std::sync::Arc::ptr_eq(&r.upstream_credential, chain))
            {
                warnings.push(Warning::UnusedCredential(name.clone()));
            }
        }
        warnings
    }
}

/// Checks a host entry: the host, or host and port, it is for, and the host's keys.
fn parse_host(
    name: &str,
    raw: &file::Host,
) -> Result<(gr_repo_url::HostSelector, Vec<ssh_key::public::KeyData>), HostError> {
    let host: gr_repo_url::HostSelector = name.parse()?;
    // How paths are treated was said here once, per host. A file that still says it here is
    // told where it goes, and isn't read as if it had said nothing.
    let moved = [
        ("case", raw.case.is_some()),
        ("leading_slash", raw.leading_slash.is_some()),
        ("git_suffix", raw.git_suffix.is_some()),
    ];
    if let Some((key, _)) = moved.into_iter().find(|(_, set)| *set) {
        return Err(HostError::Moved { key });
    }
    let keys = raw
        .keys
        .iter()
        .map(|line| {
            ssh_key::PublicKey::from_openssh(line.trim())
                .map(|key| key.key_data().clone())
                .map_err(HostError::Key)
        })
        .collect::<Result<_, _>>()?;
    Ok((host, keys))
}

/// Checks an entry of `upstream_paths`.
fn parse_upstream_paths(
    raw: &file::UpstreamPaths,
) -> Result<gr_policy::UpstreamPaths, gr_repo_url::pattern::ParseError> {
    let options = gr_repo_url::pattern::MatchOptions {
        // What a client can vary makes no difference unless the entry says it does.
        case: match raw.case {
            Some(file::Case::Sensitive) => gr_repo_url::glob::Case::Sensitive,
            Some(file::Case::Insensitive) | None => gr_repo_url::glob::Case::Insensitive,
        },
        leading_slash: match raw.mode {
            file::UpstreamMode::Forge => gr_repo_url::pattern::LeadingSlash::Ignored,
            file::UpstreamMode::Filesystem => gr_repo_url::pattern::LeadingSlash::Significant,
        },
        // On a forge `x` and `x.git` are one repository, and a git server over a file system
        // serves `x.git` when asked for an `x` that isn't there. An entry that says they are
        // two is taken at its word: there are upstreams that keep both.
        git_suffix: match raw.git_suffix {
            Some(file::GitSuffix::Significant) => gr_repo_url::pattern::GitSuffix::Significant,
            Some(file::GitSuffix::Ignored) | None => gr_repo_url::pattern::GitSuffix::Ignored,
        },
    };
    Ok(gr_policy::UpstreamPaths {
        url: raw.url.parse()?,
        options,
    })
}

/// Checks a rewrite.
fn parse_rewrite(raw: file::Rewrite) -> Result<gr_policy::Rewrite, RewriteError> {
    let path = raw.path.strip_prefix('/').unwrap_or(&raw.path);
    let wildcard = if path == "*" {
        Some(None)
    } else {
        path.strip_suffix("/*")
            .map(|prefix| prefix.parse().map(Some).map_err(RewriteError::Path))
            .transpose()?
    };
    match wildcard {
        Some(path) => {
            let url = raw.url.parse().map_err(|error| match error {
                gr_repo_url::prefix::ParseError::NoWildcard => RewriteError::UrlNotWildcard,
                gr_repo_url::prefix::ParseError::Address(error) => {
                    RewriteError::PrefixAddress(error)
                }
                gr_repo_url::prefix::ParseError::Path(error) => RewriteError::PrefixPath(error),
            })?;
            Ok(gr_policy::Rewrite::Prefix { path, url })
        }
        None => {
            if raw.url.ends_with('*') {
                return Err(RewriteError::PathNotWildcard);
            }
            let (path, _) =
                gr_repo_url::url::Path::parse_with_git_suffix(path).map_err(RewriteError::Path)?;
            let url = raw.url.parse().map_err(RewriteError::Url)?;
            Ok(gr_policy::Rewrite::Exact { path, url })
        }
    }
}

/// The push presets of a configuration, checked, by their names.
type PushPresets = std::collections::BTreeMap<String, Vec1<gr_policy::access::PushRule>>;

/// Checks an access rule against the identities, the credentials and the push presets the
/// configuration defines.
fn parse_access(
    raw: file::Repository,
    identities: &std::collections::BTreeSet<gr_policy::IdentityName>,
    credentials: &std::collections::BTreeMap<credential::Name, std::sync::Arc<credential::Chain>>,
    presets: &PushPresets,
) -> Result<gr_policy::access::Rule<std::sync::Arc<credential::Chain>>, AccessError> {
    let rule_identities = raw
        .identities
        .iter()
        .map(|name| {
            identities
                .iter()
                .find(|identity| identity.as_str() == name)
                .cloned()
                .ok_or_else(|| AccessError::UnknownIdentity(name.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| AccessError::NoIdentities)?;
    let credential = credentials
        .iter()
        .find(|(name, _)| name.as_str() == raw.upstream_credential)
        .map(|(_, credential)| std::sync::Arc::clone(credential))
        .ok_or_else(|| AccessError::UnknownCredential(raw.upstream_credential.clone()))?;
    // The repositories are said in one of two keys: one pattern, or a list of them.
    let urls = match (raw.url, raw.urls) {
        (Some(url), None) => Vec1::from_one(url.parse().map_err(AccessError::Pattern)?),
        (None, Some(urls)) => urls
            .iter()
            .enumerate()
            .map(|(index, url)| {
                url.parse()
                    .map_err(|error| AccessError::PatternOf { index, error })
            })
            .collect::<Result<Vec<gr_repo_url::Pattern>, _>>()?
            .try_into()
            .map_err(|_| AccessError::NoUrls)?,
        (Some(_), Some(_)) => return Err(AccessError::UrlAndUrls),
        (None, None) => return Err(AccessError::NoUrl),
    };
    // What a rule allows was said in other keys once. A file that still has one of them is
    // told what says it now, and isn't read as if it had said nothing.
    let moved = [
        ("allow", raw.allow.is_some()),
        ("push_refs", raw.push_refs.is_some()),
        ("allow_delete", raw.allow_delete.is_some()),
    ];
    if let Some((key, _)) = moved.into_iter().find(|(_, set)| *set) {
        return Err(AccessError::Moved { key });
    }
    let fetch = raw.fetch.unwrap_or(true);
    let preset = |name: &str| presets.get(name).ok_or_else(|| name.to_owned());
    let push = match raw.push {
        None | Some(file::Push::Any(false)) => None,
        Some(file::Push::Any(true)) => Some(gr_policy::access::PushRules::anything()),
        Some(file::Push::Preset(named)) => {
            let rules = preset(&named.preset).map_err(AccessError::UnknownPreset)?;
            Some(gr_policy::access::PushRules(rules.clone()))
        }
        Some(file::Push::Rules(entries)) => {
            let mut rules = Vec::new();
            for (index, entry) in entries.into_iter().enumerate() {
                let failed = |error| AccessError::Push { index, error };
                match entry {
                    // The preset's entries go where the entry that names it is.
                    file::PushEntry::Preset(named) => {
                        let named = preset(&named.preset)
                            .map_err(|name| failed(PushError::UnknownPreset(name)))?;
                        rules.extend(named.iter().cloned());
                    }
                    entry => rules.push(parse_push_entry(entry).map_err(failed)?),
                }
            }
            let rules = Vec1::try_from(rules).map_err(|_| AccessError::EmptyPush)?;
            Some(gr_policy::access::PushRules(rules))
        }
    };
    let refuses =
        |rule: &gr_policy::access::PushRule| rule.pushes == gr_policy::access::Pushes::Refused;
    if push.as_ref().is_some_and(|push| push.0.iter().all(refuses)) {
        return Err(AccessError::PushRefusesAll);
    }
    let allows = match (fetch, push) {
        (true, None) => gr_policy::access::Allows::Fetch,
        (true, Some(push)) => gr_policy::access::Allows::FetchAndPush(push),
        (false, Some(push)) => gr_policy::access::Allows::Push(push),
        (false, None) => return Err(AccessError::AllowsNothing),
    };
    Ok(gr_policy::access::Rule {
        identities: rule_identities,
        urls,
        allows,
        upstream_credential: credential,
        confirm: raw.confirm.unwrap_or(false),
    })
}

/// Checks an entry of a rule's `push`.
fn parse_push_entry(entry: file::PushEntry) -> Result<gr_policy::access::PushRule, PushError> {
    let matching = |globs: &[String]| {
        let globs = globs
            .iter()
            .map(|glob| glob.parse())
            .collect::<Result<Vec<gr_policy::RefGlob>, _>>()?;
        let globs = globs.try_into().map_err(|_| PushError::NoRefs)?;
        Ok::<_, PushError>(gr_policy::access::RefFilter::Matching(globs))
    };
    let raw = match entry {
        file::PushEntry::Refs(glob) => {
            return Ok(gr_policy::access::PushRule::anything(matching(&[glob])?));
        }
        // A preset is made of entries of its own, and names no other.
        file::PushEntry::Preset(_) => return Err(PushError::PresetInPreset),
        file::PushEntry::Rule(raw) => raw,
    };
    let refs = matching(&raw.refs)?;
    // Read-only is said in place of what a push may do, not beside it.
    if raw.readonly == Some(true) {
        let parts = [raw.create, raw.update, raw.write, raw.delete];
        if parts.iter().any(Option::is_some) {
            return Err(PushError::ReadonlyAndChanges);
        }
        return Ok(gr_policy::access::PushRule::refusing(refs));
    }
    let (create, update) = match (raw.write, raw.create, raw.update) {
        (Some(write), None, None) => (write, write),
        (None, create, update) => (create.unwrap_or(true), update.unwrap_or(true)),
        (Some(_), _, _) => return Err(PushError::WriteAndItsParts),
    };
    let delete = raw.delete.unwrap_or(true);
    let changes =
        gr_policy::access::Changes::new(create, update, delete).ok_or(PushError::AllowsNothing)?;
    Ok(gr_policy::access::PushRule {
        refs,
        pushes: gr_policy::access::Pushes::Allowed(changes),
    })
}

#[cfg(test)]
mod tests;
