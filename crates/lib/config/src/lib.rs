//! The reflector's configuration file: reading it, checking it, and turning it into a policy.

mod credential;
mod raw;

pub use self::credential::{
    AgentKey, Credential, CredentialChain, CredentialError, CredentialName, KeyFile,
    ParseCredentialNameError,
};

/// A configuration to start from.
pub const STARTER: &str = include_str!("starter.toml");

/// A checked configuration.
#[derive(Debug)]
pub struct Config {
    /// The address the SSH server listens on.
    pub listen: std::net::SocketAddr,

    /// The reflector's own SSH host key.
    pub host_key: std::path::PathBuf,

    /// Where to append the audit log, if anywhere.
    pub audit_log: Option<std::path::PathBuf>,

    /// A `known_hosts` file with more upstream host keys.
    pub known_hosts: Option<std::path::PathBuf>,

    /// The SSH agent, if not the platform's default.
    pub agent: Option<AgentLocation>,

    /// Every identity, including those without keys.
    pub identities: std::collections::BTreeSet<git_reflector_policy::IdentityName>,

    /// Every upstream credential chain.
    pub credentials: std::collections::BTreeMap<CredentialName, std::sync::Arc<CredentialChain>>,

    /// The SSH host keys pinned for each upstream host.
    pub host_keys:
        std::collections::HashMap<git_reflector_repo::Host, Vec<ssh_key::public::KeyData>>,

    /// Who may reach what, and with which credential.
    pub policy: git_reflector_policy::Policy<std::sync::Arc<CredentialChain>>,
}

/// Where the SSH agent is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentLocation {
    /// A Unix socket, or a Windows named pipe.
    Path(std::path::PathBuf),

    /// PuTTY's Pageant, on Windows.
    Pageant,
}

/// Why the configuration file couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file couldn't be read.
    #[error("reading {}: {error}", path.display())]
    Read {
        /// The file.
        path: std::path::PathBuf,

        /// Why.
        error: std::io::Error,
    },

    /// The file is invalid.
    #[error("{}: {error}", path.display())]
    Parse {
        /// The file.
        path: std::path::PathBuf,

        /// What is wrong with it.
        error: ParseError,
    },
}

/// What is wrong with a configuration.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// It isn't TOML of the expected shape.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),

    /// An identity has an invalid name.
    #[error("identities: {0}")]
    IdentityName(#[from] git_reflector_policy::ParseIdentityNameError),

    /// An identity key isn't an OpenSSH public key.
    #[error("identities.{identity}: invalid public key: {error}")]
    Key {
        /// The identity.
        identity: git_reflector_policy::IdentityName,

        /// Why the key is invalid.
        error: ssh_key::Error,
    },

    /// One key is listed for two identities.
    #[error("identities: the same key is listed for {first} and {second}")]
    DuplicateKey {
        /// The identity listed first.
        first: git_reflector_policy::IdentityName,

        /// The other identity.
        second: git_reflector_policy::IdentityName,
    },

    /// A credential has an invalid name.
    #[error("upstream_credentials: {0}")]
    CredentialName(#[from] ParseCredentialNameError),

    /// A credential chain is empty.
    #[error("upstream_credentials.{0} is empty")]
    EmptyCredentials(CredentialName),

    /// A credential is invalid.
    #[error("upstream_credentials.{name}[{index}]: {error}")]
    Credential {
        /// The chain the credential is in.
        name: CredentialName,

        /// The credential's index in the chain.
        index: usize,

        /// What is wrong with it.
        error: CredentialError,
    },

    /// A host entry is invalid.
    #[error("hosts.{host:?}: {error}")]
    Host {
        /// The entry's key, as written.
        host: String,

        /// What is wrong with it.
        error: HostError,
    },

    /// A rewrite is invalid.
    #[error("rewrites[{index}]: {error}")]
    Rewrite {
        /// The rewrite's index.
        index: usize,

        /// What is wrong with it.
        error: RewriteError,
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

/// What is wrong with a host entry.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The host is invalid.
    #[error(transparent)]
    Host(#[from] git_reflector_repo::ParseHostError),

    /// Another entry is for the same host, spelled in another case.
    #[error("{0} has another entry, spelled in another case")]
    Duplicate(git_reflector_repo::Host),

    /// A host key isn't an OpenSSH public key.
    #[error("invalid host key: {0}")]
    Key(ssh_key::Error),
}

/// What is wrong with a rewrite.
#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    /// The request path is invalid.
    #[error("path: {0}")]
    Path(git_reflector_repo::ParsePathError),

    /// The path is a wildcard, and the URL isn't.
    #[error("path ends in `*`, so url must too, as in `git@github.com:*`")]
    UrlNotWildcard,

    /// The URL is a wildcard, and the path isn't.
    #[error("url ends in `*`, so path must too, as in `/github/*`")]
    PathNotWildcard,

    /// The URL is invalid.
    #[error("url: {0}")]
    Url(git_reflector_repo::ParseUrlError),

    /// The URL prefix is invalid.
    #[error("url: {0}")]
    Prefix(git_reflector_repo::ParseUrlPrefixError),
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
    Pattern(git_reflector_repo::ParsePatternError),

    /// `push_refs` or `allow_delete` is set on a read-only rule.
    #[error("push_refs and allow_delete need allow = \"rw\"")]
    PushRulesNeedWrite,

    /// `push_refs` lists nothing, so no push could change anything.
    #[error("push_refs is empty; leave it out to allow any ref")]
    EmptyPushRefs,
}

/// Something in a configuration that is allowed but likely a mistake.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Warning {
    /// There are identities, but no rule lets them do anything.
    #[error("no [[repositories]] entries: every request will be refused")]
    NoAccessRules,

    /// An identity has no keys, so nobody can connect as it.
    #[error("identity {0} has no keys")]
    IdentityWithoutKeys(git_reflector_policy::IdentityName),

    /// No access rule names an identity.
    #[error("identity {0} is in no [[repositories]] entry")]
    UnusedIdentity(git_reflector_policy::IdentityName),

    /// No access rule names a credential.
    #[error("upstream_credentials.{0} is used by no [[repositories]] entry")]
    UnusedCredential(CredentialName),

    /// A credential's key file doesn't exist.
    #[error("upstream_credentials.{name}[{index}]: {} does not exist", path.display())]
    MissingKeyFile {
        /// The chain the credential is in.
        name: CredentialName,

        /// The credential's index in the chain.
        index: usize,

        /// The key file.
        path: std::path::PathBuf,
    },
}

/// Where the configuration file is unless told otherwise: `git-reflector/config.toml` in the
/// platform's configuration directory.
pub fn default_path() -> Option<std::path::PathBuf> {
    dirs::config_dir().map(|dir| dir.join("git-reflector").join("config.toml"))
}

/// Expands a leading `~/` to the home directory, and resolves a relative path against `base`.
fn resolve_path(base: &std::path::Path, path: &str) -> std::path::PathBuf {
    let expanded = match (path.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => std::path::PathBuf::from(path),
    };
    base.join(expanded)
}

impl Config {
    /// Reads and checks the configuration file at `path`. Relative paths in it are relative to
    /// its directory.
    pub fn load(path: &std::path::Path) -> Result<Self, LoadError> {
        let text = std::fs::read_to_string(path).map_err(|error| LoadError::Read {
            path: path.to_owned(),
            error,
        })?;
        let base = path.parent().unwrap_or_else(|| std::path::Path::new(""));
        Self::parse(&text, base).map_err(|error| LoadError::Parse {
            path: path.to_owned(),
            error,
        })
    }

    /// Checks a configuration. Relative paths in it are relative to `base`.
    pub fn parse(text: &str, base: &std::path::Path) -> Result<Self, ParseError> {
        let raw: raw::RawConfig = toml::from_str(text)?;

        let mut identities = std::collections::BTreeSet::new();
        let mut keys = std::collections::HashMap::new();
        for (name, lines) in raw.identities {
            let identity: git_reflector_policy::IdentityName = name.parse()?;
            for line in lines {
                let key = ssh_key::PublicKey::from_openssh(line.trim()).map_err(|error| {
                    ParseError::Key {
                        identity: identity.clone(),
                        error,
                    }
                })?;
                if let Some(first) = keys.insert(key.key_data().clone(), identity.clone()) {
                    return Err(ParseError::DuplicateKey {
                        first,
                        second: identity,
                    });
                }
            }
            identities.insert(identity);
        }

        let mut credentials = std::collections::BTreeMap::new();
        for (name, raw) in raw.upstream_credentials {
            let name: CredentialName = name.parse()?;
            let chain = raw
                .into_iter()
                .enumerate()
                .map(|(index, raw)| {
                    credential::parse(raw, base).map_err(|error| ParseError::Credential {
                        name: name.clone(),
                        index,
                        error,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
                .try_into()
                .map_err(|_| ParseError::EmptyCredentials(name.clone()))?;
            let chain = std::sync::Arc::new(CredentialChain {
                name: name.clone(),
                credentials: chain,
            });
            credentials.insert(name, chain);
        }

        let mut hosts = std::collections::HashMap::new();
        let mut host_keys = std::collections::HashMap::new();
        for (name, raw) in raw.hosts {
            let (host, options, keys) =
                parse_host(&name, raw).map_err(|error| ParseError::Host {
                    host: name.clone(),
                    error,
                })?;
            if hosts.insert(host.clone(), options).is_some() {
                let error = HostError::Duplicate(host);
                return Err(ParseError::Host { host: name, error });
            }
            if !keys.is_empty() {
                host_keys.insert(host, keys);
            }
        }

        let rewrites = raw
            .rewrites
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_rewrite(raw).map_err(|error| ParseError::Rewrite { index, error })
            })
            .collect::<Result<_, _>>()?;

        let access = raw
            .repositories
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_access(raw, &identities, &credentials)
                    .map_err(|error| ParseError::Access { index, error })
            })
            .collect::<Result<_, _>>()?;

        Ok(Self {
            listen: raw.listen,
            host_key: resolve_path(base, &raw.host_key),
            audit_log: raw.audit_log.map(|p| resolve_path(base, &p)),
            known_hosts: raw.known_hosts.map(|p| resolve_path(base, &p)),
            agent: raw.agent.map(|agent| match agent.as_str() {
                "pageant" => AgentLocation::Pageant,
                path => AgentLocation::Path(resolve_path(base, path)),
            }),
            identities,
            credentials,
            host_keys,
            policy: git_reflector_policy::Policy {
                identities: keys,
                hosts,
                rewrites,
                access,
            },
        })
    }

    /// What in the configuration is allowed but likely a mistake.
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
            for (index, credential) in chain.credentials.iter().enumerate() {
                if let Credential::KeyFile(key_file) = credential
                    && !key_file.path.exists()
                {
                    warnings.push(Warning::MissingKeyFile {
                        name: name.clone(),
                        index,
                        path: key_file.path.clone(),
                    });
                }
            }
        }
        warnings
    }
}

/// Checks the entry for the host `name`.
fn parse_host(
    name: &str,
    raw: raw::RawHost,
) -> Result<
    (
        git_reflector_repo::Host,
        git_reflector_repo::MatchOptions,
        Vec<ssh_key::public::KeyData>,
    ),
    HostError,
> {
    let host = name.parse()?;
    let options = git_reflector_repo::MatchOptions {
        case: match raw.case {
            raw::RawCase::Sensitive => git_reflector_repo::glob::Case::Sensitive,
            raw::RawCase::Insensitive => git_reflector_repo::glob::Case::Insensitive,
        },
        leading_slash: match raw.leading_slash {
            raw::RawLeadingSlash::Significant => git_reflector_repo::LeadingSlash::Significant,
            raw::RawLeadingSlash::Ignored => git_reflector_repo::LeadingSlash::Ignored,
        },
    };
    let keys = raw
        .keys
        .iter()
        .map(|line| {
            ssh_key::PublicKey::from_openssh(line.trim())
                .map(|key| key.key_data().clone())
                .map_err(HostError::Key)
        })
        .collect::<Result<_, _>>()?;
    Ok((host, options, keys))
}

/// Checks a rewrite.
fn parse_rewrite(raw: raw::RawRewrite) -> Result<git_reflector_policy::Rewrite, RewriteError> {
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
                git_reflector_repo::ParseUrlPrefixError::NoWildcard => RewriteError::UrlNotWildcard,
                error => RewriteError::Prefix(error),
            })?;
            Ok(git_reflector_policy::Rewrite::Prefix { path, url })
        }
        None => {
            if raw.url.ends_with('*') {
                return Err(RewriteError::PathNotWildcard);
            }
            let (path, _) = git_reflector_repo::Path::parse_with_git_suffix(path)
                .map_err(RewriteError::Path)?;
            let url = raw.url.parse().map_err(RewriteError::Url)?;
            Ok(git_reflector_policy::Rewrite::Exact { path, url })
        }
    }
}

/// Checks an access rule against the identities and credentials the configuration defines.
fn parse_access(
    raw: raw::RawRepository,
    identities: &std::collections::BTreeSet<git_reflector_policy::IdentityName>,
    credentials: &std::collections::BTreeMap<CredentialName, std::sync::Arc<CredentialChain>>,
) -> Result<git_reflector_policy::AccessRule<std::sync::Arc<CredentialChain>>, AccessError> {
    if raw.identities.is_empty() {
        return Err(AccessError::NoIdentities);
    }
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
        .collect::<Result<_, _>>()?;
    let credential = credentials
        .iter()
        .find(|(name, _)| name.as_str() == raw.upstream_credential)
        .map(|(_, credential)| std::sync::Arc::clone(credential))
        .ok_or_else(|| AccessError::UnknownCredential(raw.upstream_credential.clone()))?;
    let url = raw.url.parse().map_err(AccessError::Pattern)?;
    let permission = match raw.allow {
        raw::RawAllow::Ro => {
            if raw.push_refs.is_some() || raw.allow_delete.is_some() {
                return Err(AccessError::PushRulesNeedWrite);
            }
            git_reflector_policy::Permission::Read
        }
        raw::RawAllow::Rw => {
            let refs = match raw.push_refs {
                None => git_reflector_policy::RefFilter::Any,
                Some(globs) => git_reflector_policy::RefFilter::Matching(
                    globs.try_into().map_err(|_| AccessError::EmptyPushRefs)?,
                ),
            };
            git_reflector_policy::Permission::Write(git_reflector_policy::PushRules {
                refs,
                allow_delete: raw.allow_delete.unwrap_or(false),
            })
        }
    };
    Ok(git_reflector_policy::AccessRule {
        identities: rule_identities,
        url,
        permission,
        upstream_credential: credential,
    })
}

#[cfg(test)]
mod tests;
