//! Upstream credentials.

use mitsein::prelude::*;

/// The name an access rule refers to a credential by.
///
/// Letters, digits, `.`, `_` and `-`, starting with a letter, a digit or `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CredentialName(String);

/// A string that isn't a valid credential name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid credential name {0:?}: use letters, digits, `.`, `_` and `-`")]
pub struct ParseCredentialNameError(pub String);

impl std::str::FromStr for CredentialName {
    type Err = ParseCredentialNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseCredentialNameError(s.to_owned()))
        }
    }
}

impl CredentialName {
    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CredentialName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The credentials an access rule names, to log in with in order until one works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialChain {
    /// The name the configuration gives the chain.
    pub name: CredentialName,

    /// The credentials, in the order to try them.
    pub credentials: Vec1<Credential>,
}

/// How to log in to an upstream host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// With a key held by the SSH agent.
    Agent(AgentKeySelector),

    /// With a private key file.
    KeyFile(KeyFile),
}

/// Which keys in the SSH agent to try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentKeySelector {
    /// Every key, in the agent's order.
    Any,

    /// The key with this fingerprint.
    Fingerprint(ssh_key::Fingerprint),
}

/// A private key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile {
    /// Where the key is.
    pub path: std::path::PathBuf,

    /// The environment variable that holds the passphrase, if the key has one.
    pub passphrase_env: Option<EnvVarName>,
}

/// The name of an environment variable: letters, digits and `_`, not starting with a digit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnvVarName(String);

/// A string that isn't a valid environment variable name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid environment variable name {0:?}")]
pub struct ParseEnvVarNameError(pub String);

impl std::str::FromStr for EnvVarName {
    type Err = ParseEnvVarNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let valid = !s.is_empty()
            && !s.starts_with(|c: char| c.is_ascii_digit())
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseEnvVarNameError(s.to_owned()))
        }
    }
}

impl EnvVarName {
    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a credential entry is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// Both or neither of `agent` and `key_file` are set.
    #[error("set exactly one of `agent` or `key_file`")]
    Kind,

    /// `passphrase_env` is set next to `agent`.
    #[error("`passphrase_env` only goes with `key_file`")]
    PassphraseWithoutKeyFile,

    /// `passphrase_env` isn't something an environment variable can be called.
    #[error("`passphrase_env` = {0:?} is not an environment variable name")]
    EnvName(String),

    /// `agent` is neither `*` nor a fingerprint.
    #[error("`agent` must be \"*\" or a \"SHA256:...\" fingerprint, not {0:?}")]
    Fingerprint(String),
}

/// Checks a credential entry, resolving a key file path with `paths`.
pub fn parse(
    raw: crate::file::Credential,
    paths: crate::Paths<'_>,
) -> Result<Credential, CredentialError> {
    match (raw.agent, raw.key_file) {
        (Some(agent), None) => {
            if raw.passphrase_env.is_some() {
                return Err(CredentialError::PassphraseWithoutKeyFile);
            }
            let key = if agent == "*" {
                AgentKeySelector::Any
            } else {
                // Only SHA-256 fingerprints: they are what `ssh-add -l` prints by default.
                let fingerprint = agent
                    .parse::<ssh_key::Fingerprint>()
                    .ok()
                    .filter(|f| f.is_sha256())
                    .ok_or_else(|| CredentialError::Fingerprint(agent.clone()))?;
                AgentKeySelector::Fingerprint(fingerprint)
            };
            Ok(Credential::Agent(key))
        }
        (None, Some(path)) => {
            let passphrase_env = raw
                .passphrase_env
                .map(|name| {
                    name.parse::<EnvVarName>()
                        .map_err(|error| CredentialError::EnvName(error.0))
                })
                .transpose()?;
            Ok(Credential::KeyFile(KeyFile {
                path: paths.resolve(&path),
                passphrase_env,
            }))
        }
        _ => Err(CredentialError::Kind),
    }
}
