//! Upstream credentials.

use mitsein::prelude::*;

/// The name an access rule refers to a credential chain by.
///
/// Letters, digits, `.`, `_` and `-`, starting with a letter, a digit or `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

/// A string that isn't a valid credential name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid credential name {0:?}: use letters, digits, `.`, `_` and `-`")]
pub struct ParseNameError(pub String);

impl std::str::FromStr for Name {
    type Err = ParseNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseNameError(s.to_owned()))
        }
    }
}

impl Name {
    /// The name as the configuration spells it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Name {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The credentials an access rule names, to log in with in order until one works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// The name the configuration gives the chain.
    pub name: Name,

    /// The credentials, in the order to try them.
    pub credentials: Vec1<gr_ssh_client_core::Credential>,
}

/// Why a credential entry is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Both or neither of `agent` and `key_file` are set.
    #[error("set exactly one of `agent` or `key_file`")]
    NotExactlyOneKind,

    /// `passphrase_env` is set next to `agent`.
    #[error("`passphrase_env` only goes with `key_file`")]
    PassphraseWithoutKeyFile,

    /// `passphrase_env` isn't something an environment variable can be called.
    #[error("`passphrase_env`: {0}")]
    EnvName(#[from] gr_ssh_client_core::ParseEnvVarNameError),

    /// `key_file` is empty.
    #[error("`key_file`: {0}")]
    KeyFile(#[from] crate::EmptyPathError),

    /// `agent` is neither `*` nor a fingerprint.
    #[error("`agent` must be \"*\" or a \"SHA256:...\" fingerprint, not {0:?}")]
    Fingerprint(String),
}

/// Checks a credential entry, resolving a key file path with `bases`.
pub(crate) fn parse(
    raw: crate::file::Credential,
    bases: crate::PathBases<'_>,
) -> Result<gr_ssh_client_core::Credential, ParseError> {
    match (raw.agent, raw.key_file) {
        (Some(agent), None) => {
            if raw.passphrase_env.is_some() {
                return Err(ParseError::PassphraseWithoutKeyFile);
            }
            let key = if agent == "*" {
                gr_ssh_client_core::AgentKeySelector::Any
            } else {
                // Only SHA-256 fingerprints: they are what `ssh-add -l` prints by default.
                let fingerprint = agent
                    .parse::<ssh_key::Fingerprint>()
                    .ok()
                    .filter(|f| f.is_sha256())
                    .ok_or_else(|| ParseError::Fingerprint(agent.clone()))?;
                gr_ssh_client_core::AgentKeySelector::Fingerprint(fingerprint)
            };
            Ok(gr_ssh_client_core::Credential::Agent(key))
        }
        (None, Some(path)) => {
            let passphrase_env = raw
                .passphrase_env
                .map(|name| name.parse::<gr_ssh_client_core::EnvVarName>())
                .transpose()?;
            Ok(gr_ssh_client_core::Credential::KeyFile(
                gr_ssh_client_core::KeyFile {
                    path: bases.resolve(&path)?,
                    passphrase_env,
                },
            ))
        }
        _ => Err(ParseError::NotExactlyOneKind),
    }
}
