//! Upstream credentials.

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

/// The named lists of upstream credentials, each a list to log in with in order. A key file
/// is where the file says it is: where that leads is not said here.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(from = "Written")]
pub struct Lists(std::collections::BTreeMap<Name, List>);

/// A list of credentials, to log in with in order.
pub type List = mitsein::vec1::Vec1<gr_ssh_client_core::Credential<crate::PathText>>;

/// The lists as they are written.
type Written = std::collections::BTreeMap<crate::Parsed<Name>, mitsein::vec1::Vec1<Read>>;

/// An upstream credential as it is written: `agent`, or `key_file` with an optional
/// `passphrase_env`.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "crate::deserialize_present")])]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    /// `*` for any key in the agent, or the `SHA256:` fingerprint of one key.
    agent: Option<String>,

    /// A private key file.
    key_file: Option<crate::PathText>,

    /// The environment variable that holds the key file's passphrase.
    passphrase_env: Option<crate::Parsed<gr_ssh_client_core::EnvVarName>>,
}

/// Why a credential entry is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// Both or neither of `agent` and `key_file` are set.
    #[error("set exactly one of `agent` or `key_file`")]
    NotExactlyOneKind,

    /// `passphrase_env` is set next to `agent`.
    #[error("`passphrase_env` only goes with `key_file`")]
    PassphraseWithoutKeyFile,

    /// `agent` is neither `*` nor a fingerprint.
    #[error("`agent` must be \"*\" or a \"SHA256:...\" fingerprint, not {0:?}")]
    Fingerprint(String),
}

/// A credential as it is read.
#[derive(serde::Deserialize)]
#[serde(try_from = "Keys")]
struct Read(gr_ssh_client_core::Credential<crate::PathText>);

impl TryFrom<Keys> for Read {
    type Error = CredentialError;

    fn try_from(keys: Keys) -> Result<Self, Self::Error> {
        credential(keys).map(Self)
    }
}

impl From<Written> for Lists {
    fn from(written: Written) -> Self {
        let lists = written.into_iter().map(|(name, list)| {
            let list = mitsein::iter1::IntoIterator1::into_iter1(list).map(|read| read.0);
            (name.0, list.collect1())
        });
        Self(lists.collect())
    }
}

/// The credential an entry says.
fn credential(
    entry: Keys,
) -> Result<gr_ssh_client_core::Credential<crate::PathText>, CredentialError> {
    match (entry.agent, entry.key_file) {
        (Some(agent), None) => {
            if entry.passphrase_env.is_some() {
                return Err(CredentialError::PassphraseWithoutKeyFile);
            }
            let key = if agent == "*" {
                gr_ssh_client_core::AgentKeySelector::Any
            } else {
                // Only SHA-256 fingerprints: they are what `ssh-add -l` prints by default.
                let fingerprint = agent
                    .parse::<ssh_key::Fingerprint>()
                    .ok()
                    .filter(|fingerprint| fingerprint.is_sha256())
                    .ok_or_else(|| CredentialError::Fingerprint(agent.clone()))?;
                gr_ssh_client_core::AgentKeySelector::Fingerprint(fingerprint)
            };
            Ok(gr_ssh_client_core::Credential::Agent(key))
        }
        (None, Some(path)) => Ok(gr_ssh_client_core::Credential::KeyFile(
            gr_ssh_client_core::KeyFile {
                path,
                passphrase_env: entry.passphrase_env.map(|name| name.0),
            },
        )),
        _ => Err(CredentialError::NotExactlyOneKind),
    }
}

impl std::ops::Deref for Lists {
    type Target = std::collections::BTreeMap<Name, List>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
