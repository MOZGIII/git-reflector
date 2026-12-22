//! What the reflector's SSH client is told about logging in, as plain data: the credentials to
//! try, and where the SSH agent is.

/// How to log in to a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential<Location = std::path::PathBuf> {
    /// With a key held by the SSH agent.
    Agent(AgentKeySelector),

    /// With a private key file.
    KeyFile(KeyFile<Location>),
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
pub struct KeyFile<Location = std::path::PathBuf> {
    /// Where the key is.
    pub path: Location,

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

/// Where the SSH agent is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentLocation {
    /// A Unix socket, or a Windows named pipe.
    Path(std::path::PathBuf),

    /// PuTTY's Pageant, on Windows.
    Pageant,
}
