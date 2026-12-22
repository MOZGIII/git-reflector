//! Checking upstream credentials.

/// Why a credential entry is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Both or neither of `agent` and `key_file` are set.
    #[error("set exactly one of `agent` or `key_file`")]
    NotExactlyOneKind,

    /// `passphrase_env` is set next to `agent`.
    #[error("`passphrase_env` only goes with `key_file`")]
    PassphraseWithoutKeyFile,

    /// `key_file` is empty.
    #[error("`key_file`: {0}")]
    KeyFile(#[from] crate::EmptyPathError),

    /// `agent` is neither `*` nor a fingerprint.
    #[error("`agent` must be \"*\" or a \"SHA256:...\" fingerprint, not {0:?}")]
    Fingerprint(String),
}

/// Checks a credential entry, resolving a key file path with `bases`.
pub(crate) fn parse(
    raw: gr_config::written::Credential,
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
            let passphrase_env = raw.passphrase_env.map(|name| name.0);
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
