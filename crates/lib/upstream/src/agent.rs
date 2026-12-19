//! The SSH agent that holds the host's keys.

use mitsein::prelude::*;

/// A connection to the SSH agent.
pub type AgentClient = russh::keys::agent::client::AgentClient<
    Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin + 'static>,
>;

/// Why the SSH agent couldn't be reached.
#[derive(Debug, thiserror::Error)]
pub enum AgentConnectError {
    /// No agent is configured, and `SSH_AUTH_SOCK` isn't set.
    #[error("no SSH agent: SSH_AUTH_SOCK is not set and `agent` is not configured")]
    NoAgent,

    /// `SSH_AUTH_SOCK` couldn't be read.
    #[error(transparent)]
    Env(#[from] envfury::Error<envfury::ValueError<std::convert::Infallible>>),

    /// The configured kind of agent doesn't exist on this platform.
    #[error("{0} is not available on this platform")]
    Unsupported(&'static str),

    /// The agent couldn't be reached.
    #[error("connecting to the SSH agent at {location}: {error}")]
    Connect {
        /// Where the agent was looked for.
        location: String,

        /// What failed.
        error: Box<russh::keys::Error>,
    },
}

/// The SSH agent didn't list its keys.
#[derive(Debug, thiserror::Error)]
#[error("listing the SSH agent's keys: {0}")]
pub struct AgentListError(pub Box<russh::keys::Error>);

/// Why the SSH agent's keys couldn't be listed.
#[derive(Debug, thiserror::Error)]
pub enum AgentKeysError {
    /// The agent couldn't be reached.
    #[error(transparent)]
    Connect(#[from] AgentConnectError),

    /// The agent didn't list its keys.
    #[error(transparent)]
    List(#[from] AgentListError),
}

/// Connects to the agent at `location`, or to the platform's default agent.
pub async fn connect(
    location: Option<&gr_config::AgentLocation>,
) -> Result<AgentClient, AgentConnectError> {
    #[cfg(unix)]
    {
        let path = match location {
            Some(gr_config::AgentLocation::Path(path)) => path.clone(),
            Some(gr_config::AgentLocation::Pageant) => {
                return Err(AgentConnectError::Unsupported("Pageant"));
            }
            None => envfury::maybe::<std::path::PathBuf>("SSH_AUTH_SOCK")?
                .ok_or(AgentConnectError::NoAgent)?,
        };
        let client = russh::keys::agent::client::AgentClient::connect_uds(&path)
            .await
            .map_err(|error| AgentConnectError::Connect {
                location: path.display().to_string(),
                error: Box::new(error),
            })?;
        Ok(client.dynamic())
    }
    #[cfg(windows)]
    {
        /// The pipe Windows' own OpenSSH agent listens on.
        const OPENSSH_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
        let path = match location {
            Some(gr_config::AgentLocation::Pageant) => {
                let client = russh::keys::agent::client::AgentClient::connect_pageant()
                    .await
                    .map_err(|error| AgentConnectError::Connect {
                        location: "Pageant".to_owned(),
                        error: Box::new(error),
                    })?;
                return Ok(client.dynamic());
            }
            Some(gr_config::AgentLocation::Path(path)) => path.clone(),
            None => envfury::maybe::<std::path::PathBuf>("SSH_AUTH_SOCK")?
                .unwrap_or_else(|| OPENSSH_PIPE.into()),
        };
        let client = russh::keys::agent::client::AgentClient::connect_named_pipe(&path)
            .await
            .map_err(|error| AgentConnectError::Connect {
                location: path.display().to_string(),
                error: Box::new(error),
            })?;
        Ok(client.dynamic())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = location;
        Err(AgentConnectError::Unsupported("an SSH agent"))
    }
}

/// The agent's keys that `selector` picks, in the agent's order, or `None` if it picks none.
pub async fn keys(
    agent: &mut AgentClient,
    selector: &gr_config::credential::AgentKeySelector,
) -> Result<Option<Vec1<ssh_key::PublicKey>>, AgentListError> {
    let keys: Vec<_> = list(agent)
        .await?
        .into_iter()
        .map(|(key, _)| key)
        .filter(|key| match selector {
            gr_config::credential::AgentKeySelector::Any => true,
            gr_config::credential::AgentKeySelector::Fingerprint(fingerprint) => {
                key.fingerprint(ssh_key::HashAlg::Sha256) == *fingerprint
            }
        })
        .collect();
    Ok(Vec1::try_from(keys).ok())
}

/// The agent's plain public keys and their comments. Certificates are left out.
async fn list(
    agent: &mut AgentClient,
) -> Result<Vec<(ssh_key::PublicKey, String)>, AgentListError> {
    Ok(agent
        .request_identities()
        .await
        .map_err(|error| AgentListError(Box::new(error)))?
        .into_iter()
        .filter_map(|identity| match identity {
            russh::keys::agent::AgentIdentity::PublicKey { key, comment } => Some((key, comment)),
            russh::keys::agent::AgentIdentity::Certificate { .. } => None,
        })
        .collect())
}

/// The public keys in the agent at `location`, or in the platform's default agent, with their
/// comments.
pub async fn agent_keys(
    location: Option<&gr_config::AgentLocation>,
) -> Result<Vec<(ssh_key::PublicKey, String)>, AgentKeysError> {
    Ok(list(&mut connect(location).await?).await?)
}
