//! Connections to upstream git hosts, logged in with credentials only the reflector's host holds.

mod agent;
mod host_key;
mod known_hosts;

pub use self::agent::{AgentClient, AgentConnectError, AgentKeysError, AgentListError, agent_keys};
pub use self::host_key::HostKeyError;
pub use self::known_hosts::{KeyStanding, KnownHosts, SkippedLine};

use self::host_key::HostKeyChecker;

/// How long to wait for an upstream host to accept the connection and finish the key exchange.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long an upstream connection may stay idle before it is dropped.
const INACTIVITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// The algorithms the reflector offers, on both sides: russh's defaults, which put the
/// post-quantum hybrid key exchanges first, with the NIST-curve ML-KEM hybrids added ahead of
/// the classical ones.
pub fn preferred_algorithms() -> russh::Preferred {
    let mut kex = russh::Preferred::DEFAULT.kex.to_vec();
    let classical = kex
        .iter()
        .position(|name| *name == russh::kex::CURVE25519)
        .unwrap_or(kex.len());
    kex.splice(
        classical..classical,
        [
            russh::kex::MLKEM768NISTP256_SHA256,
            russh::kex::MLKEM1024NISTP384_SHA384,
        ],
    );
    russh::Preferred {
        kex: kex.into(),
        ..russh::Preferred::DEFAULT
    }
}

/// What to connect to, and how to tell it is the right host.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// Where the repository lives.
    pub address: &'a git_reflector_repo::Address,

    /// The host keys pinned for the host, if any are.
    pub pinned_keys: Option<&'a mitsein::slice1::Slice1<ssh_key::public::KeyData>>,

    /// The `known_hosts` entries for hosts without pinned keys.
    pub known_hosts: Option<&'a std::sync::Arc<KnownHosts>>,

    /// The SSH agent, if not the platform's default.
    pub agent: Option<&'a git_reflector_config::AgentLocation>,
}

/// A logged-in connection to an upstream host.
pub struct Connection {
    /// The russh client.
    handle: russh::client::Handle<HostKeyChecker>,

    /// The index, in the chain [`connect`] got, of the credential that logged in.
    pub credential_index: usize,
}

/// Why connecting to an upstream host failed.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The host didn't finish the key exchange in time.
    #[error("timed out connecting to {0}")]
    Timeout(String),

    /// The connection failed before the host key was checked, or for a reason other than it.
    #[error("connecting to {target}: {error}")]
    Connect {
        /// `host:port`.
        target: String,

        /// What failed.
        error: Box<russh::Error>,
    },

    /// The host presented a key the reflector doesn't trust.
    #[error(transparent)]
    HostKey(#[from] HostKeyError),

    /// Every credential failed to log in, each for its reason, in the order they were tried.
    #[error("{}", describe_failures(.0))]
    Login(mitsein::vec1::Vec1<LoginError>),
}

/// Describes why each credential failed: the one reason alone, or every reason numbered by
/// the credential's place in the chain.
fn describe_failures(failures: &mitsein::slice1::Slice1<LoginError>) -> String {
    match failures.split_first() {
        (failure, []) => failure.to_string(),
        _ => {
            let reasons: Vec<String> = failures
                .iter()
                .enumerate()
                .map(|(index, failure)| format!("[{index}] {failure}"))
                .collect();
            format!("no credential worked: {}", reasons.join("; "))
        }
    }
}

/// Why logging in to an upstream host failed.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// The key file isn't among those loaded with the configuration, as when it couldn't be
    /// read or decrypted then.
    #[error("key file {} isn't loaded", .0.display())]
    KeyFileNotLoaded(std::path::PathBuf),

    /// The SSH agent couldn't be reached.
    #[error(transparent)]
    AgentConnect(#[from] AgentConnectError),

    /// The SSH agent didn't list its keys.
    #[error(transparent)]
    AgentList(#[from] AgentListError),

    /// No key in the agent fits the credential.
    #[error("no matching key in the SSH agent")]
    NoAgentKey,

    /// The agent refused to sign the login.
    #[error("the SSH agent refused to sign: {0}")]
    AgentSign(Box<russh::AgentAuthError>),

    /// The host turned down every key offered.
    #[error("{host} rejected {what}")]
    Rejected {
        /// The host.
        host: String,

        /// What was offered.
        what: String,
    },

    /// The SSH session failed during the login.
    #[error("logging in: {0}")]
    Session(Box<russh::Error>),
}

/// Private keys read in advance from key files, by the path they were read from.
pub type KeyFiles =
    std::collections::HashMap<std::path::PathBuf, std::sync::Arc<russh::keys::PrivateKey>>;

/// Connects to the host `target` names, checks its host key, and logs in with the first of
/// `credentials` that works, taking the keys of key-file credentials from `key_files`.
///
/// Every credential is tried on the same connection, so a host that limits login attempts
/// counts them all: GitHub, for one, gives up after about six keys.
pub async fn connect(
    target: Target<'_>,
    credentials: &mitsein::slice1::Slice1<git_reflector_config::Credential>,
    key_files: &KeyFiles,
) -> Result<Connection, ConnectError> {
    let address = target.address;
    let host = address.host.connect_name();
    let port = address.port.get();
    let target_name = format!("{}:{port}", address.host);

    let config = std::sync::Arc::new(russh::client::Config {
        inactivity_timeout: Some(INACTIVITY_TIMEOUT),
        preferred: preferred_algorithms(),
        ..Default::default()
    });
    let (check, rejection) = HostKeyChecker::new(&target);
    let connecting = russh::client::connect(config, (host, port), check);
    let mut handle = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Err(_) => return Err(ConnectError::Timeout(target_name)),
        Ok(Ok(handle)) => handle,
        Ok(Err(error)) => {
            return Err(match rejection.take() {
                Some(rejection) => ConnectError::HostKey(rejection),
                None => ConnectError::Connect {
                    target: target_name,
                    error: Box::new(error),
                },
            });
        }
    };

    let (first, rest) = credentials.split_first();
    let mut failures = match login(&mut handle, target, first, key_files).await {
        Ok(()) => {
            return Ok(Connection {
                handle,
                credential_index: 0,
            });
        }
        Err(failure) => mitsein::vec1::Vec1::from_one(failure),
    };
    for (index, credential) in (1..).zip(rest) {
        // A session that broke down won't take another login.
        if matches!(failures.last(), LoginError::Session(_)) {
            break;
        }
        match login(&mut handle, target, credential, key_files).await {
            Ok(()) => {
                return Ok(Connection {
                    handle,
                    credential_index: index,
                });
            }
            Err(failure) => failures.push(failure),
        }
    }
    Err(ConnectError::Login(failures))
}

/// Logs in to the host `target` names with `credential`.
async fn login(
    handle: &mut russh::client::Handle<HostKeyChecker>,
    target: Target<'_>,
    credential: &git_reflector_config::Credential,
    key_files: &KeyFiles,
) -> Result<(), LoginError> {
    let session = |error| LoginError::Session(Box::new(error));
    let address = target.address;
    let user = address.user.as_str();
    let hash = handle
        .best_supported_rsa_hash()
        .await
        .map_err(session)?
        .flatten();
    match credential {
        git_reflector_config::Credential::KeyFile(key_file) => {
            let key = key_files
                .get(&key_file.path)
                .ok_or_else(|| LoginError::KeyFileNotLoaded(key_file.path.clone()))?;
            let key = russh::keys::PrivateKeyWithHashAlg::new(std::sync::Arc::clone(key), hash);
            let result = handle
                .authenticate_publickey(user, key)
                .await
                .map_err(session)?;
            if result.success() {
                Ok(())
            } else {
                Err(LoginError::Rejected {
                    host: address.host.to_string(),
                    what: format!("key file {}", key_file.path.display()),
                })
            }
        }
        git_reflector_config::Credential::Agent(selector) => {
            let mut agent = agent::connect(target.agent).await?;
            let keys = agent::keys(&mut agent, selector).await?;
            if keys.is_empty() {
                return Err(LoginError::NoAgentKey);
            }
            for key in keys {
                let result = handle
                    .authenticate_publickey_with(user, key, hash, &mut agent)
                    .await
                    .map_err(|error| LoginError::AgentSign(Box::new(error)))?;
                if result.success() {
                    return Ok(());
                }
            }
            Err(LoginError::Rejected {
                host: address.host.to_string(),
                what: "the SSH agent key(s)".to_owned(),
            })
        }
    }
}

impl Connection {
    /// Opens a session and runs `command` in it, with `GIT_PROTOCOL` set if `git_protocol` is
    /// given.
    pub async fn exec(
        &self,
        command: &str,
        git_protocol: Option<&str>,
    ) -> Result<russh::Channel<russh::client::Msg>, russh::Error> {
        let channel = self.handle.channel_open_session().await?;
        if let Some(protocol) = git_protocol {
            // A server that refuses the variable falls back to protocol v0, which is fine.
            channel.set_env(false, "GIT_PROTOCOL", protocol).await?;
        }
        channel.exec(true, command).await?;
        Ok(channel)
    }

    /// Closes the connection.
    pub async fn disconnect(self) {
        // The connection is going away either way; a failure to say so politely doesn't matter.
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}
