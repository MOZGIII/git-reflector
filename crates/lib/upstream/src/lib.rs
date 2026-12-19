//! Connections to upstream git hosts, logged in with credentials only the reflector's host holds.

mod agent;
mod host_key;
mod known_hosts;

use mitsein::prelude::*;

pub use self::agent::{AgentClient, AgentConnectError, AgentKeysError, AgentListError, agent_keys};
pub use self::host_key::HostKeyError;
pub use self::known_hosts::{KeyStanding, KnownHosts, SkippedLine};

use self::host_key::HostKeyChecker;

/// How long an upstream connection may stay idle before it is dropped.
const INACTIVITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// How often an upstream that sends nothing is asked whether it is still there.
pub const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// How many keepalives in a row may go unanswered before the connection is dropped.
pub const KEEPALIVE_MAX: usize = 4;

/// The post-quantum hybrid key exchanges, most preferred first.
const POST_QUANTUM_KEX: [russh::kex::Name; 5] = [
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::SNTRUP761X25519_SHA512,
    russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
    russh::kex::MLKEM768NISTP256_SHA256,
    russh::kex::MLKEM1024NISTP384_SHA384,
];

/// The preferred algorithms for `key_exchange`: russh's defaults,
/// with every post-quantum hybrid key exchange first, and the classical ones after them or not
/// at all. The markers russh lists among the key exchanges, for extension negotiation and strict
/// key exchange, stay either way.
pub fn preferred_algorithms(key_exchange: gr_config::KeyExchangePolicy) -> russh::Preferred {
    let is_marker = |name: &russh::kex::Name| {
        let name = name.as_ref();
        name.starts_with("ext-info-") || name.starts_with("kex-strict-")
    };
    let others = russh::Preferred::DEFAULT
        .kex
        .iter()
        .filter(|name| !POST_QUANTUM_KEX.contains(name))
        .filter(|name| match key_exchange {
            gr_config::KeyExchangePolicy::PostQuantumFirst => true,
            gr_config::KeyExchangePolicy::PostQuantumOnly => is_marker(name),
        })
        .copied();
    let kex: Vec<russh::kex::Name> = POST_QUANTUM_KEX.into_iter().chain(others).collect();
    russh::Preferred {
        kex: kex.into(),
        ..russh::Preferred::DEFAULT
    }
}

/// What tells an upstream host's key is the right one.
#[derive(Debug, Clone, Copy)]
pub enum HostKeyTrust<'a> {
    /// The key is one of these, pinned for the host.
    Pinned(&'a Slice1<ssh_key::public::KeyData>),

    /// The key is in these `known_hosts` entries.
    KnownHosts(&'a std::sync::Arc<KnownHosts>),

    /// Nothing does: every key is refused.
    NoKeys,
}

impl<'a> HostKeyTrust<'a> {
    /// The host's `pinned` keys if it has any, which `known_hosts` doesn't add to, or else the
    /// `known_hosts` entries if there are any.
    pub fn choose(
        pinned: Option<&'a Slice1<ssh_key::public::KeyData>>,
        known_hosts: Option<&'a std::sync::Arc<KnownHosts>>,
    ) -> Self {
        match (pinned, known_hosts) {
            (Some(keys), _) => Self::Pinned(keys),
            (None, Some(known_hosts)) => Self::KnownHosts(known_hosts),
            (None, None) => Self::NoKeys,
        }
    }
}

/// What to connect to, and how to tell it is the right host.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// Where the repository lives.
    pub address: &'a gr_repo::Address,

    /// What tells the host's key is the right one.
    pub host_key_trust: HostKeyTrust<'a>,

    /// The SSH agent, if not the platform's default.
    pub agent: Option<&'a gr_config::AgentLocation>,

    /// Which key exchanges to take.
    pub key_exchange: gr_config::KeyExchangePolicy,

    /// How long the host has to accept the connection and finish the key exchange, and then
    /// again to log the reflector in, every credential of the chain together.
    pub timeout: gr_config::NonZeroDuration,
}

/// A logged-in connection to an upstream host.
pub struct Connection {
    /// The SSH session with the host, logged in.
    handle: russh::client::Handle<HostKeyChecker>,

    /// The index, in the chain [`connect`] got, of the credential that logged in.
    pub credential_index: usize,
}

/// Why connecting to an upstream host failed.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The host didn't finish the key exchange, or the login, in time.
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
    Login(Vec1<LoginError>),
}

/// Describes why each credential failed: the one reason alone, or every reason numbered by
/// the credential's place in the chain.
fn describe_failures(failures: &Slice1<LoginError>) -> String {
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

/// Why an upstream host didn't run a command.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// The SSH session failed.
    #[error(transparent)]
    Session(Box<russh::Error>),

    /// The host refused to run it.
    #[error("the upstream refused to run it")]
    Refused,

    /// The host closed the channel without answering.
    #[error("the upstream closed the channel without answering")]
    Closed,
}

/// The keys a login offered an upstream host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferedKeys {
    /// The key in a key file.
    KeyFile(std::path::PathBuf),

    /// The SSH agent's keys that fit the credential.
    Agent,
}

impl std::fmt::Display for OfferedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyFile(path) => write!(f, "key file {}", path.display()),
            Self::Agent => f.write_str("the SSH agent key(s)"),
        }
    }
}

/// Why logging in to an upstream host failed.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// The key file isn't among the loaded ones.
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
    #[error("{host} rejected {offered}")]
    Rejected {
        /// The host's name, as the repository's address has it.
        host: String,

        /// What was offered.
        offered: OfferedKeys,
    },

    /// The SSH session failed during the login.
    #[error("logging in: {0}")]
    Session(Box<russh::Error>),
}

/// Private keys read in advance from key files, by the path they were read from.
pub type KeyFiles =
    std::collections::HashMap<std::path::PathBuf, std::sync::Arc<ssh_key::PrivateKey>>;

/// Connects to the host `target` names, checks its host key, and logs in with the first of
/// `credentials` that works, taking the keys of key-file credentials from `key_files`.
///
/// Every credential is tried on the same connection, so a host that limits login attempts
/// counts them all: GitHub, for one, gives up after about six keys.
pub async fn connect(
    target: Target<'_>,
    credentials: &Slice1<gr_config::Credential>,
    key_files: &KeyFiles,
) -> Result<Connection, ConnectError> {
    let address = target.address;
    let host = address.host.connect_name();
    let port = address.port.get();
    let target_name = format!("{}:{port}", address.host);

    let config = std::sync::Arc::new(russh::client::Config {
        inactivity_timeout: Some(INACTIVITY_TIMEOUT),
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        preferred: preferred_algorithms(target.key_exchange),
        ..Default::default()
    });
    let (check, rejection) = HostKeyChecker::new(&target);
    let connecting = russh::client::connect(config, (host, port), check);
    let handle = match tokio::time::timeout(target.timeout.get(), connecting).await {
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

    let logging_in = log_in_with_first(handle, target, credentials, key_files);
    match tokio::time::timeout(target.timeout.get(), logging_in).await {
        Ok(logged_in) => logged_in.map_err(ConnectError::Login),
        Err(_) => Err(ConnectError::Timeout(target_name)),
    }
}

/// Logs in on `handle` with the first of `credentials` that works, or returns why each one
/// tried didn't.
async fn log_in_with_first(
    mut handle: russh::client::Handle<HostKeyChecker>,
    target: Target<'_>,
    credentials: &Slice1<gr_config::Credential>,
    key_files: &KeyFiles,
) -> Result<Connection, Vec1<LoginError>> {
    let (first, rest) = credentials.split_first();
    let mut failures = match log_in_with(&mut handle, target, first, key_files).await {
        Ok(()) => {
            return Ok(Connection {
                handle,
                credential_index: 0,
            });
        }
        Err(failure) => Vec1::from_one(failure),
    };
    for (index, credential) in (1..).zip(rest) {
        // A session that broke down won't take another login.
        if matches!(failures.last(), LoginError::Session(_)) {
            break;
        }
        match log_in_with(&mut handle, target, credential, key_files).await {
            Ok(()) => {
                return Ok(Connection {
                    handle,
                    credential_index: index,
                });
            }
            Err(failure) => failures.push(failure),
        }
    }
    Err(failures)
}

/// Logs in to the host `target` names with `credential`.
async fn log_in_with(
    handle: &mut russh::client::Handle<HostKeyChecker>,
    target: Target<'_>,
    credential: &gr_config::Credential,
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
        gr_config::Credential::KeyFile(key_file) => {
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
                    offered: OfferedKeys::KeyFile(key_file.path.clone()),
                })
            }
        }
        gr_config::Credential::Agent(selector) => {
            let mut agent = agent::connect(target.agent).await?;
            let keys = agent::keys(&mut agent, selector)
                .await?
                .ok_or(LoginError::NoAgentKey)?;
            // A key the agent won't sign with, such as one that needs a touch, leaves the
            // others to try.
            let mut refusal = None;
            let mut offered = false;
            for key in keys {
                match handle
                    .authenticate_publickey_with(user, key, hash, &mut agent)
                    .await
                {
                    Ok(result) if result.success() => return Ok(()),
                    Ok(_) => offered = true,
                    // The session broke down, which no other key gets past.
                    Err(russh::AgentAuthError::Send(_)) => {
                        return Err(LoginError::Session(Box::new(russh::Error::SendError)));
                    }
                    Err(error @ russh::AgentAuthError::Key(_)) => refusal = Some(error),
                }
            }
            match refusal {
                Some(error) if !offered => Err(LoginError::AgentSign(Box::new(error))),
                _ => Err(LoginError::Rejected {
                    host: address.host.to_string(),
                    offered: OfferedKeys::Agent,
                }),
            }
        }
    }
}

impl Connection {
    /// Opens a session and runs `command` in it, with `GIT_PROTOCOL` set if `git_protocol` is
    /// given, once the host says it runs it.
    pub async fn exec(
        &self,
        command: &str,
        git_protocol: Option<&str>,
    ) -> Result<russh::Channel<russh::client::Msg>, ExecError> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|error| ExecError::Session(Box::new(error)))?;
        if let Some(protocol) = git_protocol {
            // A server that refuses the variable falls back to protocol v0, which is fine.
            channel
                .set_env(false, "GIT_PROTOCOL", protocol)
                .await
                .map_err(|error| ExecError::Session(Box::new(error)))?;
        }
        channel
            .exec(true, command)
            .await
            .map_err(|error| ExecError::Session(Box::new(error)))?;
        // The answer comes before any of the command's output: OpenSSH sends it as it starts
        // the command.
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Success) => return Ok(channel),
                Some(russh::ChannelMsg::Failure) => return Err(ExecError::Refused),
                Some(russh::ChannelMsg::Close | russh::ChannelMsg::Eof) | None => {
                    return Err(ExecError::Closed);
                }
                Some(_) => {}
            }
        }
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

#[cfg(test)]
mod tests {
    /// The key exchanges offered for `key_exchange`, by name.
    fn offered(key_exchange: gr_config::KeyExchangePolicy) -> Vec<String> {
        super::preferred_algorithms(key_exchange)
            .kex
            .iter()
            .map(|name| AsRef::<str>::as_ref(name).to_owned())
            .collect()
    }

    #[test]
    fn post_quantum_first() {
        let kex = offered(gr_config::KeyExchangePolicy::PostQuantumFirst);
        let at = |name: &str| kex.iter().position(|offered| offered == name);
        assert_eq!(at("mlkem768x25519-sha256"), Some(0));
        let classical = at("curve25519-sha256").unwrap();
        assert!(at("sntrup761x25519-sha512").unwrap() < classical);
        assert!(at("mlkem1024nistp384-sha384").unwrap() < classical);
        assert!(at("kex-strict-s-v00@openssh.com").is_some());
    }

    #[test]
    fn post_quantum_only() {
        let kex = offered(gr_config::KeyExchangePolicy::PostQuantumOnly);
        let has = |name: &str| kex.iter().any(|offered| offered == name);
        assert_eq!(kex[0], "mlkem768x25519-sha256");
        for classical in [
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group14-sha256",
        ] {
            assert!(!has(classical), "{classical}");
        }
        // Strict key exchange, against prefix truncation, stays on.
        assert!(has("kex-strict-c-v00@openssh.com"));
        assert!(has("kex-strict-s-v00@openssh.com"));
    }
}
