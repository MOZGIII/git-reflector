//! The SSH server identities connect to: public-key login, git services only, each request
//! checked against the policy and relayed to the upstream.

mod audit_log;
mod command;
mod relay;

pub use self::command::{Command, CommandError, Service};

/// How long a client gets between a failed login attempt and the next.
const AUTH_REJECTION_TIME: std::time::Duration = std::time::Duration::from_millis(500);

/// How long a client connection may stay idle before it is dropped.
const INACTIVITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// The longest `GIT_PROTOCOL` value passed on upstream.
const MAX_GIT_PROTOCOL_LEN: usize = 64;

/// Serves clients on `listen` until the listener fails.
///
/// The configuration at `config_path` is read again for each connection, so edits apply to new
/// connections without a restart.
pub async fn run(
    config_path: std::path::PathBuf,
    host_key: russh::keys::PrivateKey,
    listen: std::net::SocketAddr,
) -> std::io::Result<()> {
    use russh::server::Server as _;
    let config = std::sync::Arc::new(russh::server::Config {
        methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
        keys: vec![host_key],
        auth_rejection_time: AUTH_REJECTION_TIME,
        auth_rejection_time_initial: Some(std::time::Duration::ZERO),
        inactivity_timeout: Some(INACTIVITY_TIMEOUT),
        nodelay: true,
        ..Default::default()
    });
    tracing::info!("listening on {listen}");
    Server { config_path }.run_on_address(config, listen).await
}

/// Makes a handler for each connection.
#[derive(Debug, Clone)]
struct Server {
    /// The configuration file.
    config_path: std::path::PathBuf,
}

impl russh::server::Server for Server {
    type Handler = Connection;

    fn new_client(&mut self, peer: Option<std::net::SocketAddr>) -> Connection {
        Connection {
            config_path: self.config_path.clone(),
            peer,
            config: None,
            identity: None,
            channels: std::collections::HashMap::new(),
            git_protocol: std::collections::HashMap::new(),
        }
    }

    fn handle_session_error(&mut self, error: <Connection as russh::server::Handler>::Error) {
        tracing::debug!("session ended with an error: {error}");
    }
}

/// One client connection.
struct Connection {
    /// The configuration file.
    config_path: std::path::PathBuf,

    /// The client's address.
    peer: Option<std::net::SocketAddr>,

    /// The configuration as read for this connection's login, used for all its requests.
    config: Option<std::sync::Arc<git_reflector_config::Config>>,

    /// The identity the client logged in as.
    identity: Option<git_reflector_policy::IdentityName>,

    /// Session channels opened but not yet given a command.
    channels: std::collections::HashMap<russh::ChannelId, russh::Channel<russh::server::Msg>>,

    /// The `GIT_PROTOCOL` each channel asked for.
    git_protocol: std::collections::HashMap<russh::ChannelId, String>,
}

impl Connection {
    /// The configuration for this connection, read now if it hasn't been yet.
    fn config(&mut self) -> Option<std::sync::Arc<git_reflector_config::Config>> {
        if self.config.is_none() {
            match git_reflector_config_loader::load(&self.config_path) {
                Ok(config) => self.config = Some(std::sync::Arc::new(config)),
                Err(error) => tracing::error!("refusing a connection: {error}"),
            }
        }
        self.config.clone()
    }

    /// The identity `key` belongs to under this connection's configuration.
    fn identify(
        &mut self,
        key: &russh::keys::PublicKey,
    ) -> Option<git_reflector_policy::IdentityName> {
        self.config()?.policy.identify(key.key_data()).cloned()
    }
}

/// Sends `message` to the client's stderr and ends the channel with exit status 1.
async fn refuse(channel: &russh::Channel<russh::server::Msg>, message: String) {
    // The client may be gone already; there is nobody left to tell then.
    let _ = channel
        .extended_data_bytes(1, format!("git-reflector: {message}\n").into_bytes())
        .await;
    finish(channel, 1).await;
}

/// Ends the channel with `status`.
async fn finish(channel: &russh::Channel<russh::server::Msg>, status: u32) {
    // As in `refuse`, a client that went away can't be told anything.
    let _ = channel.exit_status(status).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        Ok(if self.identify(offer.public_key).is_some() {
            russh::server::Auth::Accept
        } else {
            russh::server::Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        match self.identify(key.public_key) {
            Some(identity) => {
                tracing::debug!(peer = ?self.peer, %identity, "logged in");
                self.identity = Some(identity);
                Ok(russh::server::Auth::Accept)
            }
            None => {
                let fingerprint = key.public_key.fingerprint(russh::keys::HashAlg::Sha256);
                tracing::info!(peer = ?self.peer, user, %fingerprint, "unknown key refused");
                Ok(russh::server::Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: russh::ChannelId,
        name: &str,
        value: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let allowed = name == "GIT_PROTOCOL"
            && value.len() <= MAX_GIT_PROTOCOL_LEN
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "=:.,_-".contains(c));
        if allowed {
            self.git_protocol.insert(channel, value.to_owned());
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: russh::ChannelId,
        _name: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let identity = self.identity.clone();
        if let Some(channel) = self.channels.remove(&channel) {
            tokio::spawn(async move {
                let who = identity.map_or_else(String::new, |i| format!(" {i}"));
                let message =
                    format!("hi{who}, you are logged in, but there is no shell access here");
                refuse(&channel, message).await;
            });
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let Some(client) = self.channels.remove(&channel) else {
            return session.channel_failure(channel);
        };
        session.channel_success(channel)?;
        let (Some(config), Some(identity)) = (self.config.clone(), self.identity.clone()) else {
            return Ok(());
        };
        let command = String::from_utf8_lossy(data).into_owned();
        let request = relay::Request {
            client,
            config,
            entry: git_reflector_audit::Entry::new(
                std::time::SystemTime::now(),
                self.peer.map(|peer| peer.to_string()),
                identity.to_string(),
                command.clone(),
            ),
            identity,
            command,
            git_protocol: self.git_protocol.remove(&channel),
        };
        tokio::spawn(relay::handle(request));
        Ok(())
    }
}
