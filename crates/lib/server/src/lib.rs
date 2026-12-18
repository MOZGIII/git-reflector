//! The SSH server identities connect to: public-key login, git services only, each request
//! checked against the policy and relayed to the upstream.

mod command;
mod relay;
mod slots;

use mitsein::prelude::*;

use self::slots::{IdentitySlot, IdentitySlots};

pub use self::command::{Command, CommandError, GitProtocol, GitService, RequestPath};

/// How long a client gets between a failed login attempt and the next.
const AUTH_REJECTION_TIME: std::time::Duration = std::time::Duration::from_millis(500);

/// How long a client connection may stay idle before it is dropped.
const INACTIVITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

/// How long to wait before accepting again after `accept` fails, such as when the process is
/// out of file descriptors.
const ACCEPT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

/// What the server works from: the configuration, and the files it names, read in advance.
#[derive(Debug)]
pub struct Setup {
    /// The configuration.
    pub config: git_reflector_config::Config,

    /// The keys of the configuration's key-file credentials.
    pub key_files: git_reflector_upstream::KeyFiles,

    /// The entries of the configuration's `known_hosts` file, if it names one.
    pub known_hosts: Option<std::sync::Arc<git_reflector_upstream::KnownHosts>>,
}

/// How the server is told to stop.
///
/// Cancelling `drain` stops it gracefully: no new connections and no new commands, while
/// transfers in progress finish. Cancelling `abort` cuts those transfers off too.
#[derive(Debug, Clone, Default)]
pub struct ShutdownTokens {
    /// Cancelled to stop taking work and let what is running finish.
    pub drain: tokio_util::sync::CancellationToken,

    /// Cancelled to stop now, cutting off transfers in progress.
    pub abort: tokio_util::sync::CancellationToken,
}

impl ShutdownTokens {
    /// Whether the server is stopping, gracefully or not.
    pub fn is_stopping(&self) -> bool {
        self.drain.is_cancelled() || self.abort.is_cancelled()
    }

    /// Resolves once the server is to stop, gracefully or not.
    async fn stopping(&self) {
        tokio::select! {
            () = self.drain.cancelled() => {}
            () = self.abort.cancelled() => {}
        }
    }
}

/// Serves clients on `listen` until `shutdown` says to stop, then waits for every connection
/// to end. Each request goes in `audit`.
///
/// Each connection works from the setup `setup` holds when it is accepted, so a new setup
/// applies to the connections after it.
pub async fn run<L: git_reflector_audit::Log>(
    setup: tokio::sync::watch::Receiver<std::sync::Arc<Setup>>,
    host_keys: Vec1<russh::keys::PrivateKey>,
    listen: std::net::SocketAddr,
    limits: git_reflector_config::Limits,
    audit: L,
    shutdown: ShutdownTokens,
) -> std::io::Result<()> {
    let configs = SessionConfigs::new(host_keys.into());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("listening on {listen}");

    let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.connections.get()));
    let identity_slots = IdentitySlots::new(limits.connections_per_identity);
    let sessions = tokio_util::task::TaskTracker::new();
    let relays = tokio_util::task::TaskTracker::new();
    // Cancelled once the relays are done, to end the sessions that are left.
    let disconnect = tokio_util::sync::CancellationToken::new();
    loop {
        let (stream, peer) = tokio::select! {
            () = shutdown.stopping() => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!("accepting a connection: {error}");
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    continue;
                }
            },
        };
        let Ok(permit) = std::sync::Arc::clone(&connections).try_acquire_owned() else {
            tracing::warn!(%peer, "refusing a connection: {} are open already", limits.connections);
            continue;
        };
        // The setup the connection works from, from login to its last request.
        let current = std::sync::Arc::clone(&setup.borrow());
        let config = configs.for_key_exchange(current.config.key_exchange);
        let (logged_in, login) = tokio::sync::oneshot::channel();
        let connection = Connection {
            setup: current,
            peer,
            channels: std::collections::HashMap::new(),
            git_protocol: std::collections::HashMap::new(),
            shutdown: shutdown.clone(),
            relays: relays.clone(),
            audit: audit.clone(),
            identity_slots: identity_slots.clone(),
            login: Login::Pending(logged_in),
        };
        let deadline = tokio::time::Instant::now() + limits.login_timeout.get();
        let disconnect = disconnect.clone();
        sessions.spawn(async move {
            serve(config, stream, connection, login, deadline, disconnect).await;
            drop(permit);
        });
    }
    drop(listener);

    relays.close();
    if !relays.is_empty() {
        tracing::info!(
            "shutting down: waiting for {} transfer(s) to finish",
            relays.len()
        );
    }
    relays.wait().await;
    disconnect.cancel();
    sessions.close();
    sessions.wait().await;
    tracing::info!("stopped");
    Ok(())
}

/// The russh server configuration for each [`git_reflector_config::KeyExchange`] setting, so a
/// connection can take the one the setup it works from asks for.
struct SessionConfigs {
    /// For [`git_reflector_config::KeyExchange::PostQuantumFirst`].
    post_quantum_first: std::sync::Arc<russh::server::Config>,

    /// For [`git_reflector_config::KeyExchange::PostQuantumOnly`].
    post_quantum_only: std::sync::Arc<russh::server::Config>,
}

impl SessionConfigs {
    /// The configurations for a server with `host_keys`.
    fn new(host_keys: Vec<russh::keys::PrivateKey>) -> Self {
        let config = |key_exchange| {
            std::sync::Arc::new(russh::server::Config {
                methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
                keys: host_keys.clone(),
                auth_rejection_time: AUTH_REJECTION_TIME,
                auth_rejection_time_initial: Some(std::time::Duration::ZERO),
                inactivity_timeout: Some(INACTIVITY_TIMEOUT),
                nodelay: true,
                preferred: git_reflector_upstream::preferred_algorithms(key_exchange),
                ..Default::default()
            })
        };
        Self {
            post_quantum_first: config(git_reflector_config::KeyExchange::PostQuantumFirst),
            post_quantum_only: config(git_reflector_config::KeyExchange::PostQuantumOnly),
        }
    }

    /// The configuration for `key_exchange`.
    fn for_key_exchange(
        &self,
        key_exchange: git_reflector_config::KeyExchange,
    ) -> std::sync::Arc<russh::server::Config> {
        std::sync::Arc::clone(match key_exchange {
            git_reflector_config::KeyExchange::PostQuantumFirst => &self.post_quantum_first,
            git_reflector_config::KeyExchange::PostQuantumOnly => &self.post_quantum_only,
        })
    }
}

/// Runs the SSH session on `stream` until it ends or `disconnect` says to end it. A client
/// that hasn't logged in, as `login` reports, by `deadline` is disconnected.
async fn serve<L: git_reflector_audit::Log>(
    config: std::sync::Arc<russh::server::Config>,
    stream: tokio::net::TcpStream,
    connection: Connection<L>,
    login: tokio::sync::oneshot::Receiver<()>,
    deadline: tokio::time::Instant,
    disconnect: tokio_util::sync::CancellationToken,
) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!("setting TCP_NODELAY: {error}");
    }
    let peer = connection.peer;
    let started = tokio::select! {
        started = russh::server::run_stream(config, stream, connection) => started,
        // Dropping the half-set-up session closes the stream.
        () = disconnect.cancelled() => return,
        () = tokio::time::sleep_until(deadline) => {
            tracing::info!(%peer, "the SSH handshake timed out");
            return;
        }
    };
    let mut session = match started {
        Ok(session) => session,
        Err(error) => {
            tracing::debug!(%peer, "setting up a session: {error}");
            return;
        }
    };
    let handle = session.handle();
    let end = |reason: &'static str| {
        let handle = handle.clone();
        async move {
            // A client that is gone already can't be told; the session ends either way.
            let _ = handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    reason.to_owned(),
                    String::new(),
                )
                .await;
        }
    };
    let logged_in = tokio::select! {
        result = &mut session => Err(result),
        () = disconnect.cancelled() => {
            end("the reflector is shutting down").await;
            Err((&mut session).await)
        }
        () = tokio::time::sleep_until(deadline) => {
            tracing::info!(%peer, "the login timed out");
            end("the login timed out").await;
            Err((&mut session).await)
        }
        // A login that fails for good drops the sender, which ends the wait too.
        Ok(()) = login => Ok(()),
    };
    let result = match logged_in {
        Err(result) => result,
        Ok(()) => tokio::select! {
            result = &mut session => result,
            () = disconnect.cancelled() => {
                end("the reflector is shutting down").await;
                session.await
            }
        },
    };
    if let Err(error) = result {
        tracing::debug!(%peer, "session ended with an error: {error}");
    }
}

/// One client connection.
struct Connection<L> {
    /// What the connection works from.
    setup: std::sync::Arc<Setup>,

    /// The client's address.
    peer: std::net::SocketAddr,

    /// Session channels opened but not yet given a command.
    channels: std::collections::HashMap<russh::ChannelId, russh::Channel<russh::server::Msg>>,

    /// The `GIT_PROTOCOL` each channel asked for.
    git_protocol: std::collections::HashMap<russh::ChannelId, GitProtocol>,

    /// How the server is told to stop.
    shutdown: ShutdownTokens,

    /// The server's relays, which it waits for before it stops.
    relays: tokio_util::task::TaskTracker,

    /// Where audit entries go.
    audit: L,

    /// The server's count of connections per identity.
    identity_slots: IdentitySlots,

    /// Whether the client has logged in.
    login: Login,
}

/// Whether a client has logged in.
enum Login {
    /// Not yet; the sender is told when it does.
    Pending(tokio::sync::oneshot::Sender<()>),

    /// It has.
    LoggedIn {
        /// The identity it logged in as.
        identity: git_reflector_policy::IdentityName,

        /// Its place in the identity's count of connections, held for as long as the connection
        /// lasts: dropping it gives the place back.
        _slot: IdentitySlot,
    },
}

impl<L> Connection<L> {
    /// The identity `key` belongs to under this connection's configuration.
    fn identify(&self, key: &russh::keys::PublicKey) -> Option<git_reflector_policy::IdentityName> {
        self.setup.config.policy.identify(key.key_data()).cloned()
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

impl<L: git_reflector_audit::Log> russh::server::Handler for Connection<L> {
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
                let Some(slot) = self.identity_slots.take(&identity) else {
                    tracing::info!(
                        peer = %self.peer,
                        %identity,
                        "refused: the identity has as many connections open as it may"
                    );
                    return Ok(russh::server::Auth::reject());
                };
                tracing::debug!(peer = %self.peer, %identity, "logged in");
                let logged_in = Login::LoggedIn {
                    identity,
                    _slot: slot,
                };
                if let Login::Pending(notify) = std::mem::replace(&mut self.login, logged_in) {
                    // The session's task waits for this; if it's gone, so is the session.
                    let _ = notify.send(());
                }
                Ok(russh::server::Auth::Accept)
            }
            None => {
                let fingerprint = key.public_key.fingerprint(russh::keys::HashAlg::Sha256);
                tracing::info!(peer = %self.peer, user, %fingerprint, "unknown key refused");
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
        match GitProtocol::parse(value).filter(|_| name == "GIT_PROTOCOL") {
            Some(protocol) => {
                self.git_protocol.insert(channel, protocol);
                session.channel_success(channel)
            }
            None => session.channel_failure(channel),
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
        let identity = match &self.login {
            Login::LoggedIn { identity, .. } => Some(identity.clone()),
            Login::Pending(_) => None,
        };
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
        let Login::LoggedIn { identity, .. } = &self.login else {
            return Ok(());
        };
        let identity = identity.clone();
        let command = String::from_utf8_lossy(data).into_owned();
        let request = relay::Request {
            client,
            setup: std::sync::Arc::clone(&self.setup),
            entry: git_reflector_audit::Entry::new(
                std::time::SystemTime::now(),
                self.peer.to_string(),
                identity.to_string(),
                command.clone(),
            ),
            identity,
            command,
            git_protocol: self.git_protocol.remove(&channel),
            shutdown: self.shutdown.clone(),
            audit: self.audit.clone(),
        };
        self.relays.spawn(relay::handle(request));
        Ok(())
    }
}
