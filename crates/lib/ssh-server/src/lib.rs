//! The SSH server identities connect to: public-key login, git services only, each request
//! checked against the policy and relayed to the upstream.

mod channel;
pub mod command;
mod identity_slots;
mod relay;

use mitsein::prelude::*;

use self::identity_slots::{IdentitySlot, IdentitySlots};

pub use self::command::Command;

/// How long a client gets between a failed login attempt and the next.
const AUTH_REJECTION_TIME: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_millis(500).unwrap();

/// How long a session gets to say goodbye: to send its disconnect, and then to end. A client
/// that stopped reading never lets the disconnect through, so its connection is dropped then.
const GOODBYE_GRACE: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(2).unwrap();

/// How long a client connection may stay idle before it is dropped.
const INACTIVITY_TIMEOUT: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(3600).unwrap();

/// How long to wait before accepting again after `accept` fails, such as when the process is
/// out of file descriptors.
const ACCEPT_RETRY_DELAY: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_millis(100).unwrap();

/// What the server decides and relays requests under. A new setup applies to the connections
/// accepted after it.
#[derive(Debug)]
pub struct Setup {
    /// Who may reach what, and with which credentials.
    pub policy: gr_policy::Policy<std::sync::Arc<CredentialChain>>,

    /// Which key exchanges to take, from clients and from upstreams.
    pub key_exchange: gr_ssh_core::KeyExchangePolicy,

    /// The SSH host keys pinned for each upstream host, or port of one.
    pub pinned_host_keys:
        std::collections::HashMap<gr_repo_url::HostSelector, Vec1<ssh_key::public::KeyData>>,

    /// The entries of a `known_hosts` file, for the upstream hosts without pinned keys.
    pub known_hosts: Option<std::sync::Arc<gr_ssh_client::KnownHosts>>,

    /// The SSH agent, if not the platform's default.
    pub agent: Option<gr_ssh_client_core::AgentLocation>,

    /// The keys of the key-file credentials, read in advance.
    pub key_files: gr_ssh_client::KeyFiles,

    /// How long an upstream has for each of connecting, logging the reflector in and starting
    /// a command.
    pub upstream_timeout: gr_nonzero_duration::NonZeroDuration,
}

impl Setup {
    /// The keys pinned for the host of `address`: those for its port if there are any, or else
    /// those for the whole host.
    pub fn pinned_keys(
        &self,
        address: &gr_repo_url::Address,
    ) -> Option<&Slice1<ssh_key::public::KeyData>> {
        gr_repo_url::HostSelector::lookup(&self.pinned_host_keys, address).map(Vec1::as_slice1)
    }
}

/// The credentials an access rule names, to log in upstream with in order until one works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialChain {
    /// The name the chain goes by, as the audit log records it.
    pub name: String,

    /// The credentials, in the order to try them.
    pub credentials: Vec1<gr_ssh_client_core::Credential>,
}

/// Limits on clients. They hold for as long as the server runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How many client connections may be open at once.
    pub connections: std::num::NonZeroUsize,

    /// How many connections one identity may have open at once.
    pub connections_per_identity: std::num::NonZeroUsize,

    /// How long a client has from connecting to logging in, SSH handshake included.
    pub login_timeout: gr_nonzero_duration::NonZeroDuration,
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
pub async fn run<L: gr_audit_log::Log>(
    setup: tokio::sync::watch::Receiver<std::sync::Arc<Setup>>,
    host_keys: Vec1<ssh_key::PrivateKey>,
    listen: std::net::SocketAddr,
    limits: Limits,
    audit: L,
    shutdown: ShutdownTokens,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("listening on {listen}");
    serve_on(listener, setup, host_keys, limits, audit, shutdown).await
}

/// As [`run`], on a listener bound already.
pub async fn serve_on<L: gr_audit_log::Log>(
    listener: tokio::net::TcpListener,
    setup: tokio::sync::watch::Receiver<std::sync::Arc<Setup>>,
    host_keys: Vec1<ssh_key::PrivateKey>,
    limits: Limits,
    audit: L,
    shutdown: ShutdownTokens,
) -> std::io::Result<()> {
    let configs = SessionConfigs::new(&host_keys);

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
                    tokio::time::sleep(ACCEPT_RETRY_DELAY.get()).await;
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
        let config = configs.for_key_exchange(current.key_exchange);
        let (logged_in, login) = tokio::sync::oneshot::channel();
        let connection = Connection {
            setup: current,
            setup_updates: setup.clone(),
            peer,
            open_channels: std::sync::Arc::new(tokio::sync::Semaphore::new(channel::MAX_OPEN)),
            started: std::collections::HashSet::new(),
            shutdown: shutdown.clone(),
            relays: relays.clone(),
            audit: audit.clone(),
            identity_slots: identity_slots.clone(),
            login: LoginState::Pending(logged_in),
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
            "shutting down: open_session for {} transfer(s) to finish",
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

/// The russh server configuration for each [`gr_ssh_core::KeyExchangePolicy`] setting.
struct SessionConfigs {
    /// For [`gr_ssh_core::KeyExchangePolicy::PostQuantumFirst`].
    post_quantum_first: std::sync::Arc<russh::server::Config>,

    /// For [`gr_ssh_core::KeyExchangePolicy::PostQuantumOnly`].
    post_quantum_only: std::sync::Arc<russh::server::Config>,
}

impl SessionConfigs {
    /// The configurations for a server with `host_keys`.
    fn new(host_keys: &Slice1<ssh_key::PrivateKey>) -> Self {
        let config = |key_exchange| {
            std::sync::Arc::new(russh::server::Config {
                methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
                keys: host_keys.to_vec(),
                auth_rejection_time: AUTH_REJECTION_TIME.get(),
                auth_rejection_time_initial: Some(std::time::Duration::ZERO),
                inactivity_timeout: Some(INACTIVITY_TIMEOUT.get()),
                keepalive_interval: Some(gr_ssh_core::KEEPALIVE_INTERVAL.get()),
                keepalive_max: gr_ssh_core::KEEPALIVE_MAX,
                nodelay: true,
                preferred: gr_ssh_core::preferred_algorithms(key_exchange),
                ..Default::default()
            })
        };
        Self {
            post_quantum_first: config(gr_ssh_core::KeyExchangePolicy::PostQuantumFirst),
            post_quantum_only: config(gr_ssh_core::KeyExchangePolicy::PostQuantumOnly),
        }
    }

    /// The configuration for `key_exchange`.
    fn for_key_exchange(
        &self,
        key_exchange: gr_ssh_core::KeyExchangePolicy,
    ) -> std::sync::Arc<russh::server::Config> {
        std::sync::Arc::clone(match key_exchange {
            gr_ssh_core::KeyExchangePolicy::PostQuantumFirst => &self.post_quantum_first,
            gr_ssh_core::KeyExchangePolicy::PostQuantumOnly => &self.post_quantum_only,
        })
    }
}

/// Runs the SSH session on `stream` until it ends or `disconnect` says to end it. A client
/// that hasn't logged in, as `login` reports, by `deadline` is disconnected.
async fn serve<L: gr_audit_log::Log>(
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
    // Dropping the session, when it doesn't end in time, closes the stream.
    let goodbye = async |session: &mut russh::server::RunningSession<Connection<L>>,
                         reason: &'static str| {
        let _ = tokio::time::timeout(GOODBYE_GRACE.get(), end(reason)).await;
        tokio::time::timeout(GOODBYE_GRACE.get(), session)
            .await
            .ok()
    };
    let logged_in = tokio::select! {
        result = &mut session => Err(Some(result)),
        () = disconnect.cancelled() => {
            Err(goodbye(&mut session, "the reflector is shutting down").await)
        }
        () = tokio::time::sleep_until(deadline) => {
            tracing::info!(%peer, "the login timed out");
            Err(goodbye(&mut session, "the login timed out").await)
        }
        // A login that fails for good drops the sender, which ends the wait too.
        Ok(()) = login => Ok(()),
    };
    let result = match logged_in {
        Err(result) => result,
        Ok(()) => tokio::select! {
            result = &mut session => Some(result),
            () = disconnect.cancelled() => {
                goodbye(&mut session, "the reflector is shutting down").await
            }
        },
    };
    let Some(result) = result else {
        tracing::debug!(%peer, "the session didn't end in time; dropping its connection");
        return;
    };
    if let Err(error) = result {
        tracing::debug!(%peer, "session ended with an error: {error}");
    }
}

/// One client connection.
struct Connection<L> {
    /// What the connection's login works from.
    setup: std::sync::Arc<Setup>,

    /// The current setup, which each command works from.
    setup_updates: tokio::sync::watch::Receiver<std::sync::Arc<Setup>>,

    /// The client's address.
    peer: std::net::SocketAddr,

    /// Places for the connection's open channels.
    open_channels: std::sync::Arc<tokio::sync::Semaphore>,

    /// The open channels that have been given a command.
    started: std::collections::HashSet<russh::ChannelId>,

    /// How the server is told to stop.
    shutdown: ShutdownTokens,

    /// Tracks the relays in progress.
    relays: tokio_util::task::TaskTracker,

    /// Where audit entries go.
    audit: L,

    /// The server's count of connections per identity.
    identity_slots: IdentitySlots,

    /// Whether the client has logged in.
    login: LoginState,
}

/// Whether a client has logged in.
enum LoginState {
    /// Not yet; the sender is told when it does.
    Pending(tokio::sync::oneshot::Sender<()>),

    /// It has.
    LoggedIn {
        /// The identity it logged in as.
        identity: gr_policy::IdentityName,

        /// The key it logged in with.
        key: ssh_key::public::KeyData,

        /// Its place in the identity's count of connections, held for as long as the connection
        /// lasts: dropping it gives the place back.
        _slot: IdentitySlot,
    },
}

impl<L> Connection<L> {
    /// The identity `key` belongs to under this connection's configuration.
    fn identify(&self, key: &ssh_key::PublicKey) -> Option<gr_policy::IdentityName> {
        self.setup.policy.identify(key.key_data()).cloned()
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

impl<L: gr_audit_log::Log> russh::server::Handler for Connection<L> {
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
                let logged_in = LoginState::LoggedIn {
                    identity,
                    key: key.public_key.key_data().clone(),
                    _slot: slot,
                };
                if let LoginState::Pending(notify) = std::mem::replace(&mut self.login, logged_in) {
                    // The session's task waits for this; if it's gone, so is the session.
                    let _ = notify.send(());
                }
                Ok(russh::server::Auth::Accept)
            }
            None => {
                let fingerprint = key.public_key.fingerprint(ssh_key::HashAlg::Sha256);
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
        let LoginState::LoggedIn { identity, key, .. } = &self.login else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Ok(place) = std::sync::Arc::clone(&self.open_channels).try_acquire_owned() else {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        };
        let open_session = channel::OpenSession {
            channel,
            place,
            identity: identity.clone(),
            key: key.clone(),
            peer: self.peer,
            setup: self.setup_updates.clone(),
            shutdown: self.shutdown.clone(),
            relays: self.relays.clone(),
            audit: self.audit.clone(),
        };
        reply.accept().await;
        tokio::spawn(open_session.run());
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.started.remove(&channel);
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: russh::ChannelId,
        name: &str,
        value: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // The channel's task reads the value itself; this only answers the request.
        if name == "GIT_PROTOCOL" && value.parse::<command::GitProtocol>().is_ok() {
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
        // The channel's task tells the client there is no shell.
        session.channel_success(channel)
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        _data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // The channel's task runs the command; a channel runs only one.
        if self.started.insert(channel) {
            session.channel_success(channel)
        } else {
            session.channel_failure(channel)
        }
    }
}
