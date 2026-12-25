//! The SSH server identities connect to: public-key login, git services only, each request
//! checked against the policy and relayed to the upstream.

pub mod access_refusals;
pub mod activity;
mod channel;
pub mod command;
pub mod confirmations;
mod identity_slots;
pub mod metrics;
mod relay;
pub mod unknown_keys;

use mitsein::prelude::*;

use self::identity_slots::{IdentitySlot, IdentitySlots};

pub use self::access_refusals::AccessRefusals;
pub use self::activity::Activity;
pub use self::command::Command;
pub use self::confirmations::Confirmations;
pub use self::metrics::Metrics;
pub use self::unknown_keys::UnknownKeys;

/// How long a client gets between a failed login attempt and the next.
const AUTH_REJECTION_TIME: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_millis(500).unwrap();

/// How long what a server that is told to stop now cuts off gets to wind down, all of it
/// together.
const CUT_OFF_GRACE: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(2).unwrap();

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

/// What the server decides and relays requests under. A connection logs in under the
/// parameters current when it is accepted, and each command runs under those current when it
/// arrives.
#[derive(Debug)]
pub struct Params {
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

impl Params {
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

    /// By when everything that is cut off is gone, once it is: set by whatever is cut off
    /// first.
    cut_off_by: std::sync::Arc<std::sync::OnceLock<tokio::time::Instant>>,
}

impl ShutdownTokens {
    /// Whether the server is stopping, gracefully or not.
    pub fn is_stopping(&self) -> bool {
        self.drain.is_cancelled() || self.abort.is_cancelled()
    }

    /// By when what `abort` cuts off is gone. Everything that is cut off, requests and the
    /// sessions they are on, winds down within one grace period that starts with the first:
    /// a server that is told to stop now waits that long once, and not once for each thing a
    /// client that stopped reading holds up.
    fn cut_off_by(&self) -> tokio::time::Instant {
        *self
            .cut_off_by
            .get_or_init(|| tokio::time::Instant::now() + CUT_OFF_GRACE.get())
    }

    /// Resolves once the server is to stop, gracefully or not.
    async fn stopping(&self) {
        tokio::select! {
            () = self.drain.cancelled() => {}
            () = self.abort.cancelled() => {}
        }
    }
}

/// Where the server reports what it does, and whom it asks.
#[derive(Debug, Clone)]
pub struct Reports<Log> {
    /// Gets an entry for each request.
    pub audit: Log,

    /// Counts connections, logins and requests.
    pub metrics: std::sync::Arc<dyn Metrics>,

    /// Is told of each transfer as it goes, and may end one.
    pub activity: std::sync::Arc<dyn Activity>,

    /// Is told of each key that belongs to no identity.
    pub unknown_keys: std::sync::Arc<dyn UnknownKeys>,

    /// Is told of each request the access rules refuse.
    pub access_refusals: std::sync::Arc<dyn AccessRefusals>,

    /// Is asked before a request goes ahead that a rule wants confirmed.
    pub confirmations: std::sync::Arc<dyn Confirmations>,
}

/// Serves clients on `listener` until `shutdown` says to stop, then waits for every connection
/// to end, and reports what it does to `reports`.
///
/// `params` holds the current [`Params`], and may be given new ones while the server runs.
pub async fn serve_on<Log: gr_audit_log::Log>(
    listener: tokio::net::TcpListener,
    params: tokio::sync::watch::Receiver<std::sync::Arc<Params>>,
    host_keys: Vec1<ssh_key::PrivateKey>,
    limits: Limits,
    reports: Reports<Log>,
    shutdown: ShutdownTokens,
) {
    let Reports {
        audit,
        metrics,
        activity,
        unknown_keys,
        access_refusals,
        confirmations,
    } = reports;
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
            metrics.connection_refused();
            continue;
        };
        // The parameters the connection logs in under.
        let current = std::sync::Arc::clone(&params.borrow());
        let config = configs.for_key_exchange(current.key_exchange);
        let (logged_in, login) = tokio::sync::oneshot::channel();
        let connection = Connection {
            params: current,
            params_updates: params.clone(),
            peer,
            open_channels: std::sync::Arc::new(tokio::sync::Semaphore::new(channel::MAX_OPEN)),
            started: std::collections::HashSet::new(),
            git_protocols: std::collections::HashMap::new(),
            shutdown: shutdown.clone(),
            relays: relays.clone(),
            audit: audit.clone(),
            metrics: std::sync::Arc::clone(&metrics),
            activity: std::sync::Arc::clone(&activity),
            unknown_keys: std::sync::Arc::clone(&unknown_keys),
            access_refusals: std::sync::Arc::clone(&access_refusals),
            confirmations: std::sync::Arc::clone(&confirmations),
            identity_slots: identity_slots.clone(),
            login: LoginState::Pending(logged_in),
        };
        let deadline = tokio::time::Instant::now() + limits.login_timeout.get();
        let disconnect = disconnect.clone();
        let metrics = std::sync::Arc::clone(&metrics);
        metrics.connection_opened();
        sessions.spawn(async move {
            serve_connection(config, stream, connection, login, deadline, disconnect).await;
            metrics.connection_closed();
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
            let mut config = russh::server::Config::default();
            config.methods = russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]);
            config.keys = host_keys.to_vec();
            config.auth_rejection_time = AUTH_REJECTION_TIME.get();
            config.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
            config.inactivity_timeout = Some(INACTIVITY_TIMEOUT.get());
            config.keepalive_interval = Some(gr_ssh_core::KEEPALIVE_INTERVAL.get());
            config.keepalive_max = gr_ssh_core::KEEPALIVE_MAX.get();
            config.nodelay = true;
            config.preferred = gr_ssh_algorithms::preferred(key_exchange);
            std::sync::Arc::new(config)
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
async fn serve_connection<Log: gr_audit_log::Log>(
    config: std::sync::Arc<russh::server::Config>,
    stream: tokio::net::TcpStream,
    connection: Connection<Log>,
    login: tokio::sync::oneshot::Receiver<()>,
    deadline: tokio::time::Instant,
    disconnect: tokio_util::sync::CancellationToken,
) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!("setting TCP_NODELAY: {error}");
    }
    let peer = connection.peer;
    let metrics = std::sync::Arc::clone(&connection.metrics);
    let shutdown = connection.shutdown.clone();
    let started = tokio::select! {
        started = russh::server::run_stream(config, stream, connection) => started,
        // Dropping the half-set-up session closes the stream.
        () = disconnect.cancelled() => return,
        () = tokio::time::sleep_until(deadline) => {
            tracing::info!(%peer, "the SSH handshake timed out");
            metrics.login_finished(metrics::LoginResult::TimedOut);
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
    let goodbye = async |session: &mut russh::server::RunningSession<Connection<Log>>,
                         reason: &'static str| {
        // One grace period for both: a client that doesn't take the disconnect doesn't get
        // another to end in.
        let said = async {
            end(reason).await;
            session.await
        };
        // A session of a server that is cut off has what is left of that one grace period.
        let by = tokio::time::Instant::now() + GOODBYE_GRACE.get();
        let by = if shutdown.abort.is_cancelled() {
            by.min(shutdown.cut_off_by())
        } else {
            by
        };
        tokio::time::timeout_at(by, said).await.ok()
    };
    let logged_in = tokio::select! {
        result = &mut session => Err(Some(result)),
        () = disconnect.cancelled() => {
            Err(goodbye(&mut session, "the reflector is shutting down").await)
        }
        () = tokio::time::sleep_until(deadline) => {
            tracing::info!(%peer, "the login timed out");
            metrics.login_finished(metrics::LoginResult::TimedOut);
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
struct Connection<Log> {
    /// What the connection's login works from.
    params: std::sync::Arc<Params>,

    /// The current parameters, which each command works from.
    params_updates: tokio::sync::watch::Receiver<std::sync::Arc<Params>>,

    /// The client's address.
    peer: std::net::SocketAddr,

    /// Places for the connection's open channels.
    open_channels: std::sync::Arc<tokio::sync::Semaphore>,

    /// The open channels that have been given a command.
    started: std::collections::HashSet<russh::ChannelId>,

    /// Where each open session channel's task is told the `GIT_PROTOCOL` value its client
    /// set.
    git_protocols: std::collections::HashMap<
        russh::ChannelId,
        tokio::sync::watch::Sender<Option<command::GitProtocol>>,
    >,

    /// How the server is told to stop.
    shutdown: ShutdownTokens,

    /// Tracks the relays in progress.
    relays: tokio_util::task::TaskTracker,

    /// Where audit entries go.
    audit: Log,

    /// What counts the logins and the requests.
    metrics: std::sync::Arc<dyn Metrics>,

    /// What is told of the transfers.
    activity: std::sync::Arc<dyn Activity>,

    /// What is told of the keys that belong to no identity.
    unknown_keys: std::sync::Arc<dyn UnknownKeys>,

    /// What is told of the requests the access rules refuse.
    access_refusals: std::sync::Arc<dyn AccessRefusals>,

    /// What is asked before a request goes ahead that a rule wants confirmed.
    confirmations: std::sync::Arc<dyn Confirmations>,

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

impl<Log> Connection<Log> {
    /// The identity `key` belongs to under the parameters this connection logs in under.
    fn identify(&self, key: &ssh_key::PublicKey) -> Option<gr_policy::IdentityName> {
        self.params.policy.identify(key.key_data()).cloned()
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

impl<Log: gr_audit_log::Log> russh::server::Handler for Connection<Log> {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        Ok(if self.identify(offer.public_key).is_some() {
            russh::server::Auth::Accept
        } else {
            // A client whose offer is turned down doesn't go on to sign with the key, so this
            // is where its login ends.
            self.metrics
                .login_finished(metrics::LoginResult::UnknownKey);
            self.unknown_keys.seen(&unknown_keys::Attempt {
                key: offer.public_key,
                peer: self.peer,
                user,
            });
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
                    self.metrics
                        .login_finished(metrics::LoginResult::IdentityOverLimit);
                    return Ok(russh::server::Auth::reject());
                };
                tracing::debug!(peer = %self.peer, %identity, "logged in");
                self.metrics.login_finished(metrics::LoginResult::Accepted);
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
                self.metrics
                    .login_finished(metrics::LoginResult::UnknownKey);
                self.unknown_keys.seen(&unknown_keys::Attempt {
                    key: key.public_key,
                    peer: self.peer,
                    user,
                });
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
        // A channel whose task has ended, with its command started or refused, has nobody
        // left to tell, whether or not its client ever closes it.
        self.git_protocols.retain(|_, told| !told.is_closed());
        let (git_protocol_set, git_protocol) = tokio::sync::watch::channel(None);
        self.git_protocols.insert(channel.id(), git_protocol_set);
        let open_session = channel::OpenSession {
            channel,
            git_protocol,
            place,
            identity: identity.clone(),
            key: key.clone(),
            peer: self.peer,
            params: self.params_updates.clone(),
            shutdown: self.shutdown.clone(),
            relays: self.relays.clone(),
            audit: self.audit.clone(),
            metrics: std::sync::Arc::clone(&self.metrics),
            activity: std::sync::Arc::clone(&self.activity),
            access_refusals: std::sync::Arc::clone(&self.access_refusals),
            confirmations: std::sync::Arc::clone(&self.confirmations),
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
        self.git_protocols.remove(&channel);
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: russh::ChannelId,
        name: &str,
        value: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // A command runs under what was set before it: once the channel has its command,
        // nothing more is set, whenever the channel's task gets round to reading the value.
        if name != "GIT_PROTOCOL" || self.started.contains(&channel) {
            return session.channel_failure(channel);
        }
        // The value is read here, once, and the channel's task is told what was read: this
        // runs before the client's next request is looked at, so the task has it by the time
        // the command arrives. A value that is none takes the place of one set before it.
        let git_protocol = value.parse::<command::GitProtocol>().ok();
        let answer_ok = git_protocol.is_some();
        if let Some(told) = self.git_protocols.get(&channel) {
            told.send_replace(git_protocol);
        }
        if answer_ok {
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
