//! A client's session channel, from its opening to its command.

/// How many session channels one connection may have open at once, whether they wait for a
/// command or run one.
pub const MAX_OPEN: usize = 16;

/// A session channel a logged-in client opened, and what it needs to run its command.
///
/// Its task reads every message the client sends on the channel until a command arrives, so
/// the channel's queue never fills while it waits.
pub struct OpenSession<Log> {
    /// The channel the command is awaited on.
    pub channel: russh::Channel<russh::server::Msg>,

    /// The `GIT_PROTOCOL` value the client set on the channel, if it set one, as the
    /// connection read it.
    pub git_protocol: tokio::sync::watch::Receiver<Option<crate::command::GitProtocol>>,

    /// Its place among the connection's open channels.
    pub place: tokio::sync::OwnedSemaphorePermit,

    /// The identity the client logged in as.
    pub identity: gr_policy::IdentityName,

    /// The key it logged in with.
    pub key: ssh_key::public::KeyData,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The current parameters.
    pub params: tokio::sync::watch::Receiver<std::sync::Arc<crate::Params>>,

    /// How the server is told to stop.
    pub shutdown: crate::ShutdownTokens,

    /// Tracks the relays in progress.
    pub relays: tokio_util::task::TaskTracker,

    /// Where audit entries go.
    pub audit: Log,

    /// What counts the requests.
    pub metrics: std::sync::Arc<dyn crate::Metrics>,

    /// What is told of the transfers.
    pub activity: std::sync::Arc<dyn crate::Activity>,

    /// What is told of the requests the access rules refuse.
    pub access_refusals: std::sync::Arc<dyn crate::AccessRefusals>,

    /// What is asked before a request goes ahead that a rule wants confirmed.
    pub confirmations: std::sync::Arc<dyn crate::Confirmations>,
}

impl<Log: gr_audit_log::Log> OpenSession<Log> {
    /// Waits for the channel's command and starts it, or ends the channel without one.
    pub async fn run(mut self) {
        loop {
            let Some(message) = self.channel.wait().await else {
                return;
            };
            match message {
                russh::ChannelMsg::Exec { command, .. } => {
                    let git_protocol = self.git_protocol.borrow().clone();
                    self.start(&command, git_protocol);
                    return;
                }
                russh::ChannelMsg::RequestShell { .. } => {
                    let message = format!(
                        "hi {}, you are logged in, but there is no shell access here",
                        self.identity
                    );
                    crate::refuse(&self.channel, message).await;
                    return;
                }
                russh::ChannelMsg::Data { .. } | russh::ChannelMsg::ExtendedData { .. } => {
                    let message = "data came before any command".to_owned();
                    crate::refuse(&self.channel, message).await;
                    return;
                }
                russh::ChannelMsg::Eof | russh::ChannelMsg::Close => return,
                _ => {}
            }
        }
    }

    /// Starts `command` under the current parameters, if they still take the client's key for
    /// its identity.
    fn start(self, command: &[u8], git_protocol: Option<crate::command::GitProtocol>) {
        let Self {
            channel,
            git_protocol: _,
            place,
            identity,
            key,
            peer,
            params,
            shutdown,
            relays,
            audit,
            metrics,
            activity,
            access_refusals,
            confirmations,
        } = self;
        let current_params = params;
        let params = std::sync::Arc::clone(&current_params.borrow());
        let command = String::from_utf8_lossy(command).into_owned();
        let request = crate::relay::Request {
            client: channel,
            place,
            params,
            current_params,
            key,
            received_at: std::time::SystemTime::now(),
            peer,
            identity,
            command,
            git_protocol,
            shutdown,
            audit,
            metrics,
            activity,
            access_refusals,
            confirmations,
        };
        relays.spawn(crate::relay::handle(request));
    }
}
