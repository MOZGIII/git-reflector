//! Bringup for the control API: the reflector's state, what puts the server's transfers in it,
//! and the local socket the API is served on.

/// How long a request that is to be confirmed waits for its answer.
const PROMPT_TIMEOUT: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap();

/// The control API, as it runs.
#[derive(Debug)]
pub struct Started {
    /// The reflector's state.
    pub store: std::sync::Arc<gr_control_store::Store>,

    /// What the server tells of its transfers, and what ends one.
    pub transfers: gr_control_transfers::Transfers,

    /// What the server tells of the keys that belong to no identity.
    pub unknown_keys: std::sync::Arc<gr_control_unknown_keys::UnknownKeys>,

    /// What the server asks before a request goes ahead that a rule wants confirmed.
    pub prompts: gr_control_prompts::Prompts,

    /// The socket the API is served on.
    pub socket: std::path::PathBuf,

    /// The API's task. It goes on until it is aborted.
    pub task: tokio::task::JoinHandle<()>,
}

impl Started {
    /// Stops serving the API and removes its socket.
    pub fn stop(self) {
        self.task.abort();
        if let Err(error) = gr_control_socket::remove(&self.socket) {
            tracing::debug!("removing {}: {error}", self.socket.display());
        }
    }
}

/// Why the control API couldn't start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The socket was to go in the default place, and the platform has none.
    #[error("there is no default place for the control socket on this platform; give a path")]
    NoDefaultPlace,

    /// The socket couldn't be listened on.
    #[error(transparent)]
    Socket(#[from] gr_control_socket::BindError),
}

/// The state and the transfers of a reflector that starts now.
fn state() -> (
    std::sync::Arc<gr_control_store::Store>,
    gr_control_transfers::Transfers,
) {
    // A name no other run has, so a client can tell the runs apart.
    let instance = gr_control_state::InstanceId(format!("{:016x}", rand::random::<u64>()));
    let store = std::sync::Arc::new(gr_control_store::Store::new(instance));
    let transfers = gr_control_transfers::Transfers::new(std::sync::Arc::clone(&store));
    (store, transfers)
}

/// Starts the control API of a reflector of `version` on the socket at `socket`, which is
/// `None` for the default place on a platform that has none, for the user the reflector runs
/// as and nobody else. Its requests to change the settings go to `settings`, and it serves
/// `metrics`.
pub async fn start(
    socket: Option<std::path::PathBuf>,
    version: &str,
    settings: std::sync::Arc<dyn gr_control_http::Settings>,
    metrics: gr_control_http::MetricsPage,
) -> Result<Started, StartError> {
    let socket = socket.ok_or(StartError::NoDefaultPlace)?;
    let listener = gr_control_socket::Listener::bind(&socket).await?;
    tracing::info!("serving the control API on {}", socket.display());
    let (store, transfers) = state();
    let unknown_keys = std::sync::Arc::new(gr_control_unknown_keys::UnknownKeys::new(
        std::sync::Arc::clone(&store),
    ));
    let prompts = gr_control_prompts::Prompts::new(std::sync::Arc::clone(&store), PROMPT_TIMEOUT);
    let api = gr_control_http::Api {
        store: std::sync::Arc::clone(&store),
        transfers: transfers.clone(),
        settings,
        unknown_keys: std::sync::Arc::clone(&unknown_keys),
        prompts: prompts.clone(),
        metrics,
    };
    let version = version.to_owned();
    let task = tokio::spawn(async move {
        gr_control_http::serve(listener, api, &version).await;
    });
    Ok(Started {
        store,
        transfers,
        unknown_keys,
        prompts,
        socket,
        task,
    })
}
