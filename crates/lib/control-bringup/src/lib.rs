//! Bringup for the control API: the reflector's state, what puts the server's transfers in it,
//! and the local socket the API is served on.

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

    /// The socket the API is served on, if the reflector made it. One that was handed down is
    /// whoever made it's to remove.
    pub socket: Option<std::path::PathBuf>,

    /// The API's task. It goes on until it is aborted.
    pub task: tokio::task::JoinHandle<()>,
}

impl Started {
    /// Stops serving the API, and removes its socket if the reflector made it.
    pub fn stop(self) {
        self.task.abort();
        let Some(socket) = self.socket else {
            return;
        };
        if let Err(error) = gr_control_socket::remove(&socket) {
            tracing::debug!("removing {}: {error}", socket.display());
        }
    }
}

/// The control API's socket couldn't be listened on.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StartError(#[from] pub gr_control_socket::BindError);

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

/// What a control API works with, besides the socket it is served on.
#[derive(Debug)]
pub struct Parts {
    /// What its requests to change the settings go to.
    pub settings: std::sync::Arc<dyn gr_control_http::Settings>,

    /// The metrics it serves.
    pub metrics: gr_metrics_http::Page,

    /// How long a request that is to be confirmed waits for its answer.
    pub prompt_timeout: gr_nonzero_duration::NonZeroDuration,
}

/// Starts the control API of a reflector of `version` on the socket at `socket`, for the user
/// the reflector runs as and nobody else.
pub async fn start(
    socket: std::path::PathBuf,
    version: &str,
    parts: Parts,
) -> Result<Started, StartError> {
    let listener = gr_control_socket::Listener::bind(&socket).await?;
    tracing::info!("serving the control API on {}", socket.display());
    let mut started = start_on(listener, version, parts);
    started.socket = Some(socket);
    Ok(started)
}

/// Starts the control API of a reflector of `version` on `listener`, which is listened on
/// already and isn't the reflector's to remove.
pub fn start_on(listener: gr_control_socket::Listener, version: &str, parts: Parts) -> Started {
    let Parts {
        settings,
        metrics,
        prompt_timeout,
    } = parts;
    let (store, transfers) = state();
    let unknown_keys = std::sync::Arc::new(gr_control_unknown_keys::UnknownKeys::new(
        std::sync::Arc::clone(&store),
    ));
    let prompts = gr_control_prompts::Prompts::new(std::sync::Arc::clone(&store), prompt_timeout);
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
    Started {
        store,
        transfers,
        unknown_keys,
        prompts,
        socket: None,
        task,
    }
}
