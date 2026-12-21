//! Bringup for the control API: the reflector's state, what puts the server's transfers in it,
//! and the local socket the API is served on.

/// How long a request that is to be confirmed waits for its answer.
#[cfg(unix)]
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
        if let Err(error) = std::fs::remove_file(&self.socket) {
            tracing::debug!("removing {}: {error}", self.socket.display());
        }
    }
}

/// Why the control API couldn't start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The platform has no socket the API is served on yet.
    #[error("the control API isn't supported on this platform yet")]
    Unsupported,

    /// The socket was to go in the default place, and the platform has none.
    #[error("there is no default place for the control socket on this platform; give a path")]
    NoDefaultPlace,

    /// Something answers on the socket already: most likely another reflector.
    #[error("{} is in use: is another git-reflector running with it?", .0.display())]
    InUse(std::path::PathBuf),

    /// The socket couldn't be made.
    #[error("{}: {error}", path.display())]
    Socket {
        /// The socket.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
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
/// `None` for the default place on a platform that has none, for the user
/// the reflector runs as and nobody else. Its requests to change the settings go to `settings`,
/// and it serves `metrics`.
#[cfg(unix)]
pub async fn start(
    socket: Option<std::path::PathBuf>,
    version: &str,
    settings: std::sync::Arc<dyn gr_control_http::Settings>,
    metrics: gr_control_http::MetricsPage,
) -> Result<Started, StartError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    let socket = socket.ok_or(StartError::NoDefaultPlace)?;

    let failed = |error| StartError::Socket {
        path: socket.clone(),
        error,
    };
    // A socket nobody answers on was left by a reflector that didn't get to remove it.
    if socket.exists() {
        if tokio::net::UnixStream::connect(&socket).await.is_ok() {
            return Err(StartError::InUse(socket));
        }
        std::fs::remove_file(&socket).map_err(failed)?;
    }
    // The socket's directory is made if it is missing, for its user alone: in the default
    // place it is the reflector's own.
    if let Some(dir) = socket.parent().filter(|dir| !dir.exists()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(failed)?;
    }
    let listener = tokio::net::UnixListener::bind(&socket).map_err(failed)?;
    // The file's mode keeps other users from connecting, and the listener checks each
    // connection's user besides, which also covers the moment before the mode is set.
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).map_err(failed)?;
    let uid = std::fs::metadata(&socket).map_err(failed)?.uid();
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
        gr_control_http::serve_unix(listener, uid, api, &version).await;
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

/// Starts the control API, which this platform has no socket for yet.
#[cfg(not(unix))]
pub async fn start(
    _socket: Option<std::path::PathBuf>,
    _version: &str,
    _settings: std::sync::Arc<dyn gr_control_http::Settings>,
    _metrics: gr_control_http::MetricsPage,
) -> Result<Started, StartError> {
    Err(StartError::Unsupported)
}
