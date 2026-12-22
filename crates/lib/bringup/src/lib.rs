//! Bringup for the whole reflector: a configuration file loaded with what it names, then the
//! metrics listener and the control API where there are any, the audit log, the SSH server and
//! the reloading of the configuration, in that order, and the stop signals that end it.

/// A configuration, and the server's parameters under it.
#[derive(Debug)]
pub struct Loaded {
    /// The checked configuration.
    pub config: gr_config::Config,

    /// What the server works from under it, with the files it names read in.
    pub params: gr_ssh_server::Params,

    /// The configuration file as it is written, which the state shows the settings from.
    pub file: gr_config::file::Config,
}

/// Why a configuration and the server's parameters under it couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The configuration file couldn't be read as it is written.
    #[error(transparent)]
    Read(#[from] gr_config_loader::ReadError),

    /// The configuration the file holds is invalid.
    #[error(transparent)]
    Check(#[from] gr_config_loader::CheckFileError),

    /// A file the configuration names couldn't be read.
    #[error(transparent)]
    Files(#[from] gr_ssh_client_bringup::ReadFilesError),
}

/// Something in what was loaded that is allowed but likely a mistake.
#[derive(Debug, thiserror::Error)]
pub enum LoadWarning {
    /// The configuration itself shows it.
    #[error(transparent)]
    Config(#[from] gr_config::Warning),

    /// A file the configuration names shows it.
    #[error(transparent)]
    File(#[from] gr_ssh_client_bringup::ReadFilesWarning),
}

/// Reads the configuration at `config_path` and the key files and `known_hosts` file it names,
/// and makes the server's parameters from them.
pub fn load(config_path: &std::path::Path) -> Result<(Loaded, Vec<LoadWarning>), LoadError> {
    let file = gr_config_loader::read(config_path)?;
    let config = gr_config_loader::check(config_path, file.clone())?;
    let config_warnings = config.warnings();
    let (files, file_warnings) = gr_ssh_client_bringup::read_files(&config)?;
    let warnings = config_warnings
        .into_iter()
        .map(LoadWarning::from)
        .chain(file_warnings.into_iter().map(LoadWarning::from))
        .collect();
    let params = gr_ssh_server_bringup::params(&config, files.key_files, files.known_hosts);
    Ok((
        Loaded {
            config,
            params,
            file,
        },
        warnings,
    ))
}

/// The reloading of the configuration: what is loaded, and where it goes once it is loaded.
struct ConfigReload {
    /// The configuration file, as an absolute path.
    config_path: std::path::PathBuf,

    /// The configuration in use.
    config: tokio::sync::watch::Sender<std::sync::Arc<gr_config::Config>>,

    /// Where the server gets its parameters.
    params: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Params>>,

    /// Where the audit log gets its path.
    audit_path: tokio::sync::watch::Sender<Option<std::path::PathBuf>>,

    /// What counts the reloads.
    metrics: std::sync::Arc<dyn gr_config_reload::Metrics>,

    /// Held while a reload runs, so reloads finish in the order they started.
    reloading: tokio::sync::Mutex<()>,

    /// What of the control API a reload changes, if the API runs.
    control: Option<ControlState>,
}

/// What of the control API a reload changes.
struct ControlState {
    /// The reflector's state, which shows the settings.
    store: std::sync::Arc<gr_control_store::Store>,

    /// The unknown keys kept, which lose a key once the settings have it.
    unknown_keys: std::sync::Arc<gr_control_unknown_keys::UnknownKeys>,
}

/// Why the settings couldn't be loaded and put in use.
#[derive(Debug, thiserror::Error)]
enum ApplyError {
    /// They didn't load.
    #[error(transparent)]
    Load(#[from] LoadError),

    /// The task that loads them failed.
    #[error("loading the settings failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

impl gr_config_reload::Reload for ConfigReload {
    fn files(&self) -> std::collections::HashSet<std::path::PathBuf> {
        let mut files = gr_ssh_client_bringup::file_paths(&self.config.borrow());
        files.insert(self.config_path.clone());
        files
    }

    /// Loads the configuration again and hands what it gives to the server and the audit log,
    /// or keeps what is in use if it fails to load.
    async fn reload(&self) {
        let _reloading = self.reloading.lock().await;
        match self.apply().await {
            Ok(_) => {
                tracing::info!("reloaded the configuration");
                self.reloaded(gr_config_reload::Outcome::Applied);
            }
            Err(error) => {
                tracing::error!("reloading the configuration: {error}; keeping the one in use");
                self.reloaded(gr_config_reload::Outcome::Failed);
            }
        }
    }
}

impl ConfigReload {
    /// Loads the configuration file and puts it in use: the server and the audit log get
    /// what it gives, and the state shows the settings, if there is a state. If it doesn't
    /// load, what is in use stays. Called with `reloading` held.
    async fn apply(&self) -> Result<(), ApplyError> {
        let config_path = self.config_path.clone();
        let (loaded, warnings) = tokio::task::spawn_blocking(move || load(&config_path)).await??;
        let Loaded {
            config: new,
            params,
            file,
        } = loaded;
        for warning in warnings {
            tracing::warn!("{warning}");
        }
        {
            let old = self.config.borrow();
            for (field, changed) in [
                ("listen", old.listen != new.listen),
                ("metrics_listen", old.metrics_listen != new.metrics_listen),
                ("control_socket", old.control_socket != new.control_socket),
                ("host_keys", old.host_keys != new.host_keys),
                (
                    "limits",
                    // The upstream timeout applies to each request, and so changes at once.
                    gr_config::Limits {
                        upstream_timeout: new.limits.upstream_timeout,
                        ..old.limits
                    } != new.limits,
                ),
            ] {
                if changed {
                    tracing::warn!("{field} changed; it takes effect when the reflector restarts");
                }
            }
        }
        self.audit_path.send_replace(new.audit_log.clone());
        self.params.send_replace(std::sync::Arc::new(params));
        self.config.send_replace(std::sync::Arc::new(new));
        self.show_settings(&file);
        Ok(())
    }

    /// Puts the settings that `file` has in the state, if there is one.
    fn show_settings(&self, file: &gr_config::file::Config) {
        let Some(control) = &self.control else {
            return;
        };
        // A key that belongs to an identity now is no longer one to decide about.
        let known = file
            .identities
            .values()
            .flatten()
            .filter_map(|line| ssh_key::PublicKey::from_openssh(line.trim()).ok())
            .map(|key| key.fingerprint(ssh_key::HashAlg::Sha256))
            .collect();
        control.unknown_keys.forget_known(&known);
        let settings = gr_control_bringup::settings(&self.config_path, file);
        control.store.set_settings(settings);
    }

    /// Counts a reload that ended now as `outcome` says.
    fn reloaded(&self, outcome: gr_config_reload::Outcome) {
        self.metrics.reloaded(outcome, std::time::SystemTime::now());
    }
}

/// A reflector that runs.
#[derive(Debug)]
pub struct Started {
    /// The address the server listens on: the one asked for, with the port the system picked
    /// if that was 0.
    pub addr: std::net::SocketAddr,

    /// The server's task. It ends once the server was told to stop and every connection has
    /// ended.
    pub server: tokio::task::JoinHandle<std::io::Result<()>>,

    /// The tasks that reload the configuration. They go on until they are aborted.
    pub reload: gr_config_reload_bringup::Started,

    /// The audit log writer's task. It ends once the server has let go of the log, with every
    /// entry written.
    pub audit_log_writer: tokio::task::JoinHandle<()>,

    /// The listener that serves the metrics, if the configuration asks for one or a socket
    /// for it was handed down. It goes on until it is aborted.
    pub metrics_listener: Option<gr_metrics_bringup::Listener>,

    /// The control API, if the configuration asks for it or a socket for it was handed down.
    /// It goes on until it is stopped.
    pub control: Option<gr_control_bringup::Started>,
}

/// Why a reflector that ran didn't end well.
#[derive(Debug, thiserror::Error)]
pub enum EndError {
    /// The server stopped with an error.
    #[error("serving on {addr}: {error}")]
    Server {
        /// The address it listened on.
        addr: std::net::SocketAddr,

        /// What failed.
        error: std::io::Error,
    },

    /// The server's task was cut off, or panicked.
    #[error("the server's task ended early: {0}")]
    ServerTask(tokio::task::JoinError),
}

impl Started {
    /// Waits for the server to end, then stops the reloading and waits until the audit log is
    /// written out.
    pub async fn ended(self) -> Result<(), EndError> {
        let Self {
            addr,
            server,
            reload,
            audit_log_writer,
            metrics_listener,
            control,
        } = self;
        let result = server.await;
        reload.hangups.abort();
        reload.changes.abort();
        if let Some(listener) = metrics_listener {
            listener.task.abort();
        }
        if let Some(control) = control {
            control.stop();
        }
        if let Err(error) = audit_log_writer.await {
            tracing::warn!("the audit log writer failed: {error}");
        }
        result
            .map_err(EndError::ServerTask)?
            .map_err(|error| EndError::Server { addr, error })
    }
}

/// Why a reflector couldn't start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// A host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKeys(#[from] gr_ssh_server_bringup::host_keys::LoadOrCreateError),

    /// The metrics listener couldn't listen on its address.
    #[error(transparent)]
    Metrics(#[from] gr_metrics_bringup::StartError),

    /// The control API's socket was to go in a default place the platform doesn't have.
    #[error(transparent)]
    ControlSocket(#[from] gr_config_loader::NoDefaultControlSocketError),

    /// The control API couldn't start on its socket.
    #[error(transparent)]
    Control(#[from] gr_control_bringup::StartError),

    /// The server couldn't listen on its address.
    #[error(transparent)]
    Server(#[from] gr_ssh_server_bringup::StartError),

    /// A socket that was handed down couldn't be served on.
    #[error("serving on the socket handed down as {what}: {error}")]
    HandedDown {
        /// The socket's name.
        what: &'static str,

        /// What failed.
        error: std::io::Error,
    },
}

/// Starts a reflector from `loaded`, which was read from the configuration at `config_path`,
/// an absolute path: the host keys, generated where they are missing, the metrics listener and
/// the control API where there are any, the audit log, the server, and the reloading of the
/// configuration. Each of the three serves on its socket in `sockets` if it has one there, and
/// otherwise where the configuration says, the server on `listen`. The server runs until
/// `shutdown` says to stop.
pub async fn start(
    config_path: std::path::PathBuf,
    loaded: Loaded,
    listen: std::net::SocketAddr,
    version: &str,
    sockets: gr_socket_activation::Sockets,
    shutdown: gr_ssh_server::ShutdownTokens,
) -> Result<Started, StartError> {
    let Loaded {
        config,
        params,
        file,
    } = loaded;
    // Nothing runs yet, so generating a key here holds nothing up.
    let host_keys = gr_ssh_server_bringup::host_keys::load_or_create(&config.host_keys)?;
    let limits = gr_ssh_server_bringup::limits(&config.limits);
    // The configuration was loaded just before this, which is as close as its time is known.
    let loaded_at = std::time::SystemTime::now();
    let control_socket = gr_config_loader::control_socket(&config)?;
    // A control socket is handed down where there are Unix sockets, and nowhere else.
    #[cfg(unix)]
    let handed_control = sockets
        .control
        .map(gr_control_socket::Listener::from_handed_down);
    #[cfg(not(unix))]
    let handed_control = None::<std::io::Result<gr_control_socket::Listener>>;
    let (handed_ssh, handed_metrics) = (sockets.ssh, sockets.metrics);
    // The recorder is there if anything serves it: the metrics listener, or the control API.
    // Without either, what the server and the reloader report is dropped.
    let recorder = (config.metrics_listen.is_some()
        || control_socket.is_some()
        || handed_metrics.is_some()
        || handed_control.is_some())
    .then(|| gr_metrics_bringup::recorder(version, loaded_at));
    let (server_metrics, reload_metrics): (
        std::sync::Arc<dyn gr_ssh_server::Metrics>,
        std::sync::Arc<dyn gr_config_reload::Metrics>,
    ) = match &recorder {
        Some(recorder) => (
            std::sync::Arc::<gr_metrics_prometheus::Recorder>::clone(recorder),
            std::sync::Arc::<gr_metrics_prometheus::Recorder>::clone(recorder),
        ),
        None => (std::sync::Arc::new(()), std::sync::Arc::new(())),
    };
    // A socket that was handed down is served on as it is; the configuration's address is
    // then whoever handed it down's to go by.
    let handed_down = |what, error| StartError::HandedDown { what, error };
    let metrics_listener = match (handed_metrics, config.metrics_listen, &recorder) {
        // A socket for the metrics asks for them, whatever the configuration says.
        (Some(listener), _, Some(recorder)) => {
            let recorder = std::sync::Arc::clone(recorder);
            let started = tokio_listener(listener)
                .and_then(|listener| gr_metrics_bringup::start_on(listener, recorder));
            Some(started.map_err(|error| handed_down(gr_socket_activation::METRICS_NAME, error))?)
        }
        (None, Some(listen), Some(recorder)) => {
            Some(gr_metrics_bringup::start(listen, std::sync::Arc::clone(recorder)).await?)
        }
        _ => None,
    };
    let control_parts =
        |recorder: &std::sync::Arc<gr_metrics_prometheus::Recorder>| gr_control_bringup::Parts {
            settings: gr_control_bringup::settings(&config_path, &file),
            metrics: gr_control_http::Metrics {
                content_type: gr_metrics_prometheus::CONTENT_TYPE,
                render: std::sync::Arc::new({
                    let recorder = std::sync::Arc::clone(recorder);
                    move || recorder.render()
                }),
            },
            prompt_timeout: config.limits.confirm_timeout,
        };
    let control = match (handed_control, control_socket, &recorder) {
        (Some(listener), _, Some(recorder)) => match listener {
            Ok(listener) => Some(gr_control_bringup::start_on(
                listener,
                version,
                control_parts(recorder),
            )),
            Err(error) => {
                if let Some(listener) = metrics_listener {
                    listener.task.abort();
                }
                return Err(handed_down(gr_socket_activation::CONTROL_NAME, error));
            }
        },
        (None, Some(socket), Some(recorder)) => {
            match gr_control_bringup::start(socket, version, control_parts(recorder)).await {
                Ok(control) => Some(control),
                Err(error) => {
                    if let Some(listener) = metrics_listener {
                        listener.task.abort();
                    }
                    return Err(error.into());
                }
            }
        }
        _ => None,
    };
    // Without the control API, what the server tells of its transfers is dropped.
    let activity: std::sync::Arc<dyn gr_ssh_server::Activity> = match &control {
        Some(control) => std::sync::Arc::new(control.transfers.clone()),
        None => std::sync::Arc::new(()),
    };
    let unknown_keys: std::sync::Arc<dyn gr_ssh_server::UnknownKeys> = match &control {
        Some(control) => {
            std::sync::Arc::<gr_control_unknown_keys::UnknownKeys>::clone(&control.unknown_keys)
        }
        None => std::sync::Arc::new(()),
    };
    // Without the control API there is nobody to ask, and a rule that wants its requests
    // confirmed allows none.
    let confirmations: std::sync::Arc<dyn gr_ssh_server::Confirmations> = match &control {
        Some(control) => std::sync::Arc::new(control.prompts.clone()),
        None => std::sync::Arc::new(()),
    };
    let audit_log = gr_audit_log_bringup::start(config.audit_log.clone());
    let reports = gr_ssh_server::Reports {
        audit: audit_log.log,
        metrics: server_metrics,
        activity,
        unknown_keys,
        confirmations,
    };
    let server = match handed_ssh {
        Some(listener) => {
            let started = tokio_listener(listener).and_then(|listener| {
                gr_ssh_server_bringup::start_on(
                    listener, params, limits, host_keys, reports, shutdown,
                )
            });
            started.map_err(|error| handed_down(gr_socket_activation::SSH_NAME, error))
        }
        None => {
            let started =
                gr_ssh_server_bringup::start(params, limits, host_keys, listen, reports, shutdown);
            started.await.map_err(StartError::from)
        }
    };
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            // Nothing is left running behind a reflector that didn't start.
            if let Some(listener) = metrics_listener {
                listener.task.abort();
            }
            if let Some(control) = control {
                control.stop();
            }
            return Err(error);
        }
    };
    let (config, _) = tokio::sync::watch::channel(std::sync::Arc::new(config));
    let reload = ConfigReload {
        config_path,
        config,
        params: server.params,
        audit_path: audit_log.path,
        metrics: reload_metrics,
        reloading: tokio::sync::Mutex::default(),
        control: control.as_ref().map(|control| ControlState {
            store: std::sync::Arc::clone(&control.store),
            unknown_keys: std::sync::Arc::clone(&control.unknown_keys),
        }),
    };
    let reload = gr_config_reload_bringup::start(reload);
    Ok(Started {
        addr: server.addr,
        server: server.task,
        reload,
        audit_log_writer: audit_log.writer,
        metrics_listener,
        control,
    })
}

/// Why a reflector that was to run from start to end didn't.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// It couldn't start.
    #[error(transparent)]
    Start(#[from] StartError),

    /// It ran, and didn't end well.
    #[error(transparent)]
    End(#[from] EndError),
}

/// Runs a reflector from [`start`] to its end. Stop signals stop it, as
/// [`gr_shutdown_signals::watch`] turns them into a graceful stop and a forced one, with `grace`
/// between the two at most.
pub async fn run(
    config_path: std::path::PathBuf,
    loaded: Loaded,
    listen: std::net::SocketAddr,
    version: &str,
    sockets: gr_socket_activation::Sockets,
    grace: gr_nonzero_duration::NonZeroDuration,
) -> Result<(), RunError> {
    let shutdown = gr_ssh_server::ShutdownTokens::default();
    let signals = tokio::spawn(gr_shutdown_signals::watch(
        shutdown.drain.clone(),
        shutdown.abort.clone(),
        grace,
    ));
    let started = start(config_path, loaded, listen, version, sockets, shutdown).await;
    let ended = match started {
        Ok(started) => started.ended().await.map_err(RunError::from),
        Err(error) => Err(RunError::Start(error)),
    };
    signals.abort();
    ended
}

/// The listener of the async runtime for `listener`, which is listened on already.
fn tokio_listener(listener: std::net::TcpListener) -> std::io::Result<tokio::net::TcpListener> {
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}
