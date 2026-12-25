//! Bringup for the whole reflector: a configuration file loaded with what it names, then the
//! metrics listener and the control API where there are any, the audit log, the SSH server and
//! the reloading of the configuration, in that order, and the stop signals that end it.

/// A configuration loaded with what it names: what the server works from, made of it and of
/// the files it names.
#[derive(Debug)]
pub struct Loaded {
    /// The configuration, with where its paths lead and the files it includes.
    pub loaded: gr_config_loader::Loaded,

    /// What the server works from under it, with the files it names read in.
    pub params: gr_ssh_server::Params,
}

/// Why a configuration and the server's parameters under it couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The configuration couldn't be read, or what its files hold is invalid.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// A rule of the configuration names what the configuration doesn't have.
    #[error("{}: {error}", path.display())]
    Policy {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: Box<gr_policy_bringup::Error>,
    },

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
    let loaded = gr_config_loader::load(config_path)?;
    let (config, bases) = (&loaded.config, &loaded.bases);
    let config_warnings = config.warnings();
    let (files, file_warnings) = gr_ssh_client_bringup::read_files(config, bases)?;
    let warnings = config_warnings
        .into_iter()
        .map(LoadWarning::from)
        .chain(file_warnings.into_iter().map(LoadWarning::from))
        .collect();
    let params = gr_ssh_server_bringup::params(config, bases, files.key_files, files.known_hosts)
        .map_err(|error| LoadError::Policy {
        path: config_path.to_owned(),
        error: Box::new(error),
    })?;
    Ok((Loaded { loaded, params }, warnings))
}

/// The settings the reflector runs by under `loaded`, the configuration of the file at
/// `config_path`, and `params`, what the server works from under it, as the state shows them.
fn settings(
    config_path: &std::path::Path,
    loaded: &gr_config_loader::Loaded,
    params: &gr_ssh_server::Params,
) -> gr_control_state::Settings {
    let named = |chain: &std::sync::Arc<gr_ssh_server::CredentialChain>| chain.name.clone();
    let policy = &params.policy;
    gr_control_bringup::settings(config_path, &loaded.config, &loaded.bases, policy, named)
}

/// The reloading of the configuration: what is loaded, and where it goes once it is loaded.
struct ConfigReload {
    /// The configuration file.
    config_path: gr_absolute_path::AbsolutePath,

    /// The configuration in use, with where its paths lead and the files it includes.
    loaded: tokio::sync::watch::Sender<std::sync::Arc<gr_config_loader::Loaded>>,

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

    /// The access refusals kept, which lose what the settings allow.
    access_refusals: std::sync::Arc<gr_control_access_refusals::AccessRefusals>,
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
        let loaded = self.loaded.borrow();
        let mut files = gr_ssh_client_bringup::file_paths(&loaded.config, &loaded.bases);
        files.insert(self.config_path.as_path().to_owned());
        // A change to a file the configuration includes is a change to the configuration.
        files.extend(loaded.included_files.iter().cloned());
        files
    }

    /// Loads the configuration again and hands what it gives to the server and the audit log,
    /// or keeps what is in use if it fails to load.
    async fn reload(&self) {
        let reloading = self.reloading.lock().await;
        match self.apply(&reloading).await {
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
    /// load, what is in use stays. `_reloading` is the reload's turn, which [`Self::reloading`]
    /// gives.
    async fn apply(&self, _reloading: &tokio::sync::MutexGuard<'_, ()>) -> Result<(), ApplyError> {
        let config_path = self.config_path.clone();
        let (loaded, warnings) =
            tokio::task::spawn_blocking(move || load(config_path.as_path())).await??;
        let Loaded { loaded, params } = loaded;
        let new = &loaded.config;
        for warning in warnings {
            tracing::warn!("{warning}");
        }
        {
            let old_loaded = self.loaded.borrow();
            let old = &old_loaded.config;
            // Where a path leads is what counts, and not how it is spelled.
            let control_socket =
                |loaded: &gr_config_loader::Loaded| gr_config_loader::control_socket(loaded).ok();
            let host_keys = |loaded: &gr_config_loader::Loaded| {
                gr_ssh_server_bringup::host_keys::paths(&loaded.config, &loaded.bases)
            };
            for (field, changed) in [
                ("listen", old.listen != new.listen),
                ("metrics_listen", old.metrics_listen != new.metrics_listen),
                (
                    "control_socket",
                    control_socket(&old_loaded) != control_socket(&loaded),
                ),
                ("host_keys", host_keys(&old_loaded) != host_keys(&loaded)),
                (
                    "limits",
                    // The upstream timeout applies to each request, and so changes at once.
                    gr_config::Limits {
                        upstream_timeout_seconds: new.limits.upstream_timeout_seconds,
                        ..old.limits
                    } != new.limits,
                ),
            ] {
                if changed {
                    tracing::warn!("{field} changed; it takes effect when the reflector restarts");
                }
            }
        }
        let audit_log = new.audit_log.as_ref();
        self.audit_path
            .send_replace(audit_log.map(|path| loaded.bases.resolve(path)));
        self.params.send_replace(std::sync::Arc::new(params));
        self.loaded.send_replace(std::sync::Arc::new(loaded));
        self.show_settings();
        Ok(())
    }

    /// Puts the settings of the configuration in use in the state, if there is one.
    fn show_settings(&self) {
        let Some(control) = &self.control else {
            return;
        };
        let loaded = self.loaded.borrow();
        // A key that belongs to an identity now is no longer one to decide about.
        let known = loaded
            .config
            .identities
            .values()
            .flatten()
            .map(|key| key.fingerprint(ssh_key::HashAlg::Sha256))
            .collect();
        control.unknown_keys.forget_known(&known);
        // What the rules allow now is no longer one to decide about either.
        control
            .access_refusals
            .recheck(&self.params.borrow().policy);
        let settings = settings(self.config_path.as_path(), &loaded, &self.params.borrow());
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

    /// The server's task: [`gr_ssh_server_bringup::Started::task`].
    pub server: tokio::task::JoinHandle<()>,

    /// The tasks that reload the configuration. They go on until they are aborted.
    pub reload: gr_config_reload_bringup::Started,

    /// The audit log writer's task: [`gr_audit_log_bringup::Started::writer`].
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
    /// The server's task was cut off, or panicked.
    #[error("the server's task ended early: {0}")]
    ServerTask(tokio::task::JoinError),
}

impl Started {
    /// Waits for the reflector to end, which it does once its server has, and leaves nothing
    /// of it running.
    pub async fn ended(self) -> Result<(), EndError> {
        let Self {
            addr: _,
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
        result.map_err(EndError::ServerTask)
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
        what: gr_socket_activation::Name,

        /// What failed.
        error: std::io::Error,
    },
}

/// Starts a reflector from `loaded`, which was read from the configuration at `config_path`:
/// the host keys, generated where they are missing, the metrics listener and
/// the control API where there are any, the audit log, the server, and the reloading of the
/// configuration. Each of the three serves on its socket in `sockets` if it has one there, and
/// otherwise where the configuration says, the server on `listen`. The server runs until
/// `shutdown` says to stop.
pub async fn start(
    config_path: gr_absolute_path::AbsolutePath,
    loaded: Loaded,
    listen: std::net::SocketAddr,
    version: &str,
    sockets: gr_socket_activation::Sockets,
    shutdown: gr_ssh_server::ShutdownTokens,
) -> Result<Started, StartError> {
    let Loaded { loaded, params } = loaded;
    let (config, bases) = (&loaded.config, &loaded.bases);
    // Nothing runs yet, so generating a key here holds nothing up.
    let host_key_paths = gr_ssh_server_bringup::host_keys::paths(config, bases);
    let host_keys = gr_ssh_server_bringup::host_keys::load_or_create(&host_key_paths)?;
    let limits = gr_ssh_server_bringup::limits(&config.limits);
    // The configuration was loaded just before this, which is as close as its time is known.
    let loaded_at = std::time::SystemTime::now();
    let control_socket = gr_config_loader::control_socket(&loaded)?;
    // A control socket is handed down where there are Unix sockets, and nowhere else.
    #[cfg(unix)]
    let handed_control = sockets
        .control
        .map(gr_control_socket::Listener::from_handed_down);
    #[cfg(not(unix))]
    let handed_control = None::<std::io::Result<gr_control_socket::Listener>>;
    let (handed_ssh, handed_metrics) = (sockets.ssh, sockets.metrics);
    // The recorder is always there, whether or not anything serves what it holds: what it
    // costs is a few counters, and nothing below has to say what happens without it.
    let recorder = gr_metrics_bringup::recorder(version, loaded_at);
    let server_metrics: std::sync::Arc<dyn gr_ssh_server::Metrics> =
        std::sync::Arc::<gr_metrics_prometheus::Recorder>::clone(&recorder);
    let reload_metrics: std::sync::Arc<dyn gr_config_reload::Metrics> =
        std::sync::Arc::<gr_metrics_prometheus::Recorder>::clone(&recorder);
    // A socket that was handed down is served on as it is; the configuration's address is
    // then whoever handed it down's to go by.
    let handed_down = |what, error| StartError::HandedDown { what, error };
    let metrics_listener = match (handed_metrics, config.metrics_listen) {
        // A socket for the metrics asks for them, whatever the configuration says.
        (Some(listener), _) => {
            let recorder = std::sync::Arc::clone(&recorder);
            let started = tokio_listener(listener)
                .and_then(|listener| gr_metrics_bringup::start_on(listener, recorder));
            Some(started.map_err(|error| handed_down(gr_socket_activation::Name::Metrics, error))?)
        }
        (None, Some(listen)) => {
            Some(gr_metrics_bringup::start(listen, std::sync::Arc::clone(&recorder)).await?)
        }
        (None, None) => None,
    };
    let control_parts = || gr_control_bringup::Parts {
        settings: settings(config_path.as_path(), &loaded, &params),
        metrics: gr_control_http::Metrics {
            content_type: gr_metrics_prometheus::CONTENT_TYPE,
            render: std::sync::Arc::new({
                let recorder = std::sync::Arc::clone(&recorder);
                move || recorder.render()
            }),
        },
        prompt_timeout: config.limits.confirm_timeout_seconds.duration(),
    };
    let control = match (handed_control, control_socket) {
        (Some(listener), _) => match listener {
            Ok(listener) => {
                tracing::info!("serving the control API on the socket handed down");
                Some(gr_control_bringup::start_on(
                    listener,
                    version,
                    control_parts(),
                ))
            }
            Err(error) => {
                if let Some(listener) = metrics_listener {
                    listener.task.abort();
                }
                return Err(handed_down(gr_socket_activation::Name::Control, error));
            }
        },
        (None, Some(socket)) => {
            match gr_control_bringup::start(socket, version, control_parts()).await {
                Ok(control) => Some(control),
                Err(error) => {
                    if let Some(listener) = metrics_listener {
                        listener.task.abort();
                    }
                    return Err(error.into());
                }
            }
        }
        (None, None) => None,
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
    let access_refusals: std::sync::Arc<dyn gr_ssh_server::AccessRefusals> = match &control {
        Some(control) => std::sync::Arc::<gr_control_access_refusals::AccessRefusals>::clone(
            &control.access_refusals,
        ),
        None => std::sync::Arc::new(()),
    };
    // Without the control API there is nobody to ask, and a rule that wants its requests
    // confirmed allows none.
    let confirmations: std::sync::Arc<dyn gr_ssh_server::Confirmations> = match &control {
        Some(control) => std::sync::Arc::new(control.prompts.clone()),
        None => std::sync::Arc::new(()),
    };
    let audit_log = config.audit_log.as_ref().map(|path| bases.resolve(path));
    let audit_log = gr_audit_log_bringup::start(audit_log);
    let reports = gr_ssh_server::Reports {
        audit: audit_log.log,
        metrics: server_metrics,
        activity,
        unknown_keys,
        access_refusals,
        confirmations,
    };
    let server = match handed_ssh {
        Some(listener) => {
            let started = tokio_listener(listener).and_then(|listener| {
                gr_ssh_server_bringup::start_on(
                    listener, params, limits, host_keys, reports, shutdown,
                )
            });
            started.map_err(|error| handed_down(gr_socket_activation::Name::Ssh, error))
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
    let (loaded, _) = tokio::sync::watch::channel(std::sync::Arc::new(loaded));
    let reload = ConfigReload {
        config_path,
        loaded,
        params: server.params,
        audit_path: audit_log.path,
        metrics: reload_metrics,
        reloading: tokio::sync::Mutex::default(),
        control: control.as_ref().map(|control| ControlState {
            store: std::sync::Arc::clone(&control.store),
            unknown_keys: std::sync::Arc::clone(&control.unknown_keys),
            access_refusals: std::sync::Arc::clone(&control.access_refusals),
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
    config_path: gr_absolute_path::AbsolutePath,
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
