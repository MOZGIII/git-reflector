//! Loading the setup again while the reflector serves.

/// Where a new setup goes once it is loaded.
pub struct Targets {
    /// The configuration file.
    pub config_path: std::path::PathBuf,

    /// The server's setup.
    pub setup: tokio::sync::watch::Sender<std::sync::Arc<git_reflector_server::Setup>>,

    /// The audit log's path.
    pub audit_path: tokio::sync::watch::Sender<Option<std::path::PathBuf>>,
}

/// Reloads the setup into `targets` on each SIGHUP.
pub async fn on_hangup(targets: std::sync::Arc<Targets>) {
    #[cfg(unix)]
    {
        let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(hangup) => hangup,
            Err(error) => {
                tracing::warn!("listening for SIGHUP: {error}");
                return;
            }
        };
        while hangup.recv().await.is_some() {
            tracing::info!("SIGHUP: reloading the configuration");
            reload(&targets).await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = targets;
    }
}

/// Loads the setup again and hands it to `targets`, or keeps the one in use if it fails to
/// load.
pub async fn reload(targets: &Targets) {
    let config_path = targets.config_path.clone();
    let loaded = tokio::task::spawn_blocking(move || crate::setup::load(&config_path)).await;
    let (setup, warnings) = match loaded {
        Ok(Ok(loaded)) => loaded,
        Ok(Err(error)) => {
            tracing::error!("reloading the configuration: {error}; keeping the one in use");
            return;
        }
        Err(error) => {
            tracing::error!("reloading the configuration: {error}; keeping the one in use");
            return;
        }
    };
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    let new = &setup.config;
    {
        let old = &targets.setup.borrow().config;
        for (field, changed) in [
            ("listen", old.listen != new.listen),
            ("host_keys", old.host_keys != new.host_keys),
            ("limits", old.limits != new.limits),
        ] {
            if changed {
                tracing::warn!("{field} changed; it takes effect when the reflector restarts");
            }
        }
    }
    targets.audit_path.send_replace(new.audit_log.clone());
    targets.setup.send_replace(std::sync::Arc::new(setup));
    tracing::info!("reloaded the configuration");
}
