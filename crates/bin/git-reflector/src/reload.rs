//! Loading the setup again while the reflector serves: on SIGHUP, and when the files it is read
//! from change.

/// How long after a change to the setup's files the reload waits for more changes, so that an
/// edit made in several writes leads to one reload.
const SETTLE_TIME: std::time::Duration = std::time::Duration::from_millis(200);

/// Where a new setup goes once it is loaded.
pub struct Targets {
    /// The configuration file, as an absolute path.
    pub config_path: std::path::PathBuf,

    /// The server's setup.
    pub setup: tokio::sync::watch::Sender<std::sync::Arc<git_reflector_server::Setup>>,

    /// The audit log's path.
    pub audit_path: tokio::sync::watch::Sender<Option<std::path::PathBuf>>,

    /// Held while a reload runs, so reloads finish in the order they started.
    pub reloading: tokio::sync::Mutex<()>,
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
    let _reloading = targets.reloading.lock().await;
    let config_path = targets.config_path.clone();
    let loaded = tokio::task::spawn_blocking(move || crate::setup::load(&config_path)).await;
    let (setup, warnings) = match loaded {
        Ok(Ok(loaded)) => loaded,
        Ok(Err(error)) => {
            tracing::error!("reloading the configuration: {error}; keeping the one in use");
            return;
        }
        Err(error) => {
            tracing::error!("the configuration reload failed: {error}; keeping the one in use");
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

/// Reloads the setup into `targets` whenever one of the files it is read from changes: the
/// configuration file, its `known_hosts` file and its key files.
///
/// The watches are on the files' directories, so a file an editor replaces, rather than writes
/// in place, still counts.
pub async fn on_changes(targets: std::sync::Arc<Targets>) {
    let (sender, mut events) = tokio::sync::mpsc::unbounded_channel();
    let handler = move |event: notify::Result<notify::Event>| {
        // The receiver goes only when the reflector stops, and nothing needs the event then.
        let _ = sender.send(event);
    };
    let mut watcher = match notify::recommended_watcher(handler) {
        Ok(watcher) => watcher,
        Err(error) => {
            tracing::warn!("watching the configuration for changes: {error}");
            return;
        }
    };
    let mut watched_dirs = std::collections::HashSet::new();
    loop {
        let files = watched_files(&targets.config_path, &targets.setup.borrow());
        let dirs: std::collections::HashSet<std::path::PathBuf> = files
            .iter()
            .filter_map(|file| file.parent().map(std::path::Path::to_owned))
            .collect();
        for dir in watched_dirs.difference(&dirs) {
            if let Err(error) = notify::Watcher::unwatch(&mut watcher, dir) {
                tracing::debug!("no longer watching {}: {error}", dir.display());
            }
        }
        for dir in dirs.difference(&watched_dirs) {
            if let Err(error) =
                notify::Watcher::watch(&mut watcher, dir, notify::RecursiveMode::NonRecursive)
            {
                tracing::warn!("watching {} for changes: {error}", dir.display());
            }
        }
        watched_dirs = dirs;

        // Waits for a change to one of the files, then for the changes to settle.
        loop {
            match events.recv().await {
                None => return,
                Some(Ok(event)) if is_change(&event, &files) => break,
                Some(Ok(event)) => tracing::trace!("ignoring {event:?}"),
                Some(Err(error)) => tracing::warn!("watching the configuration: {error}"),
            }
        }
        let mut settled = tokio::time::Instant::now() + SETTLE_TIME;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(settled) => break,
                event = events.recv() => match event {
                    None => return,
                    Some(Ok(event)) if is_change(&event, &files) => {
                        settled = tokio::time::Instant::now() + SETTLE_TIME;
                    }
                    Some(_) => {}
                },
            }
        }
        tracing::info!("the configuration changed: reloading it");
        reload(&targets).await;
    }
}

/// The files `setup` was read from: the configuration at `config_path`, and the files it names.
fn watched_files(
    config_path: &std::path::Path,
    setup: &git_reflector_server::Setup,
) -> std::collections::HashSet<std::path::PathBuf> {
    let config = &setup.config;
    let key_files = config
        .credentials
        .values()
        .flat_map(|chain| chain.credentials.iter())
        .filter_map(|credential| match credential {
            git_reflector_config::Credential::KeyFile(key_file) => Some(key_file.path.clone()),
            git_reflector_config::Credential::Agent(_) => None,
        });
    std::iter::once(config_path.to_owned())
        .chain(config.known_hosts.clone())
        .chain(key_files)
        .collect()
}

/// Whether `event` changes one of `files`; reading them, as a reload does, doesn't.
fn is_change(event: &notify::Event, files: &std::collections::HashSet<std::path::PathBuf>) -> bool {
    !matches!(event.kind, notify::EventKind::Access(_))
        && event.paths.iter().any(|path| files.contains(path))
}
