//! Loading the setup again while the reflector serves: on SIGHUP, and when the files it is read
//! from change.

/// How long after a change to the setup's files the reload waits for more changes, so that an
/// edit made in several writes leads to one reload.
const SETTLE_TIME: std::time::Duration = std::time::Duration::from_millis(200);

/// Where a new setup goes once it is loaded.
pub struct Targets {
    /// The configuration file, as an absolute path.
    pub config_path: std::path::PathBuf,

    /// Where the server gets its setup.
    pub setup: tokio::sync::watch::Sender<std::sync::Arc<gr_server::Setup>>,

    /// Where the audit log gets its path.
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
            once(&targets).await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = targets;
    }
}

/// Loads the setup again and hands it to `targets`, or keeps the one in use if it fails to
/// load.
pub async fn once(targets: &Targets) {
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
/// in place, still counts. A file that is a symlink is followed: a change to the file it leads
/// to counts, and so does a swap of a symlink on the way, as when Kubernetes updates a mounted
/// ConfigMap.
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
        let files = WatchedFiles::of(&targets.config_path, &targets.setup.borrow());
        let dirs = files.dirs();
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
                Some(Ok(event)) if files.is_changed_by(&event) => break,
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
                    Some(Ok(event)) if files.is_changed_by(&event) => {
                        settled = tokio::time::Instant::now() + SETTLE_TIME;
                    }
                    Some(_) => {}
                },
            }
        }
        tracing::info!("the configuration changed: reloading it");
        once(&targets).await;
    }
}

/// The files `setup` was read from: the configuration at `config_path`, and the files it names.
fn watched_files(
    config_path: &std::path::Path,
    setup: &gr_server::Setup,
) -> std::collections::HashSet<std::path::PathBuf> {
    let config = &setup.config;
    let key_files = config
        .credentials
        .values()
        .flat_map(|chain| chain.credentials.iter())
        .filter_map(|credential| match credential {
            gr_config::Credential::KeyFile(key_file) => Some(key_file.path.clone()),
            gr_config::Credential::Agent(_) => None,
        });
    std::iter::once(config_path.to_owned())
        .chain(config.known_hosts.clone())
        .chain(key_files)
        .collect()
}

/// The files a setup was read from, and where each one led when it was read.
struct WatchedFiles {
    /// Each file, by the path the configuration names it by, and the file it resolved to,
    /// symlinks followed, if it existed.
    resolved: std::collections::HashMap<std::path::PathBuf, Option<std::path::PathBuf>>,
}

impl WatchedFiles {
    /// The files `setup` was read from, `config_path` among them, as they resolve now.
    fn of(config_path: &std::path::Path, setup: &gr_server::Setup) -> Self {
        let resolved = watched_files(config_path, setup)
            .into_iter()
            .map(|path| {
                let target = std::fs::canonicalize(&path).ok();
                (path, target)
            })
            .collect();
        Self { resolved }
    }

    /// The files by both their names: as named, and as resolved.
    fn paths(&self) -> impl Iterator<Item = &std::path::Path> {
        self.resolved
            .iter()
            .flat_map(|(path, target)| std::iter::once(path.as_path()).chain(target.as_deref()))
    }

    /// The directories to watch: those of the files, by both their names.
    fn dirs(&self) -> std::collections::HashSet<std::path::PathBuf> {
        self.paths()
            .filter_map(|path| path.parent().map(std::path::Path::to_owned))
            .collect()
    }

    /// Whether `event` changes one of the files. Reading them, as a reload does, doesn't. A
    /// write to a file, by either of its names, does; so does a file or symlink created,
    /// removed or renamed after which one of the files resolves elsewhere.
    fn is_changed_by(&self, event: &notify::Event) -> bool {
        match event.kind {
            notify::EventKind::Access(_) => false,
            _ if event
                .paths
                .iter()
                .any(|path| self.paths().any(|file| file == path)) =>
            {
                true
            }
            notify::EventKind::Create(_)
            | notify::EventKind::Remove(_)
            | notify::EventKind::Modify(notify::event::ModifyKind::Name(_)) => self
                .resolved
                .iter()
                .any(|(path, target)| std::fs::canonicalize(path).ok() != *target),
            _ => false,
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "git-reflector-reload-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A configuration that listens on `port` and names no other files.
    fn config(port: u16) -> String {
        format!("listen = \"127.0.0.1:{port}\"\n")
    }

    /// Watches the configuration at `config_path`, and returns what sees each reload.
    async fn watch(
        config_path: &std::path::Path,
    ) -> tokio::sync::watch::Receiver<std::sync::Arc<gr_server::Setup>> {
        let (setup, _) = crate::setup::load(config_path).unwrap();
        let (audit_path, _) = tokio::sync::watch::channel(None);
        let (setup, reloads) = tokio::sync::watch::channel(std::sync::Arc::new(setup));
        let targets = std::sync::Arc::new(super::Targets {
            config_path: config_path.to_owned(),
            setup,
            audit_path,
            reloading: tokio::sync::Mutex::default(),
        });
        tokio::spawn(super::on_changes(targets));
        // Gives the watcher time to set up its watches.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        reloads
    }

    /// The port the next reload listens on, or `None` if there is none within `wait`.
    async fn next_reload(
        reloads: &mut tokio::sync::watch::Receiver<std::sync::Arc<gr_server::Setup>>,
        wait: std::time::Duration,
    ) -> Option<u16> {
        tokio::time::timeout(wait, reloads.changed())
            .await
            .ok()?
            .ok()?;
        Some(reloads.borrow_and_update().config.listen.port())
    }

    #[tokio::test]
    async fn follows_a_configmap_swap() {
        // As Kubernetes mounts a ConfigMap: config.toml -> ..data/config.toml, and ..data -> a
        // directory of the current version, swapped by renaming a new symlink over it.
        let dir = temp_dir("configmap");
        std::fs::create_dir(dir.join("..v1")).unwrap();
        std::fs::write(dir.join("..v1/config.toml"), config(2301)).unwrap();
        std::os::unix::fs::symlink("..v1", dir.join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/config.toml", dir.join("config.toml")).unwrap();
        let mut reloads = watch(&dir.join("config.toml")).await;

        std::fs::create_dir(dir.join("..v2")).unwrap();
        std::fs::write(dir.join("..v2/config.toml"), config(2302)).unwrap();
        std::os::unix::fs::symlink("..v2", dir.join("..data_tmp")).unwrap();
        std::fs::rename(dir.join("..data_tmp"), dir.join("..data")).unwrap();
        let wait = std::time::Duration::from_secs(5);
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2302));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn follows_a_symlink_to_another_directory() {
        let dir = temp_dir("elsewhere");
        std::fs::create_dir(dir.join("real")).unwrap();
        std::fs::create_dir(dir.join("link")).unwrap();
        std::fs::write(dir.join("real/config.toml"), config(2311)).unwrap();
        std::os::unix::fs::symlink(dir.join("real/config.toml"), dir.join("link/config.toml"))
            .unwrap();
        let mut reloads = watch(&dir.join("link/config.toml")).await;

        // Something else in a watched directory changes nothing.
        std::fs::write(dir.join("link/audit.jsonl"), "{}\n").unwrap();
        let quiet = std::time::Duration::from_millis(700);
        assert_eq!(next_reload(&mut reloads, quiet).await, None);

        std::fs::write(dir.join("real/config.toml"), config(2312)).unwrap();
        let wait = std::time::Duration::from_secs(5);
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2312));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
