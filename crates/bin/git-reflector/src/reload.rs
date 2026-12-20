//! Loading the setup again while the reflector serves: on SIGHUP, and when the files it is read
//! from change.

/// How long after a change to the setup's files the reload waits for more changes, so that an
/// edit made in several writes leads to one reload.
const SETTLE_TIME: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_millis(200).unwrap();

/// How often a directory that couldn't be watched, as one that doesn't exist yet, is tried
/// again.
const WATCH_RETRY: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap();

/// The most symlinks followed while resolving one path, as the kernel limits them.
const MAX_SYMLINKS: usize = 40;

/// Where a new setup goes once it is loaded.
pub struct Targets {
    /// The configuration file, as an absolute path.
    pub config_path: std::path::PathBuf,

    /// The configuration in use.
    pub config: tokio::sync::watch::Sender<std::sync::Arc<gr_config::Config>>,

    /// Where the server gets its parameters.
    pub params: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Params>>,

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
            run_once(&targets).await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = targets;
    }
}

/// Loads the setup again and hands it to `targets`, or keeps the one in use if it fails to
/// load.
pub async fn run_once(targets: &Targets) {
    let _reloading = targets.reloading.lock().await;
    let config_path = targets.config_path.clone();
    let loaded = tokio::task::spawn_blocking(move || crate::setup::load(&config_path)).await;
    let (
        crate::setup::Loaded {
            config: new,
            params,
        },
        warnings,
    ) = match loaded {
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
    {
        let old = targets.config.borrow();
        for (field, changed) in [
            ("listen", old.listen != new.listen),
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
    targets.audit_path.send_replace(new.audit_log.clone());
    targets.params.send_replace(std::sync::Arc::new(params));
    targets.config.send_replace(std::sync::Arc::new(new));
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
    let mut watched_dirs: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();
    loop {
        let files = WatchedFiles::of(&targets.config_path, &targets.config.borrow());
        // Every directory is watched afresh: one deleted and made again, or renamed, is another
        // directory than the one a watch was set on.
        for dir in watched_dirs.drain() {
            if let Err(error) = notify::Watcher::unwatch(&mut watcher, &dir) {
                tracing::debug!("no longer watching {}: {error}", dir.display());
            }
        }
        let mut unwatched = std::collections::HashSet::new();
        for dir in files.dirs() {
            match notify::Watcher::watch(&mut watcher, &dir, notify::RecursiveMode::NonRecursive) {
                Ok(()) => {
                    watched_dirs.insert(dir);
                }
                Err(error) => {
                    tracing::warn!("watching {} for changes: {error}; retrying", dir.display());
                    unwatched.insert(dir);
                }
            }
        }

        // Waits for a change to one of the files, or for a directory that couldn't be watched
        // to appear, then for the changes to settle.
        let mut retry = tokio::time::Instant::now() + WATCH_RETRY.get();
        loop {
            tokio::select! {
                event = events.recv() => match event {
                    None => return,
                    Some(Ok(event)) if files.is_changed_by(&event) => break,
                    Some(Ok(event)) => tracing::trace!("ignoring {event:?}"),
                    Some(Err(error)) => tracing::warn!("watching the configuration: {error}"),
                },
                // Events that change nothing leave the time of the next try where it is.
                () = tokio::time::sleep_until(retry), if !unwatched.is_empty() => {
                    if unwatched.iter().any(|dir| dir.is_dir()) {
                        break;
                    }
                    retry = tokio::time::Instant::now() + WATCH_RETRY.get();
                }
            }
        }
        let mut settled = tokio::time::Instant::now() + SETTLE_TIME.get();
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(settled) => break,
                event = events.recv() => match event {
                    None => return,
                    Some(Ok(event)) if files.is_changed_by(&event) => {
                        settled = tokio::time::Instant::now() + SETTLE_TIME.get();
                    }
                    Some(_) => {}
                },
            }
        }
        tracing::info!("the configuration changed: reloading it");
        // Where the files led when the load began: if a swap lands while it reads them, what it
        // read may already be old, so the files are read again.
        let before = WatchedFiles::of(&targets.config_path, &targets.config.borrow()).resolved;
        run_once(&targets).await;
        let after = WatchedFiles::of(&targets.config_path, &targets.config.borrow()).resolved;
        if before
            .iter()
            .any(|(path, target)| after.get(path).is_some_and(|now| now != target))
        {
            tracing::info!("the configuration changed while it was read: reloading it again");
            run_once(&targets).await;
        }
    }
}

/// The files a setup under `config` is read from: the configuration at `config_path`, and the
/// files it names.
fn watched_files(
    config_path: &std::path::Path,
    config: &gr_config::Config,
) -> std::collections::HashSet<std::path::PathBuf> {
    let key_files = config
        .credentials
        .values()
        .flat_map(|chain| chain.credentials.iter())
        .filter_map(|credential| match credential {
            gr_ssh_client_core::Credential::KeyFile(key_file) => Some(key_file.path.clone()),
            gr_ssh_client_core::Credential::Agent(_) => None,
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
    pub resolved: std::collections::HashMap<std::path::PathBuf, Option<std::path::PathBuf>>,
}

impl WatchedFiles {
    /// The files a setup under `config` is read from, `config_path` among them, as they resolve
    /// now.
    fn of(config_path: &std::path::Path, config: &gr_config::Config) -> Self {
        let resolved = watched_files(config_path, config)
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

    /// The directories to watch: those of the files, by both their names, and that of every
    /// symlink on the way from one to the other, where a swap would send a file elsewhere.
    fn dirs(&self) -> std::collections::HashSet<std::path::PathBuf> {
        let ends = self
            .paths()
            .filter_map(|path| path.parent().map(std::path::Path::to_owned));
        let on_the_way = self.resolved.keys().flat_map(|path| symlink_dirs(path));
        ends.chain(on_the_way).collect()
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

/// The directory of each symlink met while resolving `path`, one component at a time.
fn symlink_dirs(path: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let mut resolved = std::path::PathBuf::new();
    let mut rest: std::collections::VecDeque<std::ffi::OsString> = path
        .components()
        .map(|component| component.as_os_str().to_owned())
        .collect();
    let mut followed = 0;
    while let Some(component) = rest.pop_front() {
        match std::path::Path::new(&component).components().next() {
            Some(std::path::Component::ParentDir) => {
                resolved.pop();
                continue;
            }
            Some(std::path::Component::CurDir) | None => continue,
            Some(_) => resolved.push(&component),
        }
        let Ok(target) = std::fs::read_link(&resolved) else {
            continue;
        };
        followed += 1;
        if followed > MAX_SYMLINKS {
            break;
        }
        resolved.pop();
        dirs.push(resolved.clone());
        if target.is_absolute() {
            resolved = std::path::PathBuf::new();
        }
        for component in target.components().rev() {
            rest.push_front(component.as_os_str().to_owned());
        }
    }
    dirs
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
    ) -> tokio::sync::watch::Receiver<std::sync::Arc<gr_config::Config>> {
        let (crate::setup::Loaded { config, params }, _) = crate::setup::load(config_path).unwrap();
        let (audit_path, _) = tokio::sync::watch::channel(None);
        let (params, _) = tokio::sync::watch::channel(std::sync::Arc::new(params));
        let (config, reloads) = tokio::sync::watch::channel(std::sync::Arc::new(config));
        let targets = std::sync::Arc::new(super::Targets {
            config_path: config_path.to_owned(),
            config,
            params,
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
        reloads: &mut tokio::sync::watch::Receiver<std::sync::Arc<gr_config::Config>>,
        wait: std::time::Duration,
    ) -> Option<u16> {
        tokio::time::timeout(wait, reloads.changed())
            .await
            .ok()?
            .ok()?;
        Some(reloads.borrow_and_update().listen.port())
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
    async fn follows_a_symlink_swap_higher_up() {
        // As a deploy does: --config app/current/config.toml, with current -> releases/N,
        // swapped in app.
        let dir = temp_dir("higher-up");
        for (release, port) in [("1", 2321), ("2", 2322)] {
            let release = dir.join("app/releases").join(release);
            std::fs::create_dir_all(&release).unwrap();
            std::fs::write(release.join("config.toml"), config(port)).unwrap();
        }
        std::os::unix::fs::symlink("releases/1", dir.join("app/current")).unwrap();
        let mut reloads = watch(&dir.join("app/current/config.toml")).await;

        std::os::unix::fs::symlink("releases/2", dir.join("app/current.new")).unwrap();
        std::fs::rename(dir.join("app/current.new"), dir.join("app/current")).unwrap();
        let wait = std::time::Duration::from_secs(5);
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2322));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn watches_a_directory_made_again() {
        let dir = temp_dir("made-again");
        std::fs::create_dir(dir.join("conf")).unwrap();
        std::fs::write(dir.join("conf/config.toml"), config(2331)).unwrap();
        let mut reloads = watch(&dir.join("conf/config.toml")).await;

        std::fs::remove_dir_all(dir.join("conf")).unwrap();
        std::fs::create_dir(dir.join("conf")).unwrap();
        std::fs::write(dir.join("conf/config.toml"), config(2332)).unwrap();
        let wait = std::time::Duration::from_secs(5);
        let mut port = next_reload(&mut reloads, wait).await;
        // The deletion may make a reload of its own, which fails and keeps the old setup.
        while port == Some(2331) {
            port = next_reload(&mut reloads, wait).await;
        }
        assert_eq!(port, Some(2332));

        // Changes in the new directory are seen too.
        std::fs::write(dir.join("conf/config.toml"), config(2333)).unwrap();
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2333));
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
