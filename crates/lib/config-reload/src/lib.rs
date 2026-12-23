//! When to load a configuration again while it is in use: on SIGHUP, and when the files it is
//! read from change. What loading it again does is the [`Reload`] the caller gives.

/// How long after a change to the files the reload waits for more changes, so that an
/// edit made in several writes leads to one reload.
const SETTLE_TIME: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_millis(200).unwrap();

/// How often a directory that couldn't be watched, as one that doesn't exist yet, is tried
/// again.
const WATCH_RETRY: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap();

/// The most symlinks followed while resolving one path, as the kernel limits them.
const MAX_SYMLINKS: usize = 40;

/// Takes the reloads a reloader reports, for a recorder to make metrics of.
pub trait Metrics: std::fmt::Debug + Send + Sync {
    /// A reload ended as `outcome` says, at `at`.
    fn reloaded(&self, outcome: Outcome, at: std::time::SystemTime);
}

/// Keeps nothing of what a reloader reports.
impl Metrics for () {
    fn reloaded(&self, _outcome: Outcome, _at: std::time::SystemTime) {}
}

/// How a reload ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub enum Outcome {
    /// What was loaded is in use.
    Applied,

    /// It didn't load, and what was in use stays.
    Failed,
}

/// What is loaded again: a configuration and the files it names, in use somewhere.
pub trait Reload: Send + Sync + 'static {
    /// The files what is in use was read from.
    fn files(&self) -> std::collections::HashSet<std::path::PathBuf>;

    /// Loads everything again and puts it in use, or keeps what is in use if that fails.
    fn reload(&self) -> impl Future<Output = ()> + Send;
}

/// Reloads on each SIGHUP.
pub async fn on_hangup<Reload: self::Reload>(reload: std::sync::Arc<Reload>) {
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
            reload.reload().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = reload;
    }
}

/// Reloads whenever one of the files in use changes.
///
/// The watches are on the files' directories, so a file an editor replaces, rather than writes
/// in place, still counts. A file that is a symlink is followed: a change to the file it leads
/// to counts, and so does a swap of a symlink on the way, as when Kubernetes updates a mounted
/// ConfigMap.
pub async fn on_changes<Reload: self::Reload>(reload: std::sync::Arc<Reload>) {
    let (sender, mut events) = tokio::sync::mpsc::unbounded_channel();
    let handler = move |event: notify::Result<notify::Event>| {
        // The receiver goes only when this task ends, and nothing needs the event then.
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
    // What the files were when what is in use was read from them. An event is a reason to
    // look, and no more: some systems report what happened shortly before a watch was set,
    // which is no change to what was read.
    let mut loaded = WatchedFiles::of(reload.files()).states();
    loop {
        let files = WatchedFiles::of(reload.files());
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
        let before = WatchedFiles::of(reload.files());
        if before.states() == loaded {
            tracing::debug!("the configuration is as it was read: not reloading it");
            continue;
        }
        tracing::info!("the configuration changed: reloading it");
        // As the files were when the load began: what changes while it reads them is a change
        // to look at the next time.
        loaded = before.states();
        // Where the files led when the load began: if a swap lands while it reads them, what it
        // read may already be old, so the files are read again.
        let before = before.resolved;
        reload.reload().await;
        let after = WatchedFiles::of(reload.files()).resolved;
        if before
            .iter()
            .any(|(path, target)| after.get(path).is_some_and(|now| now != target))
        {
            tracing::info!("the configuration changed while it was read: reloading it again");
            reload.reload().await;
        }
    }
}

/// What tells one state of a file from another without reading it: a file that was written,
/// replaced, or made readable or unreadable has another.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    /// When it was last written.
    modified: Option<std::time::SystemTime>,

    /// How long it is.
    len: u64,

    /// Which file it is, and who may read it, where the system says.
    #[cfg(unix)]
    identity: (u64, u64, u32),
}

impl Stamp {
    /// The stamp of the file at `path`, symlinks followed, if there is one.
    fn of(path: &std::path::Path) -> Option<Self> {
        let found = std::fs::metadata(path).ok()?;
        Some(Self {
            modified: found.modified().ok(),
            len: found.len(),
            #[cfg(unix)]
            identity: (
                std::os::unix::fs::MetadataExt::dev(&found),
                std::os::unix::fs::MetadataExt::ino(&found),
                std::os::unix::fs::MetadataExt::mode(&found),
            ),
        })
    }
}

/// The files in use, and where each one led when it was looked at.
struct WatchedFiles {
    /// Each file, by the path it is named by, and the file it resolved to,
    /// symlinks followed, if it existed.
    pub resolved: std::collections::HashMap<std::path::PathBuf, Option<std::path::PathBuf>>,
}

impl WatchedFiles {
    /// `files`, as they resolve now.
    fn of(files: std::collections::HashSet<std::path::PathBuf>) -> Self {
        let resolved = files
            .into_iter()
            .map(|path| {
                let target = dunce::canonicalize(&path).ok();
                (path, target)
            })
            .collect();
        Self { resolved }
    }

    /// Where each file leads and what it is now, by the path it is named by.
    fn states(
        &self,
    ) -> std::collections::HashMap<std::path::PathBuf, (Option<std::path::PathBuf>, Option<Stamp>)>
    {
        self.resolved
            .iter()
            .map(|(path, target)| (path.clone(), (target.clone(), Stamp::of(path))))
            .collect()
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
                .any(|(path, target)| dunce::canonicalize(path).ok() != *target),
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
        let dir =
            std::env::temp_dir().join(format!("gr-config-reload-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The text of a file that stands for a configuration listening on `port`.
    fn config(port: u16) -> String {
        format!("{port}\n")
    }

    /// A reload that reads one file, and reports the port in it if it holds one.
    struct FileReload {
        /// The file it reads and watches.
        path: std::path::PathBuf,

        /// Where the port of each reload goes.
        ports: tokio::sync::watch::Sender<Option<u16>>,
    }

    impl super::Reload for FileReload {
        fn files(&self) -> std::collections::HashSet<std::path::PathBuf> {
            [self.path.clone()].into()
        }

        async fn reload(&self) {
            let port = std::fs::read_to_string(&self.path)
                .ok()
                .and_then(|text| text.trim().parse().ok());
            // A file that can't be read keeps what was read before, as a failed reload does.
            if let Some(port) = port {
                self.ports.send_replace(Some(port));
            }
        }
    }

    /// Watches the file at `config_path`, and returns what sees each reload.
    async fn watch(config_path: &std::path::Path) -> tokio::sync::watch::Receiver<Option<u16>> {
        let (ports, reloads) = tokio::sync::watch::channel(None);
        let reload = std::sync::Arc::new(FileReload {
            path: config_path.to_owned(),
            ports,
        });
        tokio::spawn(super::on_changes(reload));
        // Gives the watcher time to set up its watches.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        reloads
    }

    /// The port the next reload reads, or `None` if there is none within `wait`.
    async fn next_reload(
        reloads: &mut tokio::sync::watch::Receiver<Option<u16>>,
        wait: std::time::Duration,
    ) -> Option<u16> {
        tokio::time::timeout(wait, reloads.changed())
            .await
            .ok()?
            .ok()?;
        *reloads.borrow_and_update()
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
        // The deletion may make a reload of its own, which fails and keeps what was read before.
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
