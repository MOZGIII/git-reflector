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
        tracing::info!("the configuration changed: reloading it");
        // Where the files led when the load began: if a swap lands while it reads them, what it
        // read may already be old, so the files are read again.
        let before = WatchedFiles::of(reload.files()).resolved;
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
