//! Bringup for reloading a configuration while it is in use: the tasks that reload on SIGHUP
//! and when the files change. What a reload does is the caller's.

/// The tasks that reload the configuration.
#[derive(Debug)]
pub struct Started {
    /// Reloads on each SIGHUP. It goes on until it is aborted.
    pub hangups: tokio::task::JoinHandle<()>,

    /// Reloads when the files change. It goes on until it is aborted.
    pub changes: tokio::task::JoinHandle<()>,
}

/// Starts reloading with `reload` on SIGHUP, and whenever one of the files it says are in use
/// changes.
///
/// The watches are on the files' directories, so a file an editor replaces, rather than writes
/// in place, still counts. A file that is a symlink is followed: a change to the file it leads
/// to counts, and so does a swap of a symlink on the way, as when Kubernetes updates a mounted
/// ConfigMap.
pub fn start<Reload: gr_config_reload::Reload>(reload: Reload) -> Started {
    let reload = std::sync::Arc::new(reload);
    let hangups = tokio::spawn(gr_config_reload::on_hangup(std::sync::Arc::clone(&reload)));
    let changes = tokio::spawn(gr_config_reload::on_changes(reload));
    Started { hangups, changes }
}
