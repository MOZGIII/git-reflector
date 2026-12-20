//! Bringup for the audit log, in whichever form the configuration asks for. So far that is a
//! file: the log to append to, and its writer's task.

/// An audit log that is being written.
#[derive(Debug)]
pub struct Started {
    /// The log to append entries to.
    pub log: gr_audit_log_file::Appender,

    /// Where the log gets its file's path. With no path, entries are dropped.
    pub path: tokio::sync::watch::Sender<Option<std::path::PathBuf>>,

    /// The writer's task. It ends once every copy of `log` is gone, with every entry written.
    pub writer: tokio::task::JoinHandle<()>,
}

/// Starts an audit log in the file at `path`, if there is one.
pub fn start(path: Option<std::path::PathBuf>) -> Started {
    let (path, paths) = tokio::sync::watch::channel(path);
    let (log, writer) = gr_audit_log_file::channel(paths);
    let writer = tokio::task::spawn_blocking(move || writer.run());
    Started { log, path, writer }
}
