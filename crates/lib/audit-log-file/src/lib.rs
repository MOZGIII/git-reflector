//! An audit log kept in a file.

/// How many entries may wait for the writer before requests wait for it in turn.
const QUEUE_LEN: std::num::NonZeroUsize = std::num::NonZeroUsize::new(4096).unwrap();

/// An audit log kept in the file at the path it is given, as that path is when each entry is
/// appended; while there is no path, entries are dropped. Entries are written by the
/// [`Writer`] the appender is made with, off the caller's task. Log rotation is followed: once
/// the file is renamed away, entries go to a new file at the path.
#[derive(Debug, Clone)]
pub struct Appender {
    /// The log file's path, if there is one.
    path: tokio::sync::watch::Receiver<Option<std::path::PathBuf>>,

    /// Where entries go to the writer, with the file each belongs in.
    sender: tokio::sync::mpsc::Sender<(std::path::PathBuf, gr_audit_log::Entry)>,
}

/// What writes an [`Appender`]'s entries to the file.
#[derive(Debug)]
pub struct Writer {
    /// Where the entries come from, with the file each belongs in.
    receiver: tokio::sync::mpsc::Receiver<(std::path::PathBuf, gr_audit_log::Entry)>,
}

/// An appender that logs to the file `path` names, and the writer to run for it.
pub fn channel(
    path: tokio::sync::watch::Receiver<Option<std::path::PathBuf>>,
) -> (Appender, Writer) {
    let (sender, receiver) = tokio::sync::mpsc::channel(QUEUE_LEN.get());
    (Appender { path, sender }, Writer { receiver })
}

impl Writer {
    /// Writes entries until every appender is gone, in batches of whatever has queued up. It
    /// blocks on the file, so it runs on a thread that may block.
    pub fn run(self) {
        write_all(self.receiver);
    }
}

impl gr_audit_log::Log for Appender {
    async fn append(&self, entry: gr_audit_log::Entry) {
        let path = self.path.borrow().clone();
        if let Some(path) = path {
            // The writer only stops once every sender is gone, so this can't fail while `self`
            // exists.
            let _ = self.sender.send((path, entry)).await;
        }
    }
}

/// The log file the writer has open.
struct OpenLog {
    /// The path it was opened at.
    path: std::path::PathBuf,

    /// The file. Entries reach it when the buffer is flushed.
    file: std::io::BufWriter<std::fs::File>,
}

impl OpenLog {
    /// Opens the log file at `path` for appending, creating it if needed.
    fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        // Who did what, from where: for the reflector's own user only.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        // A file that is made here is made private before anything is in it; one that was
        // there is as its maker left it.
        let made = !path.exists();
        let file = options.open(path)?;
        if made {
            gr_atomic_file::keep_private(path)?;
        }
        Ok(Self {
            path: path.to_owned(),
            file: std::io::BufWriter::new(file),
        })
    }

    /// Whether the file at the path is still the one open here, and not a rotated-away one.
    fn is_current(&self) -> bool {
        let open = self.file.get_ref().try_clone();
        let open = open.and_then(same_file::Handle::from_file);
        let at_path = same_file::Handle::from_path(&self.path);
        matches!((open, at_path), (Ok(open), Ok(at_path)) if open == at_path)
    }
}

/// Writes entries from `receiver` until every sender is gone, in batches of whatever has
/// queued up.
fn write_all(mut receiver: tokio::sync::mpsc::Receiver<(std::path::PathBuf, gr_audit_log::Entry)>) {
    let mut open: Option<OpenLog> = None;
    while let Some(first) = receiver.blocking_recv() {
        let mut batch = vec![first];
        while let Ok(next) = receiver.try_recv() {
            batch.push(next);
        }
        for (path, entry) in batch {
            write_one(&mut open, &path, &entry);
        }
        if let Some(log) = &mut open {
            flush(log);
        }
    }
}

/// Writes one entry to the log at `path`, opening or reopening the file as needed.
fn write_one(open: &mut Option<OpenLog>, path: &std::path::Path, entry: &gr_audit_log::Entry) {
    use std::io::Write as _;
    let stale = open
        .as_ref()
        .is_none_or(|log| log.path != path || !log.is_current());
    if stale {
        if let Some(log) = open.as_mut() {
            flush(log);
        }
        *open = match OpenLog::open(path) {
            Ok(log) => Some(log),
            Err(error) => {
                tracing::warn!("opening the audit log {}: {error}", path.display());
                None
            }
        };
    }
    if let Some(log) = open {
        let mut line = entry.to_line();
        line.push('\n');
        if let Err(error) = log.file.write_all(line.as_bytes()) {
            tracing::warn!("writing the audit log {}: {error}", path.display());
        }
    }
}

/// Flushes `log`'s buffer to the file. A failure is logged, not returned.
fn flush(log: &mut OpenLog) {
    use std::io::Write as _;
    if let Err(error) = log.file.flush() {
        tracing::warn!("writing the audit log {}: {error}", log.path.display());
    }
}

#[cfg(test)]
mod tests {
    use gr_audit_log::Log as _;

    /// An entry for `command`, refused.
    fn entry(command: &str) -> gr_audit_log::Entry {
        gr_audit_log::Entry::new(
            std::time::UNIX_EPOCH,
            "127.0.0.1:5000".parse().unwrap(),
            "alice",
            command,
            gr_audit_log::Outcome::Deny {
                reached: gr_audit_log::Reached::Command,
                reason: "refused".to_owned(),
            },
        )
    }

    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("gr-audit-log-file-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn writes_every_entry_before_stopping() {
        let dir = temp_dir("all");
        let path = dir.join("audit.jsonl");
        let (_path, path_receiver) = tokio::sync::watch::channel(Some(path.clone()));
        let (log, writer) = super::channel(path_receiver);
        let writer = tokio::task::spawn_blocking(move || writer.run());
        for i in 0..100 {
            log.append(entry(&i.to_string())).await;
        }
        drop(log);
        writer.await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let expected: String = (0..100)
            .map(|i| format!("{}\n", entry(&i.to_string()).to_line()))
            .collect();
        assert_eq!(text, expected);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn follows_rotation() {
        let dir = temp_dir("rotation");
        let path = dir.join("audit.jsonl");
        let rotated = dir.join("audit.jsonl.1");
        let (_path, path_receiver) = tokio::sync::watch::channel(Some(path.clone()));
        let (log, writer) = super::channel(path_receiver);
        let writer = tokio::task::spawn_blocking(move || writer.run());
        log.append(entry("before")).await;
        // Waits until the writer has written and flushed the first entry.
        while !std::fs::read_to_string(&path).is_ok_and(|text| text.ends_with('\n')) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        std::fs::rename(&path, &rotated).unwrap();
        log.append(entry("after")).await;
        drop(log);
        writer.await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&rotated).unwrap(),
            format!("{}\n", entry("before").to_line())
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n", entry("after").to_line())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn follows_a_new_path() {
        let dir = temp_dir("paths");
        let (path, path_receiver) = tokio::sync::watch::channel(Some(dir.join("a.jsonl")));
        let (log, writer) = super::channel(path_receiver);
        let writer = tokio::task::spawn_blocking(move || writer.run());
        log.append(entry("a")).await;
        path.send_replace(Some(dir.join("b.jsonl")));
        log.append(entry("b")).await;
        path.send_replace(None);
        log.append(entry("dropped")).await;
        drop(log);
        writer.await.unwrap();
        assert!(
            std::fs::read_to_string(dir.join("a.jsonl"))
                .unwrap()
                .contains("\"a\"")
        );
        assert!(
            std::fs::read_to_string(dir.join("b.jsonl"))
                .unwrap()
                .contains("\"b\"")
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_log_is_for_its_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir("mode");
        let path = dir.join("audit.jsonl");
        let (_path, path_receiver) = tokio::sync::watch::channel(Some(path.clone()));
        let (log, writer) = super::channel(path_receiver);
        let writer = tokio::task::spawn_blocking(move || writer.run());
        log.append(entry("x")).await;
        drop(log);
        writer.await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
