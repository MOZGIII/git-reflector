//! An audit log kept in a file: the one place the reflector writes to disk once it is serving.

/// How many entries may wait for the writer before requests wait for it in turn.
const QUEUE_LEN: usize = 4096;

/// An audit log that hands entries to a writer task, which appends them to the file at the
/// path `path` holds when each is appended. While it holds none, entries are dropped.
///
/// The writer keeps the file open and writes what has queued up in one go, flushing once per
/// batch. It notices when the file has been rotated away and opens a new one.
#[derive(Debug, Clone)]
pub struct Appender {
    /// The log file's path, which can change while the reflector runs.
    path: tokio::sync::watch::Receiver<Option<std::path::PathBuf>>,

    /// Where entries go to the writer, with the file each belongs in.
    sender: tokio::sync::mpsc::Sender<(std::path::PathBuf, git_reflector_audit::Entry)>,
}

/// The writer task; awaiting it waits until every entry sent is written.
pub type WriterTask = tokio::task::JoinHandle<()>;

impl Appender {
    /// Starts the writer.
    pub fn start(
        path: tokio::sync::watch::Receiver<Option<std::path::PathBuf>>,
    ) -> (Self, WriterTask) {
        let (sender, receiver) = tokio::sync::mpsc::channel(QUEUE_LEN);
        let writer = tokio::task::spawn_blocking(move || write_all(receiver));
        (Self { path, sender }, writer)
    }
}

impl git_reflector_audit::Log for Appender {
    async fn append(&self, entry: git_reflector_audit::Entry) {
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

    /// The file, behind a buffer.
    file: std::io::BufWriter<std::fs::File>,
}

impl OpenLog {
    /// Opens the log file at `path` for appending, creating it if needed.
    fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Self {
            path: path.to_owned(),
            file: std::io::BufWriter::new(file),
        })
    }

    /// Whether the file at the path is still the one open here, and not a rotated-away one.
    fn is_current(&self) -> bool {
        let Ok(at_path) = std::fs::metadata(&self.path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            self.file
                .get_ref()
                .metadata()
                .is_ok_and(|open| open.dev() == at_path.dev() && open.ino() == at_path.ino())
        }
        #[cfg(not(unix))]
        {
            at_path.is_file()
        }
    }
}

/// Writes entries from `receiver` until every sender is gone, in batches of whatever has
/// queued up.
fn write_all(
    mut receiver: tokio::sync::mpsc::Receiver<(std::path::PathBuf, git_reflector_audit::Entry)>,
) {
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
fn write_one(
    open: &mut Option<OpenLog>,
    path: &std::path::Path,
    entry: &git_reflector_audit::Entry,
) {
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

/// Flushes `log`'s buffer to the file.
fn flush(log: &mut OpenLog) {
    use std::io::Write as _;
    if let Err(error) = log.file.flush() {
        tracing::warn!("writing the audit log {}: {error}", log.path.display());
    }
}

#[cfg(test)]
mod tests {
    use git_reflector_audit::Log as _;

    /// An entry for `command`.
    fn entry(command: &str) -> git_reflector_audit::Entry {
        git_reflector_audit::Entry::new(
            std::time::UNIX_EPOCH,
            "127.0.0.1:5000".to_owned(),
            "alice".to_owned(),
            command.to_owned(),
        )
    }

    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "git-reflector-audit-log-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn writes_every_entry_before_stopping() {
        let dir = temp_dir("all");
        let path = dir.join("audit.jsonl");
        let (_path, path_receiver) = tokio::sync::watch::channel(Some(path.clone()));
        let (log, writer) = super::Appender::start(path_receiver);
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
        let (log, writer) = super::Appender::start(path_receiver);
        log.append(entry("before")).await;
        // Give the writer time to write and flush the first entry.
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
        let (log, writer) = super::Appender::start(path_receiver);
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
}
