//! Files that are written whole: a new file, or a new content for one that is there, appears
//! in one step or not at all, even across a crash. A lock on a file keeps two such replacements
//! from undoing each other.

/// Who can read a file that is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readers {
    /// Whoever the directory and the process's defaults let read it.
    Anyone,

    /// The file's owner alone, where the platform can say so: on Unix. Elsewhere the directory
    /// decides.
    OwnerOnly,
}

/// Writes `data` to a new file at `path` that `readers` can read, so that the file appears
/// whole or not at all, even across a crash. An existing file at `path` is an error, and stays
/// as it is.
pub fn create_new(path: &std::path::Path, data: &[u8], readers: Readers) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if readers == Readers::OwnerOnly {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = readers;
    let temp = temp_path(path);
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(data)?;
        file.sync_all()
    });
    let linked = written.and_then(|()| std::fs::hard_link(&temp, path));
    // The temporary name goes either way; the file is at `path` if linking worked.
    let _ = std::fs::remove_file(&temp);
    linked?;
    sync_dir(path)
}

/// A name next to `path` for a temporary file that no other process picks.
fn temp_path(path: &std::path::Path) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.{nanos}.tmp", std::process::id()));
    std::path::PathBuf::from(temp)
}

/// Syncs the directory `path` is in, so that a file just linked or renamed there stays after a
/// crash.
fn sync_dir(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Replaces the content of the file at `path` with `data` in one step, keeping its permissions
/// and, where this process may, its owner.
pub fn replace(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let metadata = std::fs::metadata(path)?;
    let temp = temp_path(path);
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(&temp)?;
        std::io::Write::write_all(&mut file, data)?;
        file.set_permissions(metadata.permissions())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if let Err(error) =
                std::os::unix::fs::chown(&temp, Some(metadata.uid()), Some(metadata.gid()))
            {
                tracing::warn!(
                    "{} gets this user as its owner: keeping the old one failed: {error}",
                    path.display()
                );
            }
        }
        file.sync_all()
    })();
    let replaced = written.and_then(|()| std::fs::rename(&temp, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    replaced?;
    sync_dir(path)
}

/// An exclusive lock on the file at `path`, taken once it is the file at `path`: one that was
/// replaced while waiting for the lock is locked again.
pub fn lock(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    loop {
        let file = std::fs::File::open(path)?;
        file.lock()?;
        if same_file(&file.metadata()?, &std::fs::metadata(path)?) {
            return Ok(file);
        }
    }
}

/// Whether two files' metadata are of one file.
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}
