//! Files that are written whole: a new file, or a new content for one that is there, appears
//! in one step or not at all, even across a crash.

/// Writes `data` to a new file at `path`, opened with `options`, so that the file appears whole
/// or not at all, even across a crash. An existing file at `path` is an error, and stays as it
/// is.
pub fn create_new(
    path: &std::path::Path,
    data: &[u8],
    options: &std::fs::OpenOptions,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let temp = temp_path(path);
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(data)?;
        file.sync_all()
    });
    let linked = written.and_then(|()| std::fs::hard_link(&temp, path));
    // The temporary name goes either way; the key is at `path` if linking worked.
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

/// Replaces the file at `path` with `text` in one step, keeping its permissions and, where
/// this process may, its owner.
pub fn replace(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let metadata = std::fs::metadata(path)?;
    let temp = temp_path(path);
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(&temp)?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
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
