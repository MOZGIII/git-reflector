//! Files that are written whole: a new file, or a new content for one that is there, appears
//! in one step or not at all, even across a crash. A lock on a file keeps two such replacements
//! from undoing each other.

/// Who can read a file that is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readers {
    /// Whoever the directory and the process's defaults let read it.
    Anyone,

    /// The file's owner alone. On Windows that is the user the process runs as, along with
    /// the system and the administrators, who can read any file of a user's anyway.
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
    let temp = temp_path(path);
    let written = options.open(&temp).and_then(|mut file| {
        // Before anything is in it: a file there takes its readers from its directory.
        #[cfg(windows)]
        if readers == Readers::OwnerOnly {
            keep_private(&temp)?;
        }
        #[cfg(not(any(unix, windows)))]
        let _ = readers;
        file.write_all(data)?;
        file.sync_all()
    });
    let linked = written.and_then(|()| std::fs::hard_link(&temp, path));
    // The temporary name goes either way; the file is at `path` if linking worked.
    let _ = std::fs::remove_file(&temp);
    linked?;
    sync_dir(path)
}

/// The system account, as a security identifier.
#[cfg(windows)]
const SYSTEM_SID: &str = "S-1-5-18";

/// The administrators' group, as a security identifier.
#[cfg(windows)]
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Makes the file at `path`, which is there, readable by its owner alone, whatever its
/// directory would let others do. On Unix this does nothing: a file's privacy there is its
/// mode, which is set when the file is created. On Windows the file's access list is replaced
/// by one for the user the process runs as, the system and the administrators, with nothing
/// taken from the directory: `icacls` does it, which every Windows has.
pub fn keep_private(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let user = gr_windows_sid::current_user()?;
        // A `*` marks a security identifier, where a name would be looked up.
        let grants = [user.as_str(), SYSTEM_SID, ADMINISTRATORS_SID].map(|sid| format!("*{sid}:F"));
        let ran = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .args(grants)
            .output()?;
        if !ran.status.success() {
            let said = String::from_utf8_lossy(&ran.stdout);
            return Err(std::io::Error::other(format!(
                "icacls couldn't make {} private ({}): {}",
                path.display(),
                ran.status,
                said.trim()
            )));
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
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
        // The owner's alone while it is written: the content is the file's, which may be
        // nobody else's to read, and its permissions come only once it is whole.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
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
        let locked = same_file::Handle::from_file(file.try_clone()?)?;
        if locked == same_file::Handle::from_path(path)? {
            return Ok(file);
        }
    }
}
