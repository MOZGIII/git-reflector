//! Writing audit entries to the audit log file.

/// Appends `entry` to the audit log at `path`, as one line.
///
/// The line goes out in a single write to a file opened for appending, so lines from concurrent
/// requests don't interleave.
pub fn append(path: &std::path::Path, entry: &git_reflector_audit::Entry) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut line = entry.to_line();
    line.push('\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

#[cfg(test)]
mod tests {
    #[test]
    fn appends_lines() {
        let dir =
            std::env::temp_dir().join(format!("git-reflector-audit-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&path);
        let entry = git_reflector_audit::Entry::new(
            std::time::UNIX_EPOCH,
            None,
            "alice".to_owned(),
            "x".to_owned(),
        );
        super::append(&path, &entry).unwrap();
        super::append(&path, &entry).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("{0}\n{0}\n", entry.to_line()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
