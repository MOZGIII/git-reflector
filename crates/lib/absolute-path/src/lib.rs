//! A file system path that is known to be absolute.

/// An absolute path: one that names the same place whatever the working directory is.
///
/// It holds no claim that anything is there, and reads nothing to be made: a relative path is
/// made absolute by what knows the directory it is relative to, such as
/// [`std::path::absolute`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AbsolutePath(std::path::PathBuf);

/// A path that isn't absolute.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} is not an absolute path", .0.display())]
pub struct NotAbsoluteError(pub std::path::PathBuf);

impl AbsolutePath {
    /// The path as a plain one.
    pub fn as_path(&self) -> &std::path::Path {
        &self.0
    }

    /// The path as a plain one, owned.
    pub fn into_path_buf(self) -> std::path::PathBuf {
        self.0
    }
}

impl TryFrom<std::path::PathBuf> for AbsolutePath {
    type Error = NotAbsoluteError;

    fn try_from(path: std::path::PathBuf) -> Result<Self, Self::Error> {
        if path.is_absolute() {
            Ok(Self(path))
        } else {
            Err(NotAbsoluteError(path))
        }
    }
}

impl AsRef<std::path::Path> for AbsolutePath {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_an_absolute_path_is_one() {
        let absolute = std::env::temp_dir().join("x");
        let path = super::AbsolutePath::try_from(absolute.clone()).unwrap();
        assert_eq!(path.as_path(), absolute);
        assert_eq!(path.into_path_buf(), absolute);
        for relative in ["x", "./x", "../x", ""] {
            let relative = std::path::PathBuf::from(relative);
            assert_eq!(
                super::AbsolutePath::try_from(relative.clone()),
                Err(super::NotAbsoluteError(relative))
            );
        }
    }
}
