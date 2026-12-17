//! Loading the reflector's configuration: finding the file, parsing it into
//! [`git_reflector_config::file::Config`], and checking it.

/// A configuration to start from.
pub const STARTER: &str = include_str!("starter.toml");

/// Why the configuration couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file couldn't be read.
    #[error("reading {}: {error}", path.display())]
    Read {
        /// The file.
        path: std::path::PathBuf,

        /// Why.
        error: std::io::Error,
    },

    /// The file isn't TOML of the configuration's shape.
    #[error("{}: {error}", path.display())]
    Parse {
        /// The file.
        path: std::path::PathBuf,

        /// What is wrong with it.
        error: Box<toml::de::Error>,
    },

    /// The configuration in the file is invalid.
    #[error("{}: {error}", path.display())]
    Check {
        /// The file.
        path: std::path::PathBuf,

        /// What is wrong with it.
        error: Box<git_reflector_config::CheckError>,
    },
}

/// Where the configuration file is unless told otherwise: `git-reflector/config.toml` in the
/// platform's configuration directory.
pub fn default_path() -> Option<std::path::PathBuf> {
    dirs::config_dir().map(|dir| dir.join("git-reflector").join("config.toml"))
}

/// Reads and checks the configuration file at `path`. Relative paths in it are relative to its
/// directory.
pub fn load(path: &std::path::Path) -> Result<git_reflector_config::Config, LoadError> {
    let text = std::fs::read_to_string(path).map_err(|error| LoadError::Read {
        path: path.to_owned(),
        error,
    })?;
    let file = toml::from_str(&text).map_err(|error| LoadError::Parse {
        path: path.to_owned(),
        error: Box::new(error),
    })?;
    let base = path.parent().unwrap_or_else(|| std::path::Path::new(""));
    git_reflector_config::Config::check(file, base).map_err(|error| LoadError::Check {
        path: path.to_owned(),
        error: Box::new(error),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn starter_config() {
        let file = toml::from_str(super::STARTER).unwrap();
        let config =
            git_reflector_config::Config::check(file, std::path::Path::new("/etc/x")).unwrap();
        assert_eq!(config.warnings(), []);
        assert_eq!(config.host_keys.len(), 3);
        assert_eq!(config.policy.hosts.len(), 3);
        assert_eq!(config.policy.rewrites.len(), 2);
    }
}
