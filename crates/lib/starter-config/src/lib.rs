//! The starter configuration: a configuration to begin from, where it goes in a configuration
//! directory, and writing it there.

#[cfg(test)]
mod tests;

/// The starter configuration's text, in TOML.
pub const TEMPLATE: &str = include_str!("template.toml");

/// The name the starter configuration goes under in a configuration directory.
pub const FILE_NAME: &str = "config.toml";

/// Where the starter configuration goes in the configuration directory `dir`: the configuration
/// file the directory has already, or else [`FILE_NAME`] there.
pub fn path_in(dir: &std::path::Path) -> std::path::PathBuf {
    gr_config_loader::locate(dir).map_or_else(|| dir.join(FILE_NAME), |located| located.path)
}

/// Why the starter configuration couldn't be written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The starter configuration, which is TOML, was to go under another format's extension.
    #[error(
        "the starter configuration is TOML; name the file *.toml, or write {} by hand",
        path.display()
    )]
    NotToml {
        /// The file the starter configuration was to go to.
        path: std::path::PathBuf,
    },

    /// The file, or its directory, couldn't be written.
    #[error("{}: {error}", path.display())]
    Write {
        /// Where the starter configuration was to be written.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// Writes the starter configuration to `config_path`, with its directory if that is missing.
pub fn write(config_path: &std::path::Path) -> Result<(), WriteError> {
    if gr_config_loader::Format::from_path(config_path) != Some(gr_config_loader::Format::Toml) {
        return Err(WriteError::NotToml {
            path: config_path.to_owned(),
        });
    }
    let io = |error| WriteError::Write {
        path: config_path.to_owned(),
        error,
    };
    if let Some(dir) = config_path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    std::fs::write(config_path, TEMPLATE).map_err(io)
}
