//! Bringup for the configuration: which file it is in, a starter configuration to begin from, and from a
//! file to a checked configuration.

/// Reads and checks the configuration at `config_path`. With it come the things in it that
/// are allowed but likely a mistake.
pub fn load(
    config_path: &std::path::Path,
) -> Result<(gr_config::Config, Vec<gr_config::Warning>), gr_config_loader::LoadError> {
    let config = gr_config_loader::load(config_path)?;
    let warnings = config.warnings();
    Ok((config, warnings))
}

/// The platform has no configuration directory to look in.
#[derive(Debug, thiserror::Error)]
#[error("no configuration directory on this platform; pass --config")]
pub struct NoConfigDirError;

/// Why no configuration file was found.
#[derive(Debug, thiserror::Error)]
pub enum FindError {
    /// No configuration file was named, and the platform has no configuration directory.
    #[error(transparent)]
    NoConfigDir(#[from] NoConfigDirError),

    /// No configuration file was named, and the configuration directory has none.
    #[error(
        "no configuration in {} (looked for {}); run `git-reflector init`, or pass --config",
        dir.display(),
        gr_config_loader::FILE_NAMES.join(", ")
    )]
    NoConfig {
        /// The configuration directory.
        dir: std::path::PathBuf,
    },
}

/// The configuration file to use: `explicit` if one is named, or else the one in the
/// platform's configuration directory, with the files of later names there that it shadows.
pub fn find(
    explicit: Option<std::path::PathBuf>,
) -> Result<gr_config_loader::LocatedFile, FindError> {
    if let Some(path) = explicit {
        return Ok(gr_config_loader::LocatedFile {
            path,
            shadowed: Vec::new(),
        });
    }
    let dir = gr_config_loader::default_dir().ok_or(NoConfigDirError)?;
    gr_config_loader::locate(&dir).ok_or(FindError::NoConfig { dir })
}

/// Where a starter configuration goes: `explicit` if one is named, or else the configuration
/// file the platform's configuration directory has already, or the starter configuration's own name there.
pub fn starter_config_path(
    explicit: Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, NoConfigDirError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let dir = gr_config_loader::default_dir().ok_or(NoConfigDirError)?;
    Ok(gr_config_loader::locate(&dir).map_or_else(
        || dir.join(gr_config_loader::STARTER_CONFIG_FILE_NAME),
        |located| located.path,
    ))
}

/// Why the starter configuration couldn't be written.
#[derive(Debug, thiserror::Error)]
pub enum WriteStarterConfigError {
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
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// Writes the starter configuration to `config_path`, with its directory if that is missing.
pub fn write_starter_config(config_path: &std::path::Path) -> Result<(), WriteStarterConfigError> {
    if gr_config_loader::Format::from_path(config_path) != Some(gr_config_loader::Format::Toml) {
        return Err(WriteStarterConfigError::NotToml {
            path: config_path.to_owned(),
        });
    }
    let io = |error| WriteStarterConfigError::Write {
        path: config_path.to_owned(),
        error,
    };
    if let Some(dir) = config_path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    std::fs::write(config_path, gr_config_loader::STARTER_CONFIG_TEMPLATE).map_err(io)
}
