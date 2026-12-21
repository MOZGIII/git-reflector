//! Bringup for the configuration: which file it is in, where a starter configuration goes,
//! and from a file to a checked configuration.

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

/// Where a starter configuration goes: `explicit` if one is named, or else its place in the
/// platform's configuration directory.
pub fn starter_config_path(
    explicit: Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, NoConfigDirError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let dir = gr_config_loader::default_dir().ok_or(NoConfigDirError)?;
    Ok(gr_starter_config::path_in(&dir))
}
