//! Bringup for the configuration: which file it is in, where a starter configuration goes,
//! and from a file to a configuration that is checked.

pub mod edit;

use mitsein::prelude::*;

/// A configuration that is loaded, and whose rules name only what it has.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The configuration, with where its paths lead and the files it includes.
    pub loaded: gr_config_loader::Loaded,

    /// Who may reach what, as the configuration says: each rule with the name of its upstream
    /// credential list.
    pub policy: gr_policy::Policy<gr_config::credential::Name>,
}

/// Why a configuration isn't one to go by.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// It couldn't be read, or what a key of it says is wrong.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// A rule of it names what it doesn't have.
    #[error("{}: {error}", path.display())]
    Invalid {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: Box<gr_policy_bringup::Error>,
    },
}

/// Makes the policy of `loaded`: a configuration whose rules name what it doesn't have makes
/// none, and is not one to go by.
pub fn check(loaded: gr_config_loader::Loaded) -> Result<Checked, Box<gr_policy_bringup::Error>> {
    let config = &loaded.config;
    let policy = gr_policy_bringup::policy(config, gr_policy_bringup::by_name(config))?;
    Ok(Checked { loaded, policy })
}

/// Reads the configuration at `config_path`, and checks it with [`check`].
pub fn load(config_path: &std::path::Path) -> Result<Checked, LoadError> {
    let loaded = gr_config_loader::load(config_path)?;
    check(loaded).map_err(|error| LoadError::Invalid {
        path: config_path.to_owned(),
        error,
    })
}

/// The platform has no configuration directory to look in.
#[derive(Debug, thiserror::Error)]
#[error("no configuration directory on this platform")]
pub struct NoDefaultDirError;

/// Why no configuration file was found.
#[derive(Debug, thiserror::Error)]
pub enum FindError {
    /// No configuration file was named, and the platform has no configuration directory.
    #[error(transparent)]
    NoDefaultDir(#[from] NoDefaultDirError),

    /// No configuration file was named, and the directories one is looked for in have none.
    #[error(
        "no configuration in {} (looked for {})",
        dirs.iter().map(|dir| dir.display().to_string()).collect::<Vec<_>>().join(" or "),
        gr_config_loader::FILE_NAMES.join(", ")
    )]
    NoFile {
        /// The directories, in the order they are looked in.
        dirs: Vec1<std::path::PathBuf>,
    },
}

/// The configuration file to use: `explicit` if one is named, or else the one in the first of
/// the directories it is looked for in that has one, with the files it shadows.
pub fn find(
    explicit: Option<std::path::PathBuf>,
) -> Result<gr_config_loader::LocatedFile, FindError> {
    if let Some(path) = explicit {
        return Ok(gr_config_loader::LocatedFile {
            path,
            shadowed: Vec::new(),
        });
    }
    let dirs = gr_config_loader::default_dirs();
    let dirs = Vec1::try_from(dirs).map_err(|_| NoDefaultDirError)?;
    gr_config_loader::locate_among(&dirs).ok_or(FindError::NoFile { dirs })
}

/// Where a starter configuration goes: `explicit` if one is named, or else its place in the
/// directory a new configuration goes in.
pub fn starter_config_path(
    explicit: Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, NoDefaultDirError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let dir = gr_config_loader::default_dir().ok_or(NoDefaultDirError)?;
    Ok(gr_starter_config::path_in(&dir))
}

#[cfg(test)]
mod tests;
