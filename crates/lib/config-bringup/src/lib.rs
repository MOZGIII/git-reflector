//! Bringup for the configuration: which file it is in, where a starter configuration goes,
//! and from a file to a configuration that is checked.

/// A configuration that is loaded, and whose rules name only what it has.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The configuration, with where its paths lead and the files it includes.
    pub loaded: gr_config_loader::Loaded,

    /// Who may reach what, as the configuration says: each rule with the name of its upstream
    /// credential list.
    pub policy: gr_policy::Policy<gr_config::credential::Name>,
}

/// What is wrong with what a configuration says, as the server would find it.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// A rule of it names what it doesn't have, or a rewrite or a preset of it is wrong.
    #[error(transparent)]
    Policy(Box<gr_policy_bringup::Error>),

    /// A list of upstream credentials is wrong.
    #[error(transparent)]
    Credentials(Box<gr_ssh_client_bringup::CredentialsError>),

    /// What it says of an upstream host is wrong.
    #[error(transparent)]
    Hosts(Box<gr_ssh_server_bringup::HostsError>),
}

/// Why a configuration isn't one to go by.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// It couldn't be read.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// What it says is wrong.
    #[error("{}: {error}", path.display())]
    Invalid {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: CheckError,
    },
}

/// Makes of `loaded` what the server makes of it: the policy, which is kept, and the
/// credential lists and the pinned host keys, which are thrown away. A configuration the
/// server wouldn't take is not one to go by.
pub fn check(loaded: gr_config_loader::Loaded) -> Result<Checked, CheckError> {
    let config = &loaded.config;
    let policy = gr_policy_bringup::policy(config, gr_policy_bringup::by_name(config))
        .map_err(|error| CheckError::Policy(Box::new(error)))?;
    gr_ssh_client_bringup::credential_lists(config, &loaded.bases)
        .map_err(|error| CheckError::Credentials(Box::new(error)))?;
    gr_ssh_server_bringup::pinned_host_keys(config)
        .map_err(|error| CheckError::Hosts(Box::new(error)))?;
    Ok(Checked { loaded, policy })
}

/// Reads the configuration at `config_path`, and checks it: a command that goes by a
/// configuration goes by one that the server would take.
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

    /// No configuration file was named, and the configuration directory has none.
    #[error(
        "no configuration in {} (looked for {})",
        dir.display(),
        gr_config_loader::FILE_NAMES.join(", ")
    )]
    NoFile {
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
    let dir = gr_config_loader::default_dir().ok_or(NoDefaultDirError)?;
    gr_config_loader::locate(&dir).ok_or(FindError::NoFile { dir })
}

/// Where a starter configuration goes: `explicit` if one is named, or else its place in the
/// platform's configuration directory.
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
