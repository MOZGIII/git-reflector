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

/// Why a configuration isn't one to go by.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// It couldn't be read.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// A rule of it names what it doesn't have.
    #[error("{}: {error}", path.display())]
    Policy {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: Box<gr_policy_bringup::Error>,
    },

    /// A list of upstream credentials is wrong.
    #[error("{}: {error}", path.display())]
    Credentials {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: Box<gr_ssh_client_bringup::CredentialsError>,
    },

    /// What it says of an upstream host is wrong.
    #[error("{}: {error}", path.display())]
    Hosts {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: Box<gr_ssh_server_bringup::HostsError>,
    },
}

/// Reads the configuration at `config_path`, and looks up what its rules name: a command that
/// goes by a configuration goes by one that the server would take.
pub fn load(config_path: &std::path::Path) -> Result<Checked, LoadError> {
    let loaded = gr_config_loader::load(config_path)?;
    let config = &loaded.config;
    let policy =
        gr_policy_bringup::policy(config, gr_policy_bringup::by_name(config)).map_err(|error| {
            LoadError::Policy {
                path: config_path.to_owned(),
                error: Box::new(error),
            }
        })?;
    // What the server makes of the rest is made here too, and thrown away: a file it wouldn't
    // take is not one to go by.
    gr_ssh_client_bringup::credential_lists(&loaded.config, &loaded.bases).map_err(|error| {
        LoadError::Credentials {
            path: config_path.to_owned(),
            error: Box::new(error),
        }
    })?;
    gr_ssh_server_bringup::pinned_host_keys(&loaded.config).map_err(|error| LoadError::Hosts {
        path: config_path.to_owned(),
        error: Box::new(error),
    })?;
    Ok(Checked { loaded, policy })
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
