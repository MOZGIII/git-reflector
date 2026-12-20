//! Reading the configuration and the files it names.

/// Why the setup couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// A file the configuration names couldn't be read.
    #[error(transparent)]
    Files(#[from] gr_ssh_server_bringup::ReadFilesError),
}

/// Something in a setup that is allowed but likely a mistake.
#[derive(Debug, thiserror::Error)]
pub enum Warning {
    /// The configuration itself shows it.
    #[error(transparent)]
    Config(#[from] gr_config::Warning),

    /// A file the configuration names shows it.
    #[error(transparent)]
    Files(#[from] gr_ssh_server_bringup::Warning),
}

/// A configuration, and the server's parameters under it.
#[derive(Debug)]
pub struct Loaded {
    /// The checked configuration.
    pub config: gr_config::Config,

    /// What the server works from under it, with the files it names read in.
    pub params: gr_ssh_server::Params,
}

/// Reads the configuration at `config_path`, and the key files and `known_hosts` file it names.
pub fn load(config_path: &std::path::Path) -> Result<(Loaded, Vec<Warning>), LoadError> {
    let config = gr_config_loader::load(config_path)?;
    let (files, file_warnings) = gr_ssh_server_bringup::read_files(&config)?;
    let warnings = config
        .warnings()
        .into_iter()
        .map(Warning::from)
        .chain(file_warnings.into_iter().map(Warning::from))
        .collect();
    let params = gr_ssh_server_bringup::params(&config, files);
    Ok((Loaded { config, params }, warnings))
}
