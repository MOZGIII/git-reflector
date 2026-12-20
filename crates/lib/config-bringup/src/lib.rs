//! Bringup for the configuration: from a file to a checked configuration.

/// Reads and checks the configuration at `config_path`. With it come the things in it that
/// are allowed but likely a mistake.
pub fn load(
    config_path: &std::path::Path,
) -> Result<(gr_config::Config, Vec<gr_config::Warning>), gr_config_loader::LoadError> {
    let config = gr_config_loader::load(config_path)?;
    let warnings = config.warnings();
    Ok((config, warnings))
}
