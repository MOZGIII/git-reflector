//! Tests of the starter configuration.

#[test]
fn the_template_is_a_configuration_without_warnings() {
    let file = gr_config_loader::Format::Toml
        .parse(super::TEMPLATE)
        .unwrap();
    let build = gr_config_build::Build::start(file, "config".into(), "config".into());
    let config = build.finish().unwrap().config;
    // What its rules name is there.
    gr_policy_bringup::policy(&config, gr_policy_bringup::by_name(&config)).unwrap();
    assert_eq!(config.warnings(), []);
    assert_eq!(config.hosts.len(), 3);
    // The forges take a path with a leading slash or without.
    assert_eq!(config.upstream_paths.len(), 3);
    assert_eq!(config.rewrites.len(), 2);
}

#[test]
fn the_file_name_is_a_toml_one_the_loader_looks_for() {
    assert_eq!(
        gr_config_loader::Format::from_path(std::path::Path::new(super::FILE_NAME)),
        Some(gr_config_loader::Format::Toml)
    );
    assert!(gr_config_loader::FILE_NAMES.contains(&super::FILE_NAME));
}

#[test]
fn writing_refuses_another_formats_extension() {
    let path = std::path::Path::new("/nonexistent/config.yaml");
    assert!(matches!(
        super::write(path),
        Err(super::WriteError::NotToml { .. })
    ));
}
