//! Reading the configuration and the files it names.

/// Why the setup couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The `known_hosts` file couldn't be read.
    #[error("reading known_hosts {}: {error}", path.display())]
    KnownHosts {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// Something in a setup that is allowed but likely a mistake.
#[derive(Debug, thiserror::Error)]
pub enum Warning {
    /// The configuration itself shows it.
    #[error(transparent)]
    Config(#[from] gr_config::Warning),

    /// A credential's key file couldn't be loaded.
    #[error("upstream_credentials.{name}[{index}]: key file {}: {error}", path.display())]
    KeyFile {
        /// The chain the credential is in.
        name: gr_config::credential::Name,

        /// The credential's index in the chain.
        index: usize,

        /// The key file.
        path: std::path::PathBuf,

        /// What failed.
        error: KeyFileError,
    },

    /// The `known_hosts` file doesn't exist.
    #[error("known_hosts {} does not exist; only host keys pinned under [hosts] are trusted", .0.display())]
    NoKnownHosts(std::path::PathBuf),

    /// A `known_hosts` line didn't parse, and was left out.
    #[error("known_hosts {}, {skipped}; the line is left out", path.display())]
    KnownHostsLine {
        /// The file.
        path: std::path::PathBuf,

        /// The line.
        skipped: gr_ssh_client::known_hosts::SkippedLine,
    },
}

/// Why a key file couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// The file couldn't be read.
    #[error("{0}")]
    Read(std::io::Error),

    /// The passphrase variable couldn't be read.
    #[error(transparent)]
    Passphrase(#[from] envfury::Error<envfury::ValueError<std::convert::Infallible>>),

    /// The key couldn't be decoded or decrypted.
    #[error("{0}")]
    Decode(russh::keys::Error),
}

/// A configuration, and the server's setup under it.
#[derive(Debug)]
pub struct Loaded {
    /// The checked configuration.
    pub config: gr_config::Config,

    /// What the server works from under it, with the files it names read in.
    pub setup: gr_ssh_server::Setup,
}

/// Reads the configuration at `config_path`, and the key files and `known_hosts` file it names.
pub fn load(config_path: &std::path::Path) -> Result<(Loaded, Vec<Warning>), LoadError> {
    let config = gr_config_loader::load(config_path)?;
    let mut warnings: Vec<Warning> = config.warnings().into_iter().map(Into::into).collect();

    let mut key_files = gr_ssh_client::KeyFiles::new();
    let mut failed = std::collections::HashSet::new();
    for (name, chain) in &config.credentials {
        for (index, credential) in chain.credentials.iter().enumerate() {
            let gr_ssh_client_core::Credential::KeyFile(key_file) = credential else {
                continue;
            };
            if key_files.contains_key(&key_file.path) || failed.contains(&key_file.path) {
                continue;
            }
            match load_key_file(key_file) {
                Ok(key) => {
                    key_files.insert(key_file.path.clone(), std::sync::Arc::new(key));
                }
                Err(error) => {
                    failed.insert(key_file.path.clone());
                    warnings.push(Warning::KeyFile {
                        name: name.clone(),
                        index,
                        path: key_file.path.clone(),
                        error,
                    });
                }
            }
        }
    }

    let known_hosts = match &config.known_hosts {
        None => None,
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => {
                let (known_hosts, skipped) = gr_ssh_client::KnownHosts::parse(&text);
                warnings.extend(skipped.into_iter().map(|skipped| Warning::KnownHostsLine {
                    path: path.clone(),
                    skipped,
                }));
                Some(std::sync::Arc::new(known_hosts))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                warnings.push(Warning::NoKnownHosts(path.clone()));
                None
            }
            Err(error) => {
                return Err(LoadError::KnownHosts {
                    path: path.clone(),
                    error,
                });
            }
        },
    };

    let setup = gr_ssh_server_config::setup(&config, key_files, known_hosts);
    Ok((Loaded { config, setup }, warnings))
}

/// Reads and decrypts the key in `key_file`.
fn load_key_file(
    key_file: &gr_ssh_client_core::KeyFile,
) -> Result<ssh_key::PrivateKey, KeyFileError> {
    let text = std::fs::read_to_string(&key_file.path).map_err(KeyFileError::Read)?;
    let passphrase = match &key_file.passphrase_env {
        Some(name) => envfury::maybe::<String>(name.as_str().to_owned())?,
        None => None,
    };
    russh::keys::decode_secret_key(&text, passphrase.as_deref()).map_err(KeyFileError::Decode)
}

#[cfg(test)]
mod tests {
    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("git-reflector-setup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn loads_the_files_the_configuration_names() {
        let dir = temp_dir("files");
        let key =
            ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let text = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        std::fs::write(dir.join("key"), text.as_bytes()).unwrap();
        let public = key.public_key().to_openssh().unwrap();
        std::fs::write(
            dir.join("known_hosts"),
            format!("git.example {public}\nnonsense\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("config.toml"),
            indoc::indoc! {r#"
                known_hosts = "known_hosts"
                [upstream_credentials]
                a = [{ key_file = "key" }, { key_file = "missing" }]
                b = [{ key_file = "key" }]
            "#},
        )
        .unwrap();

        let (super::Loaded { setup, .. }, warnings) =
            super::load(&dir.join("config.toml")).unwrap();
        assert_eq!(
            setup.key_files.keys().collect::<Vec<_>>(),
            [&dir.join("key")]
        );
        let known_hosts = setup.known_hosts.unwrap();
        assert_eq!(
            known_hosts.standing(
                "git.example",
                std::num::NonZeroU16::new(22).unwrap(),
                key.public_key()
            ),
            gr_ssh_client::known_hosts::KeyStanding::Known
        );
        // Past the configuration's own warnings, that `a` and `b` are used by no rule.
        let warnings: Vec<String> = warnings
            .iter()
            .filter(|warning| !matches!(warning, super::Warning::Config(_)))
            .map(ToString::to_string)
            .collect();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("upstream_credentials.a[1]: key file"));
        assert!(warnings[1].contains("line 2"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_known_hosts_is_a_warning() {
        let dir = temp_dir("known-hosts");
        std::fs::write(dir.join("config.toml"), "known_hosts = \"known_hosts\"\n").unwrap();
        let (super::Loaded { setup, .. }, warnings) =
            super::load(&dir.join("config.toml")).unwrap();
        assert!(setup.known_hosts.is_none());
        assert!(matches!(warnings[..], [super::Warning::NoKnownHosts(_)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
