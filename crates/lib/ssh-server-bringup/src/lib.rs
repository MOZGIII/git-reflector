//! Bringup for the SSH server: from a checked configuration to a server that runs.
//!
//! The steps are apart, so that a caller can take the first ones alone or supply its own:
//! [`load`] reads a configuration file and what it names, which is [`read_files`] and
//! [`params`] one after the other; [`limits`] makes the server's limits; and [`start`] binds
//! the listener and spawns the server.

use mitsein::prelude::*;

/// A configuration, and the server's parameters under it.
#[derive(Debug)]
pub struct Loaded {
    /// The checked configuration.
    pub config: gr_config::Config,

    /// What the server works from under it, with the files it names read in.
    pub params: gr_ssh_server::Params,
}

/// Why a configuration and the server's parameters under it couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// A file the configuration names couldn't be read.
    #[error(transparent)]
    Files(#[from] ReadFilesError),
}

/// Something in what was loaded that is allowed but likely a mistake.
#[derive(Debug, thiserror::Error)]
pub enum LoadWarning {
    /// The configuration itself shows it.
    #[error(transparent)]
    Config(#[from] gr_config::Warning),

    /// A file the configuration names shows it.
    #[error(transparent)]
    File(#[from] FileWarning),
}

/// Reads the configuration at `config_path` and the key files and `known_hosts` file it names,
/// and makes the server's parameters from them.
pub fn load(config_path: &std::path::Path) -> Result<(Loaded, Vec<LoadWarning>), LoadError> {
    let config = gr_config_loader::load(config_path)?;
    let (files, file_warnings) = read_files(&config)?;
    let warnings = config
        .warnings()
        .into_iter()
        .map(LoadWarning::from)
        .chain(file_warnings.into_iter().map(LoadWarning::from))
        .collect();
    let params = params(&config, files);
    Ok((Loaded { config, params }, warnings))
}

/// The files a configuration names, read in advance.
#[derive(Debug, Default)]
pub struct Files {
    /// The keys of the configuration's key-file credentials, by path. A key file that couldn't
    /// be loaded is left out.
    pub key_files: gr_ssh_client::KeyFiles,

    /// The entries of the configuration's `known_hosts` file, if it names one that exists.
    pub known_hosts: Option<std::sync::Arc<gr_ssh_client::KnownHosts>>,
}

/// Why the files a configuration names couldn't be read.
#[derive(Debug, thiserror::Error)]
pub enum ReadFilesError {
    /// The `known_hosts` file couldn't be read.
    #[error("reading known_hosts {}: {error}", path.display())]
    KnownHosts {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// Something about the files a configuration names that is allowed but likely a mistake.
#[derive(Debug, thiserror::Error)]
pub enum FileWarning {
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

/// Reads the key files and the `known_hosts` file `config` names.
pub fn read_files(config: &gr_config::Config) -> Result<(Files, Vec<FileWarning>), ReadFilesError> {
    let mut warnings = Vec::new();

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
            match read_key_file(key_file) {
                Ok(key) => {
                    key_files.insert(key_file.path.clone(), std::sync::Arc::new(key));
                }
                Err(error) => {
                    failed.insert(key_file.path.clone());
                    warnings.push(FileWarning::KeyFile {
                        name: name.clone(),
                        index,
                        path: key_file.path.clone(),
                        error,
                    });
                }
            }
        }
    }

    let known_hosts =
        match &config.known_hosts {
            None => None,
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => {
                    let (known_hosts, skipped) = gr_ssh_client::KnownHosts::parse(&text);
                    warnings.extend(skipped.into_iter().map(|skipped| {
                        FileWarning::KnownHostsLine {
                            path: path.clone(),
                            skipped,
                        }
                    }));
                    Some(std::sync::Arc::new(known_hosts))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    warnings.push(FileWarning::NoKnownHosts(path.clone()));
                    None
                }
                Err(error) => {
                    return Err(ReadFilesError::KnownHosts {
                        path: path.clone(),
                        error,
                    });
                }
            },
        };

    let files = Files {
        key_files,
        known_hosts,
    };
    Ok((files, warnings))
}

/// Reads and decrypts the key in `key_file`.
fn read_key_file(
    key_file: &gr_ssh_client_core::KeyFile,
) -> Result<ssh_key::PrivateKey, KeyFileError> {
    let text = std::fs::read_to_string(&key_file.path).map_err(KeyFileError::Read)?;
    let passphrase = match &key_file.passphrase_env {
        Some(name) => envfury::maybe::<String>(name.as_str().to_owned())?,
        None => None,
    };
    russh::keys::decode_secret_key(&text, passphrase.as_deref()).map_err(KeyFileError::Decode)
}

/// What a server works from under `config`, with `files` as the files it names.
pub fn params(config: &gr_config::Config, files: Files) -> gr_ssh_server::Params {
    // One chain for every rule that names it, as in the configuration.
    let chains: std::collections::BTreeMap<_, _> = config
        .credentials
        .iter()
        .map(|(name, chain)| (name, std::sync::Arc::new(server_chain(chain))))
        .collect();
    let policy = config.policy.map_credentials(|chain| {
        let shared = chains.get(&chain.name).map(std::sync::Arc::clone);
        // A rule's chain is one of the configuration's; a chain from elsewhere stands alone.
        shared.unwrap_or_else(|| std::sync::Arc::new(server_chain(chain)))
    });
    gr_ssh_server::Params {
        policy,
        key_exchange: config.key_exchange,
        pinned_host_keys: config.upstream_host_keys.clone(),
        known_hosts: files.known_hosts,
        agent: config.agent.clone(),
        key_files: files.key_files,
        upstream_timeout: config.limits.upstream_timeout,
    }
}

/// The server's credential chain for the configuration's `chain`.
fn server_chain(chain: &gr_config::credential::Chain) -> gr_ssh_server::CredentialChain {
    gr_ssh_server::CredentialChain {
        name: chain.name.to_string(),
        credentials: chain.credentials.clone(),
    }
}

/// The server's limits under `limits`.
pub fn limits(limits: &gr_config::Limits) -> gr_ssh_server::Limits {
    gr_ssh_server::Limits {
        connections: limits.connections,
        connections_per_identity: limits.connections_per_identity,
        login_timeout: limits.login_timeout,
    }
}

/// A server that runs.
#[derive(Debug)]
pub struct Started {
    /// The address it listens on: the one asked for, with the port the system picked if that
    /// was 0.
    pub addr: std::net::SocketAddr,

    /// Where the server gets its parameters. New ones apply to the connections accepted after
    /// them.
    pub params: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Params>>,

    /// The server's task. It ends once the server was told to stop and every connection has
    /// ended.
    pub task: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// The server couldn't listen on its address.
#[derive(Debug, thiserror::Error)]
#[error("listening on {listen}: {error}")]
pub struct StartError {
    /// The address it was to listen on.
    pub listen: std::net::SocketAddr,

    /// What failed.
    pub error: std::io::Error,
}

/// Starts a server on `listen` that works from `params` within `limits`, shows clients
/// `host_keys`, records each request in `audit`, and runs until `shutdown` says to stop.
pub async fn start<Log: gr_audit_log::Log>(
    params: gr_ssh_server::Params,
    limits: gr_ssh_server::Limits,
    host_keys: Vec1<ssh_key::PrivateKey>,
    listen: std::net::SocketAddr,
    audit: Log,
    shutdown: gr_ssh_server::ShutdownTokens,
) -> Result<Started, StartError> {
    let failed = |error| StartError { listen, error };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(failed)?;
    let addr = listener.local_addr().map_err(failed)?;
    tracing::info!("listening on {addr}");
    let (params, params_updates) = tokio::sync::watch::channel(std::sync::Arc::new(params));
    let task = tokio::spawn(gr_ssh_server::serve_on(
        listener,
        params_updates,
        host_keys,
        limits,
        audit,
        shutdown,
    ));
    Ok(Started { addr, params, task })
}

#[cfg(test)]
mod tests {
    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gr-ssh-server-bringup-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reads_the_files_the_configuration_names() {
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

        let config = gr_config_loader::load(&dir.join("config.toml")).unwrap();
        let (files, warnings) = super::read_files(&config).unwrap();
        assert_eq!(
            files.key_files.keys().collect::<Vec<_>>(),
            [&dir.join("key")]
        );
        let known_hosts = files.known_hosts.unwrap();
        assert_eq!(
            known_hosts.standing(
                "git.example",
                std::num::NonZeroU16::new(22).unwrap(),
                key.public_key()
            ),
            gr_ssh_client::known_hosts::KeyStanding::Known
        );
        let warnings: Vec<String> = warnings.iter().map(ToString::to_string).collect();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("upstream_credentials.a[1]: key file"));
        assert!(warnings[1].contains("line 2"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_known_hosts_is_a_warning() {
        let dir = temp_dir("known-hosts");
        std::fs::write(dir.join("config.toml"), "known_hosts = \"known_hosts\"\n").unwrap();
        let config = gr_config_loader::load(&dir.join("config.toml")).unwrap();
        let (files, warnings) = super::read_files(&config).unwrap();
        assert!(files.known_hosts.is_none());
        assert!(matches!(
            warnings[..],
            [super::FileWarning::NoKnownHosts(_)]
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
