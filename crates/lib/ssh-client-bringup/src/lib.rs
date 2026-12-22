//! Bringup for the SSH client: the files a configuration names for it, read in advance.

use mitsein::prelude::*;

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
pub enum ReadFilesWarning {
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
        error: ReadKeyFileError,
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
pub enum ReadKeyFileError {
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

/// What is wrong with the lists of upstream credentials.
#[derive(Debug, thiserror::Error)]
pub enum CredentialsError {
    /// A list has no credentials.
    #[error("upstream_credentials.{0} is empty")]
    Empty(gr_config::credential::Name),

    /// An entry of a list is invalid.
    #[error("upstream_credentials.{name}[{index}]: {error}")]
    Entry {
        /// The list's name.
        name: gr_config::credential::Name,

        /// The entry's place in the list, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: CredentialError,
    },
}

/// Why a credential entry is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// Both or neither of `agent` and `key_file` are set.
    #[error("set exactly one of `agent` or `key_file`")]
    NotExactlyOneKind,

    /// `passphrase_env` is set next to `agent`.
    #[error("`passphrase_env` only goes with `key_file`")]
    PassphraseWithoutKeyFile,

    /// `agent` is neither `*` nor a fingerprint.
    #[error("`agent` must be \"*\" or a \"SHA256:...\" fingerprint, not {0:?}")]
    Fingerprint(String),
}

/// The lists of upstream credentials `config` has, by their names, each a list to log in
/// with in order, with the key files it names where `bases` say they are.
pub fn credential_lists(
    config: &gr_config::Config,
    bases: &gr_config::Bases,
) -> Result<
    std::collections::BTreeMap<gr_config::credential::Name, Vec1<gr_ssh_client_core::Credential>>,
    CredentialsError,
> {
    let mut lists = std::collections::BTreeMap::new();
    for (gr_config::Parsed(name), entries) in &config.upstream_credentials {
        let mut list = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            list.push(
                credential(entry, bases).map_err(|error| CredentialsError::Entry {
                    name: name.clone(),
                    index,
                    error,
                })?,
            );
        }
        let list = Vec1::try_from(list).map_err(|_| CredentialsError::Empty(name.clone()))?;
        lists.insert(name.clone(), list);
    }
    Ok(lists)
}

/// The credential an entry says, with a key file where `bases` say it is.
fn credential(
    entry: &gr_config::Credential,
    bases: &gr_config::Bases,
) -> Result<gr_ssh_client_core::Credential, CredentialError> {
    match (&entry.agent, &entry.key_file) {
        (Some(agent), None) => {
            if entry.passphrase_env.is_some() {
                return Err(CredentialError::PassphraseWithoutKeyFile);
            }
            let key = if agent == "*" {
                gr_ssh_client_core::AgentKeySelector::Any
            } else {
                // Only SHA-256 fingerprints: they are what `ssh-add -l` prints by default.
                let fingerprint = agent
                    .parse::<ssh_key::Fingerprint>()
                    .ok()
                    .filter(|fingerprint| fingerprint.is_sha256())
                    .ok_or_else(|| CredentialError::Fingerprint(agent.clone()))?;
                gr_ssh_client_core::AgentKeySelector::Fingerprint(fingerprint)
            };
            Ok(gr_ssh_client_core::Credential::Agent(key))
        }
        (None, Some(path)) => Ok(gr_ssh_client_core::Credential::KeyFile(key_file(
            path,
            entry.passphrase_env.as_ref(),
            bases,
        ))),
        _ => Err(CredentialError::NotExactlyOneKind),
    }
}

/// The key file at `path`, which is where `bases` say it is.
fn key_file(
    path: &gr_config::PathText,
    passphrase_env: Option<&gr_config::Parsed<gr_ssh_client_core::EnvVarName>>,
    bases: &gr_config::Bases,
) -> gr_ssh_client_core::KeyFile {
    gr_ssh_client_core::KeyFile {
        path: bases.resolve(path),
        passphrase_env: passphrase_env.map(|name| name.0.clone()),
    }
}

/// The key files `config` names, each with the list and the place in it that names it. An
/// entry that names one is taken as one that does, whatever else it says.
fn key_files<'a>(
    config: &'a gr_config::Config,
    bases: &'a gr_config::Bases,
) -> impl Iterator<
    Item = (
        &'a gr_config::credential::Name,
        usize,
        gr_ssh_client_core::KeyFile,
    ),
> {
    config
        .upstream_credentials
        .iter()
        .flat_map(move |(name, entries)| {
            let listed = entries.iter().enumerate();
            listed.filter_map(move |(index, entry)| {
                let path = entry.key_file.as_ref()?;
                let key_file = key_file(path, entry.passphrase_env.as_ref(), bases);
                Some((&name.0, index, key_file))
            })
        })
}

/// The paths of the files [`read_files`] reads for `config`, whose paths lead where `bases`
/// say: its key files, and its `known_hosts` file if it names one.
pub fn file_paths(
    config: &gr_config::Config,
    bases: &gr_config::Bases,
) -> std::collections::HashSet<std::path::PathBuf> {
    let key_files = key_files(config, bases).map(|(_, _, key_file)| key_file.path);
    let known_hosts = config.known_hosts.as_ref().map(|path| bases.resolve(path));
    key_files.chain(known_hosts).collect()
}

/// Reads the key files and the `known_hosts` file `config` names, whose paths lead where
/// `bases` say.
pub fn read_files(
    config: &gr_config::Config,
    bases: &gr_config::Bases,
) -> Result<(Files, Vec<ReadFilesWarning>), ReadFilesError> {
    let mut warnings = Vec::new();

    let mut key_files = gr_ssh_client::KeyFiles::new();
    let mut failed = std::collections::HashSet::new();
    for (name, index, key_file) in self::key_files(config, bases) {
        if key_files.contains_key(&key_file.path) || failed.contains(&key_file.path) {
            continue;
        }
        match read_key_file(&key_file) {
            Ok(key) => {
                key_files.insert(key_file.path.clone(), std::sync::Arc::new(key));
            }
            Err(error) => {
                failed.insert(key_file.path.clone());
                warnings.push(ReadFilesWarning::KeyFile {
                    name: name.clone(),
                    index,
                    path: key_file.path,
                    error,
                });
            }
        }
    }

    let known_hosts = match config.known_hosts.as_ref().map(|path| bases.resolve(path)) {
        None => None,
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(text) => {
                let (known_hosts, skipped) = gr_ssh_client::KnownHosts::parse(&text);
                warnings.extend(skipped.into_iter().map(|skipped| {
                    ReadFilesWarning::KnownHostsLine {
                        path: path.clone(),
                        skipped,
                    }
                }));
                Some(std::sync::Arc::new(known_hosts))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                warnings.push(ReadFilesWarning::NoKnownHosts(path.clone()));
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
) -> Result<ssh_key::PrivateKey, ReadKeyFileError> {
    let text = std::fs::read_to_string(&key_file.path).map_err(ReadKeyFileError::Read)?;
    let passphrase = match &key_file.passphrase_env {
        Some(name) => envfury::maybe::<String>(name.as_str().to_owned())?,
        None => None,
    };
    russh::keys::decode_secret_key(&text, passphrase.as_deref()).map_err(ReadKeyFileError::Decode)
}

#[cfg(test)]
mod tests {
    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gr-ssh-client-bringup-{}-{name}",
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
        let known_hosts = indoc::formatdoc! {"
            git.example {public}
            nonsense
        "};
        std::fs::write(dir.join("known_hosts"), known_hosts).unwrap();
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
        let (files, warnings) = super::read_files(&config.config, &config.bases).unwrap();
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
        let (files, warnings) = super::read_files(&config.config, &config.bases).unwrap();
        assert!(files.known_hosts.is_none());
        assert!(matches!(
            warnings[..],
            [super::ReadFilesWarning::NoKnownHosts(_)]
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
