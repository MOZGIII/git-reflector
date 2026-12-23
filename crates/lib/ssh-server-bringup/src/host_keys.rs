//! The server's host keys: read from their files, or generated there if missing.

use mitsein::prelude::*;

/// Why a host key couldn't be loaded or generated.
#[derive(Debug, thiserror::Error)]
pub enum LoadOrCreateError {
    /// The key couldn't be read, generated or encoded.
    #[error("host key {}: {error}", path.display())]
    Key {
        /// The key file.
        path: std::path::PathBuf,

        /// What failed.
        error: ssh_key::Error,
    },

    /// A missing key's file name doesn't say what type of key to generate.
    #[error(
        "host key {} doesn't exist, and its name doesn't say what type of key to generate: \
         put mldsa44, mldsa87, ed25519, ecdsa or rsa in it, as in ssh_host_ed25519_key; for \
         ecdsa the curve can follow, as in ssh_host_ecdsa-p521_key",
        path.display()
    )]
    UnknownType {
        /// The key file.
        path: std::path::PathBuf,
    },

    /// A new key's file couldn't be written.
    #[error("{}: {error}", path.display())]
    Write {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// Where the host keys `config` names are, with paths leading where `bases` say.
pub fn paths(config: &gr_config::Config, bases: &gr_config::Bases) -> Vec1<std::path::PathBuf> {
    let (first, later) = config.host_keys.split_first();
    let resolved = |path| bases.resolve(path);
    Vec1::from_head_and_tail(resolved(first), later.iter().map(resolved))
}

/// Loads the host keys at `paths`, generating any that are missing.
pub fn load_or_create(
    paths: &Slice1<std::path::PathBuf>,
) -> Result<Vec1<ssh_key::PrivateKey>, LoadOrCreateError> {
    let (first, rest) = paths.split_first();
    let mut keys = Vec1::from_one(load_or_create_one(first)?);
    for path in rest {
        keys.push(load_or_create_one(path)?);
    }
    Ok(keys)
}

/// The type of key a host key file's name says, as OpenSSH names them: `ssh_host_ed25519_key`,
/// `ssh_host_ecdsa_key`, `ssh_host_rsa_key`, and for ML-DSA `ssh_host_mldsa44-ed25519_key` and
/// `ssh_host_mldsa87-p384_key`. An ECDSA key is over P-384 unless the name has its curve too,
/// `p256`, `p384` or `p521`, as in `ssh_host_ecdsa-p521_key`.
fn algorithm(path: &std::path::Path) -> Option<ssh_key::Algorithm> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    // The ML-DSA composites first: their names hold the classical half's name too.
    if name.contains("mldsa44") {
        Some(ssh_key::Algorithm::MlDsa44Ed25519)
    } else if name.contains("mldsa87") {
        Some(ssh_key::Algorithm::MlDsa87P384)
    } else if name.contains("ed25519") {
        Some(ssh_key::Algorithm::Ed25519)
    } else if name.contains("ecdsa") {
        // P-384 where the name says no curve: of the three it is the smallest that the CNSA
        // suites have.
        let curve = if name.contains("p256") {
            ssh_key::EcdsaCurve::NistP256
        } else if name.contains("p521") {
            ssh_key::EcdsaCurve::NistP521
        } else {
            ssh_key::EcdsaCurve::NistP384
        };
        Some(ssh_key::Algorithm::Ecdsa { curve })
    } else if name.contains("rsa") {
        Some(ssh_key::Algorithm::Rsa { hash: None })
    } else {
        None
    }
}

/// Loads the host key at `path`, or generates one there, of the type its name says, if there is
/// none.
fn load_or_create_one(path: &std::path::Path) -> Result<ssh_key::PrivateKey, LoadOrCreateError> {
    let key_error = |error| LoadOrCreateError::Key {
        path: path.to_owned(),
        error,
    };
    if path.exists() {
        return ssh_key::PrivateKey::read_openssh_file(path).map_err(key_error);
    }
    let algorithm = algorithm(path).ok_or_else(|| LoadOrCreateError::UnknownType {
        path: path.to_owned(),
    })?;
    let key = ssh_key::PrivateKey::random(&mut rand::rng(), algorithm).map_err(key_error)?;
    let io = |path: &std::path::Path| {
        let path = path.to_owned();
        move |error| LoadOrCreateError::Write { path, error }
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io(dir))?;
    }
    let private = key.to_openssh(ssh_key::LineEnding::LF).map_err(key_error)?;
    gr_atomic_file::create_new(path, private.as_bytes(), gr_atomic_file::Readers::OwnerOnly)
        .map_err(io(path))?;
    let public = key.public_key().to_openssh().map_err(key_error)?;
    // The key's own name with `.pub` after it, as OpenSSH names it, so no two keys share one.
    let mut public_path = path.as_os_str().to_owned();
    public_path.push(".pub");
    let public_path = std::path::PathBuf::from(public_path);
    std::fs::write(&public_path, format!("{public}\n")).map_err(io(&public_path))?;
    tracing::info!("generated host key {}", path.display());
    Ok(key)
}

#[cfg(test)]
mod tests {
    #[test]
    fn key_types_from_names() {
        let algorithm = |name: &str| super::algorithm(std::path::Path::new(name));
        assert_eq!(
            algorithm("/etc/ssh_host_ed25519_key"),
            Some(ssh_key::Algorithm::Ed25519)
        );
        let ecdsa = |curve| Some(ssh_key::Algorithm::Ecdsa { curve });
        // An ECDSA key is over P-384, or over the curve its name has.
        assert_eq!(
            algorithm("keys/ssh_host_ECDSA_key"),
            ecdsa(ssh_key::EcdsaCurve::NistP384)
        );
        assert_eq!(
            algorithm("ssh_host_ecdsa-p256_key"),
            ecdsa(ssh_key::EcdsaCurve::NistP256)
        );
        assert_eq!(
            algorithm("ssh_host_ecdsa-nistp384_key"),
            ecdsa(ssh_key::EcdsaCurve::NistP384)
        );
        assert_eq!(
            algorithm("host_ecdsa_p521"),
            ecdsa(ssh_key::EcdsaCurve::NistP521)
        );
        assert_eq!(
            algorithm("host_rsa_key"),
            Some(ssh_key::Algorithm::Rsa { hash: None })
        );
        assert_eq!(
            algorithm("ssh_host_mldsa44-ed25519_key"),
            Some(ssh_key::Algorithm::MlDsa44Ed25519)
        );
        assert_eq!(
            algorithm("ssh_host_mldsa87_key"),
            Some(ssh_key::Algorithm::MlDsa87P384)
        );
        assert_eq!(
            algorithm("host_mldsa87-p384_key"),
            Some(ssh_key::Algorithm::MlDsa87P384)
        );
        assert_eq!(algorithm("rsa/host_key"), None, "only the file name counts");
        assert_eq!(algorithm("host_key"), None);
    }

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
    fn each_host_key_gets_its_own_public_key_file() {
        let dir = temp_dir("pub");
        let a = super::load_or_create_one(&dir.join("host.ed25519")).unwrap();
        let b = super::load_or_create_one(&dir.join("host.ecdsa")).unwrap();
        let public = |name: &str| {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            ssh_key::PublicKey::from_openssh(text.trim()).unwrap()
        };
        assert_eq!(
            public("host.ed25519.pub").key_data(),
            a.public_key().key_data()
        );
        assert_eq!(
            public("host.ecdsa.pub").key_data(),
            b.public_key().key_data()
        );
        // An ECDSA key whose name says no curve is made over P-384.
        assert_eq!(
            b.algorithm(),
            ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP384
            }
        );
        // A key that is there is read, never replaced.
        let again = super::load_or_create_one(&dir.join("host.ed25519")).unwrap();
        assert_eq!(again.public_key().key_data(), a.public_key().key_data());
        assert!(
            gr_atomic_file::create_new(
                &dir.join("host.ed25519"),
                b"other",
                gr_atomic_file::Readers::OwnerOnly
            )
            .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
