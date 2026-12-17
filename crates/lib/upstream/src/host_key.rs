//! Checking upstream host keys.

/// Why an upstream host key isn't trusted.
#[derive(Debug, thiserror::Error)]
pub enum HostKeyError {
    /// The host presented a certificate.
    #[error("{0} presented a host certificate; only plain host keys are supported")]
    Certificate(String),

    /// The host has pinned keys, and presented another.
    #[error("{target} presented host key {fingerprint}, which is not one pinned for it")]
    NotPinned {
        /// `host:port`.
        target: String,

        /// The key's SHA-256 fingerprint.
        fingerprint: ssh_key::Fingerprint,
    },

    /// The host has no pinned keys, and its key isn't in `known_hosts`, or there is none.
    #[error(
        "{target} presented host key {fingerprint}, which is neither pinned under [hosts] \
         nor in known_hosts"
    )]
    Unknown {
        /// `host:port`.
        target: String,

        /// The key's SHA-256 fingerprint.
        fingerprint: ssh_key::Fingerprint,
    },

    /// `known_hosts` couldn't be read, or lists another key for the host.
    #[error("{target}: checking the host key against known_hosts: {error}")]
    KnownHosts {
        /// `host:port`.
        target: String,

        /// What failed.
        error: Box<russh::keys::Error>,
    },
}

/// Why a host key was turned down, shared between the russh handler, which can't return it,
/// and the code that waits for the connection.
#[derive(Debug, Default)]
pub struct RejectionSlot(std::sync::Mutex<Option<HostKeyError>>);

impl RejectionSlot {
    /// Takes the reason out, if a host key was turned down.
    pub fn take(&self) -> Option<HostKeyError> {
        self.0.lock().ok()?.take()
    }

    /// Records why a host key was turned down.
    fn set(&self, error: HostKeyError) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(error);
        }
    }
}

/// The russh client handler: checks the host key, and records why it turned one down.
pub struct HostKeyCheck {
    /// The host to check against `known_hosts`, without IPv6 brackets.
    host: String,

    /// The port to check against `known_hosts`.
    port: u16,

    /// The keys pinned for the host, if any are.
    pinned: Option<mitsein::vec1::Vec1<ssh_key::public::KeyData>>,

    /// The `known_hosts` file, if any.
    known_hosts: Option<std::path::PathBuf>,

    /// Where to record why a key was turned down.
    rejection: std::sync::Arc<RejectionSlot>,
}

impl HostKeyCheck {
    /// A check for `target`'s host, and the slot it records rejections in.
    pub fn new(target: &crate::Target<'_>) -> (Self, std::sync::Arc<RejectionSlot>) {
        let rejection = std::sync::Arc::<RejectionSlot>::default();
        let check = Self {
            host: target.address.host.connect_name().to_owned(),
            port: target.address.port.get(),
            pinned: target.pinned_keys.map(mitsein::slice1::Slice1::to_vec1),
            known_hosts: target.known_hosts.map(std::path::Path::to_owned),
            rejection: std::sync::Arc::clone(&rejection),
        };
        (check, rejection)
    }

    /// Whether `presented` is the host's key, or why not.
    fn check(&self, presented: &russh::keys::PublicKeyOrCertificate) -> Result<(), HostKeyError> {
        let key = match presented {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(_) => {
                return Err(HostKeyError::Certificate(self.host.clone()));
            }
        };
        let target = format!("{}:{}", self.host, self.port);
        let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256);
        if let Some(pinned) = &self.pinned {
            return if pinned.contains(key.key_data()) {
                Ok(())
            } else {
                Err(HostKeyError::NotPinned {
                    target,
                    fingerprint,
                })
            };
        }
        let Some(known_hosts) = &self.known_hosts else {
            return Err(HostKeyError::Unknown {
                target,
                fingerprint,
            });
        };
        match russh::keys::check_known_hosts_path(&self.host, self.port, key, known_hosts) {
            Ok(true) => Ok(()),
            Ok(false) => Err(HostKeyError::Unknown {
                target,
                fingerprint,
            }),
            Err(error) => Err(HostKeyError::KnownHosts {
                target,
                error: Box::new(error),
            }),
        }
    }
}

impl russh::client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match self.check(key) {
            Ok(()) => Ok(true),
            Err(error) => {
                self.rejection.set(error);
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// A host key.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// Another host key.
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf";

    /// Parses an OpenSSH public key line.
    fn key(line: &str) -> ssh_key::PublicKey {
        ssh_key::PublicKey::from_openssh(line).unwrap()
    }

    /// Checks `presented` for a host at `url`, with `pinned` keys and `known_hosts`.
    fn check(
        url: &str,
        pinned: &[&str],
        known_hosts: Option<&std::path::Path>,
        presented: &str,
    ) -> Result<(), super::HostKeyError> {
        let url: git_reflector_repo::Url = url.parse().unwrap();
        let pinned: Vec<_> = pinned.iter().map(|k| key(k).key_data().clone()).collect();
        let target = crate::Target {
            address: &url.address,
            pinned_keys: mitsein::slice1::Slice1::try_from_slice(&pinned).ok(),
            known_hosts,
            agent: None,
        };
        let (check, _) = super::HostKeyCheck::new(&target);
        check.check(&russh::keys::PublicKeyOrCertificate::PublicKey {
            key: key(presented),
            hash_alg: None,
        })
    }

    /// A `known_hosts` file with `text`, in a directory of its own.
    fn known_hosts(name: &str, text: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "git-reflector-known-hosts-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_hosts");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn pinned_keys_decide() {
        assert!(check("git@github.com:a/b", &[KEY], None, KEY).is_ok());
        assert!(matches!(
            check("git@github.com:a/b", &[KEY], None, OTHER),
            Err(super::HostKeyError::NotPinned { .. })
        ));
        // A host with pinned keys ignores known_hosts, even one that lists the presented key.
        let file = known_hosts("pinned", &format!("github.com {OTHER}\n"));
        assert!(check("git@github.com:a/b", &[KEY], Some(&file), OTHER).is_err());
    }

    #[test]
    fn known_hosts_for_the_rest() {
        assert!(matches!(
            check("git@git.example:a", &[], None, KEY),
            Err(super::HostKeyError::Unknown { .. })
        ));
        let file = known_hosts(
            "rest",
            &format!("git.example {KEY}\n[git.example]:2222 {OTHER}\n"),
        );
        assert!(check("git@git.example:a", &[], Some(&file), KEY).is_ok());
        assert!(check("ssh://git@git.example:2222/a", &[], Some(&file), OTHER).is_ok());
        assert!(check("git@elsewhere.example:a", &[], Some(&file), KEY).is_err());
        // Another key for a listed host is a changed key, not an unknown one.
        assert!(matches!(
            check("git@git.example:a", &[], Some(&file), OTHER),
            Err(super::HostKeyError::KnownHosts { .. })
        ));
    }
}
