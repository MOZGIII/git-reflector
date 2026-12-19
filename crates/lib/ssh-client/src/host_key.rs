//! Checking host keys.

use mitsein::prelude::*;

/// Why a host key isn't trusted.
#[derive(Debug, thiserror::Error)]
pub enum Error {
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

    /// `known_hosts` lists another key of the same type for the host.
    #[error(
        "{target} presented host key {fingerprint}, but known_hosts lists another key of that \
         type for it: the host key has changed"
    )]
    Changed {
        /// `host:port`.
        target: String,

        /// The key's SHA-256 fingerprint.
        fingerprint: ssh_key::Fingerprint,
    },

    /// `known_hosts` marks the key `@revoked`.
    #[error("{target} presented host key {fingerprint}, which known_hosts marks revoked")]
    Revoked {
        /// `host:port`.
        target: String,

        /// The key's SHA-256 fingerprint.
        fingerprint: ssh_key::Fingerprint,
    },
}

/// What tells a host's key is the right one.
#[derive(Debug, Clone, Copy)]
pub enum Trust<'a> {
    /// The key is one of these, pinned for the host.
    Pinned(&'a Slice1<ssh_key::public::KeyData>),

    /// The key is in these `known_hosts` entries.
    KnownHosts(&'a std::sync::Arc<crate::KnownHosts>),

    /// Nothing does: every key is refused.
    NoKeys,
}

impl<'a> Trust<'a> {
    /// The host's `pinned` keys if it has any, which `known_hosts` doesn't add to, or else the
    /// `known_hosts` entries if there are any.
    pub fn choose(
        pinned: Option<&'a Slice1<ssh_key::public::KeyData>>,
        known_hosts: Option<&'a std::sync::Arc<crate::KnownHosts>>,
    ) -> Self {
        match (pinned, known_hosts) {
            (Some(keys), _) => Self::Pinned(keys),
            (None, Some(known_hosts)) => Self::KnownHosts(known_hosts),
            (None, None) => Self::NoKeys,
        }
    }
}

/// Why a host key was turned down, if one was; shareable between tasks.
#[derive(Debug, Default)]
pub(crate) struct RejectionSlot(std::sync::Mutex<Option<Error>>);

impl RejectionSlot {
    /// Takes the reason out, if a host key was turned down.
    pub(crate) fn take(&self) -> Option<Error> {
        self.0.lock().ok()?.take()
    }

    /// Records why a host key was turned down.
    fn set(&self, error: Error) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(error);
        }
    }
}

/// The russh client handler: checks the host key, and records why it turned one down.
pub(crate) struct Checker {
    /// The host to check against `known_hosts`, without IPv6 brackets.
    host: String,

    /// The port to check against `known_hosts`.
    port: std::num::NonZeroU16,

    /// What tells the host's key is the right one.
    trust: HeldTrust,

    /// Where to record why a key was turned down.
    rejection: std::sync::Arc<RejectionSlot>,
}

/// A [`Trust`] the checker holds for itself.
enum HeldTrust {
    /// The key is one of these, pinned for the host.
    Pinned(Vec1<ssh_key::public::KeyData>),

    /// The key is in these `known_hosts` entries.
    KnownHosts(std::sync::Arc<crate::KnownHosts>),

    /// Nothing does: every key is refused.
    NoKeys,
}

impl Checker {
    /// A check for `target`'s host, and the slot it records rejections in.
    pub(crate) fn new(target: &crate::Target<'_>) -> (Self, std::sync::Arc<RejectionSlot>) {
        let rejection = std::sync::Arc::<RejectionSlot>::default();
        let check = Self {
            host: target.address.host.connect_name().to_owned(),
            port: target.address.port,
            trust: match target.host_key_trust {
                Trust::Pinned(keys) => HeldTrust::Pinned(keys.to_vec1()),
                Trust::KnownHosts(known_hosts) => {
                    HeldTrust::KnownHosts(std::sync::Arc::clone(known_hosts))
                }
                Trust::NoKeys => HeldTrust::NoKeys,
            },
            rejection: std::sync::Arc::clone(&rejection),
        };
        (check, rejection)
    }

    /// Whether `presented` is the host's key, or why not.
    fn check(&self, presented: &russh::keys::PublicKeyOrCertificate) -> Result<(), Error> {
        let key = match presented {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(_) => {
                return Err(Error::Certificate(self.host.clone()));
            }
        };
        let target = format!("{}:{}", self.host, self.port);
        let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256);
        let known_hosts = match &self.trust {
            HeldTrust::Pinned(pinned) => {
                return if pinned.contains(key.key_data()) {
                    Ok(())
                } else {
                    Err(Error::NotPinned {
                        target,
                        fingerprint,
                    })
                };
            }
            HeldTrust::KnownHosts(known_hosts) => known_hosts,
            HeldTrust::NoKeys => {
                return Err(Error::Unknown {
                    target,
                    fingerprint,
                });
            }
        };
        match known_hosts.standing(&self.host, self.port, key) {
            crate::known_hosts::KeyStanding::Known => Ok(()),
            crate::known_hosts::KeyStanding::Unknown => Err(Error::Unknown {
                target,
                fingerprint,
            }),
            crate::known_hosts::KeyStanding::Changed => Err(Error::Changed {
                target,
                fingerprint,
            }),
            crate::known_hosts::KeyStanding::Revoked => Err(Error::Revoked {
                target,
                fingerprint,
            }),
        }
    }
}

impl russh::client::Handler for Checker {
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
    use mitsein::prelude::*;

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
        known_hosts: Option<&str>,
        presented: &str,
    ) -> Result<(), super::Error> {
        let url: gr_repo_url::Url = url.parse().unwrap();
        let pinned: Vec<_> = pinned.iter().map(|k| key(k).key_data().clone()).collect();
        let known_hosts =
            known_hosts.map(|text| std::sync::Arc::new(crate::KnownHosts::parse(text).0));
        let target = crate::Target {
            address: &url.address,
            host_key_trust: super::Trust::choose(
                Slice1::try_from_slice(&pinned).ok(),
                known_hosts.as_ref(),
            ),
            agent: None,
            key_exchange: gr_config::KeyExchangePolicy::default(),
            timeout: gr_config::Limits::DEFAULT.upstream_timeout,
        };
        let (check, _) = super::Checker::new(&target);
        check.check(&russh::keys::PublicKeyOrCertificate::PublicKey {
            key: key(presented),
            hash_alg: None,
        })
    }

    #[test]
    fn pinned_keys_decide() {
        assert!(check("git@github.com:a/b", &[KEY], None, KEY).is_ok());
        assert!(matches!(
            check("git@github.com:a/b", &[KEY], None, OTHER),
            Err(super::Error::NotPinned { .. })
        ));
        // A host with pinned keys ignores known_hosts, even one that lists the presented key.
        let file = format!("github.com {OTHER}\n");
        assert!(check("git@github.com:a/b", &[KEY], Some(&file), OTHER).is_err());
    }

    #[test]
    fn known_hosts_for_the_rest() {
        assert!(matches!(
            check("git@git.example:a", &[], None, KEY),
            Err(super::Error::Unknown { .. })
        ));
        let file = format!("git.example {KEY}\n[git.example]:2222 {OTHER}\n");
        assert!(check("git@git.example:a", &[], Some(&file), KEY).is_ok());
        assert!(check("ssh://git@git.example:2222/a", &[], Some(&file), OTHER).is_ok());
        assert!(check("git@elsewhere.example:a", &[], Some(&file), KEY).is_err());
        // Another key for a listed host is a changed key, not an unknown one.
        assert!(matches!(
            check("git@git.example:a", &[], Some(&file), OTHER),
            Err(super::Error::Changed { .. })
        ));
    }
}
