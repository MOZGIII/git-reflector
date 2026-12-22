//! The check of a host's key during the SSH handshake.

use mitsein::prelude::*;

/// Why a host key was turned down, if one was; shareable between tasks.
#[derive(Debug, Default)]
pub struct RejectionSlot(std::sync::Mutex<Option<crate::host_key::Error>>);

impl RejectionSlot {
    /// Takes the reason out, if a host key was turned down.
    pub fn take(&self) -> Option<crate::host_key::Error> {
        self.0.lock().ok()?.take()
    }

    /// Records why a host key was turned down.
    fn set(&self, error: crate::host_key::Error) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(error);
        }
    }
}

/// The russh client handler: checks the host key, and records why it turned one down.
pub struct HostKeyChecker {
    /// The host to check against `known_hosts`, without IPv6 brackets.
    host: String,

    /// The port to check against `known_hosts`.
    port: std::num::NonZeroU16,

    /// What tells the host's key is the right one.
    trust: HeldTrust,

    /// Where to record why a key was turned down.
    rejection: std::sync::Arc<RejectionSlot>,
}

/// A [`crate::host_key::Trust`] the checker holds for itself.
enum HeldTrust {
    /// The key is one of these, pinned for the host.
    Pinned(Vec1<ssh_key::public::KeyData>),

    /// The key is in these `known_hosts` entries.
    KnownHosts(std::sync::Arc<crate::KnownHosts>),

    /// Nothing does: every key is refused.
    NoKeys,
}

impl HostKeyChecker {
    /// A check for `target`'s host, and the slot it records rejections in.
    pub fn new(target: &crate::Target<'_>) -> (Self, std::sync::Arc<RejectionSlot>) {
        let rejection = std::sync::Arc::<RejectionSlot>::default();
        let check = Self {
            host: target.address.host.connect_name().to_owned(),
            port: target.address.port,
            trust: match target.host_key_trust {
                crate::host_key::Trust::Pinned(keys) => HeldTrust::Pinned(keys.to_vec1()),
                crate::host_key::Trust::KnownHosts(known_hosts) => {
                    HeldTrust::KnownHosts(std::sync::Arc::clone(known_hosts))
                }
                crate::host_key::Trust::NoKeys => HeldTrust::NoKeys,
            },
            rejection: std::sync::Arc::clone(&rejection),
        };
        (check, rejection)
    }

    /// Whether `presented` is the host's key, or why not.
    fn check(
        &self,
        presented: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<(), crate::host_key::Error> {
        let key = match presented {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(_) => {
                return Err(crate::host_key::Error::Certificate(self.host.clone()));
            }
        };
        let target = format!("{}:{}", self.host, self.port);
        let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256);
        let known_hosts = match &self.trust {
            HeldTrust::Pinned(pinned) => {
                return if pinned.contains(key.key_data()) {
                    Ok(())
                } else {
                    Err(crate::host_key::Error::NotPinned {
                        target,
                        fingerprint,
                    })
                };
            }
            HeldTrust::KnownHosts(known_hosts) => known_hosts,
            HeldTrust::NoKeys => {
                return Err(crate::host_key::Error::Unknown {
                    target,
                    fingerprint,
                });
            }
        };
        match known_hosts.standing(&self.host, self.port, key) {
            crate::known_hosts::KeyStanding::Known => Ok(()),
            crate::known_hosts::KeyStanding::Unknown => Err(crate::host_key::Error::Unknown {
                target,
                fingerprint,
            }),
            crate::known_hosts::KeyStanding::Changed => Err(crate::host_key::Error::Changed {
                target,
                fingerprint,
            }),
            crate::known_hosts::KeyStanding::Revoked => Err(crate::host_key::Error::Revoked {
                target,
                fingerprint,
            }),
        }
    }
}

impl russh::client::Handler for HostKeyChecker {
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
    ) -> Result<(), crate::host_key::Error> {
        let url: gr_repo_url::Url = url.parse().unwrap();
        let pinned: Vec<_> = pinned.iter().map(|k| key(k).key_data().clone()).collect();
        let known_hosts =
            known_hosts.map(|text| std::sync::Arc::new(crate::KnownHosts::parse(text).0));
        let target = crate::Target {
            address: &url.address,
            host_key_trust: crate::host_key::Trust::choose(
                Slice1::try_from_slice(&pinned).ok(),
                known_hosts.as_ref(),
            ),
            agent: None,
            key_exchange: gr_ssh_core::KeyExchangePolicy::default(),
            timeout: gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap(),
        };
        let (check, _) = super::HostKeyChecker::new(&target);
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
            Err(crate::host_key::Error::NotPinned { .. })
        ));
        // A host with pinned keys ignores known_hosts, even one that lists the presented key.
        let file = format!("github.com {OTHER}\n");
        assert!(check("git@github.com:a/b", &[KEY], Some(&file), OTHER).is_err());
    }

    #[test]
    fn known_hosts_for_the_rest() {
        assert!(matches!(
            check("git@git.example:a", &[], None, KEY),
            Err(crate::host_key::Error::Unknown { .. })
        ));
        let file = indoc::formatdoc! {"
            git.example {KEY}
            [git.example]:2222 {OTHER}
        "};
        assert!(check("git@git.example:a", &[], Some(&file), KEY).is_ok());
        assert!(check("ssh://git@git.example:2222/a", &[], Some(&file), OTHER).is_ok());
        assert!(check("git@elsewhere.example:a", &[], Some(&file), KEY).is_err());
        // Another key for a listed host is a changed key, not an unknown one.
        assert!(matches!(
            check("git@git.example:a", &[], Some(&file), OTHER),
            Err(crate::host_key::Error::Changed { .. })
        ));
    }
}
