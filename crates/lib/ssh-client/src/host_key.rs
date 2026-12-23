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

    /// The types of the keys that are known for the host `host` on `port`.
    pub fn algorithms(&self, host: &str, port: std::num::NonZeroU16) -> Vec<ssh_key::Algorithm> {
        match self {
            Self::Pinned(keys) => keys
                .iter()
                .map(ssh_key::public::KeyData::algorithm)
                .collect(),
            Self::KnownHosts(known_hosts) => known_hosts.algorithms(host, port),
            Self::NoKeys => Vec::new(),
        }
    }
}
