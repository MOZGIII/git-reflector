//! What a configuration knows of upstream hosts.

/// The SSH host keys known for upstream hosts, by host, or host and port: each is there once,
/// however a file spells it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "std::collections::BTreeMap<String, Host>")]
pub struct Hosts(std::collections::HashMap<gr_repo_url::HostSelector, Vec<ssh_key::PublicKey>>);

/// What is known of one host, as it is written.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    /// The host's SSH host keys, in OpenSSH form.
    #[serde(default)]
    keys: Vec<crate::Parsed<crate::Key>>,
}

/// What is wrong with an entry of `hosts`.
#[derive(Debug, thiserror::Error)]
pub enum HostsError {
    /// The host, or its port, is invalid.
    #[error("hosts.{name:?}: {error}")]
    Host {
        /// The entry's name.
        name: String,

        /// What is wrong with it.
        error: gr_repo_url::host_selector::ParseError,
    },

    /// Two entries are for the same host and port, spelled differently.
    #[error("hosts.{name:?}: {selector} has another entry, spelled differently")]
    Duplicate {
        /// The name of the entry that comes second.
        name: String,

        /// The host, or host and port, both are for.
        selector: gr_repo_url::HostSelector,
    },
}

impl TryFrom<std::collections::BTreeMap<String, Host>> for Hosts {
    type Error = HostsError;

    fn try_from(written: std::collections::BTreeMap<String, Host>) -> Result<Self, Self::Error> {
        let mut hosts = std::collections::HashMap::new();
        for (name, host) in written {
            let selector: gr_repo_url::HostSelector = match name.parse() {
                Ok(selector) => selector,
                Err(error) => return Err(HostsError::Host { name, error }),
            };
            if hosts.contains_key(&selector) {
                return Err(HostsError::Duplicate { name, selector });
            }
            let keys = host.keys.into_iter().map(|line| line.0.0).collect();
            hosts.insert(selector, keys);
        }
        Ok(Self(hosts))
    }
}

impl std::ops::Deref for Hosts {
    type Target = std::collections::HashMap<gr_repo_url::HostSelector, Vec<ssh_key::PublicKey>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
