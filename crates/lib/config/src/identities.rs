//! The identities of a configuration.

/// The identities, each with its public keys: no key is of two of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "Written")]
pub struct Identities(std::collections::BTreeMap<gr_policy::IdentityName, Vec<ssh_key::PublicKey>>);

/// The identities as they are written: names, each with lines of keys in OpenSSH form.
type Written = std::collections::BTreeMap<
    gr_serde_parsed::Parsed<gr_policy::IdentityName>,
    Vec<gr_serde_parsed::Parsed<crate::Key>>,
>;

/// One key is listed for two identities.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the same key is listed for {first} and {second}")]
pub struct DuplicateKeyError {
    /// The identity the key was listed for first.
    pub first: gr_policy::IdentityName,

    /// The identity it is listed for again.
    pub second: gr_policy::IdentityName,
}

impl TryFrom<Written> for Identities {
    type Error = DuplicateKeyError;

    fn try_from(written: Written) -> Result<Self, Self::Error> {
        let mut owners = std::collections::HashMap::new();
        let mut identities = std::collections::BTreeMap::new();
        for (gr_serde_parsed::Parsed(identity), lines) in written {
            let keys: Vec<_> = lines.into_iter().map(|line| line.0.0).collect();
            for key in &keys {
                if let Some(first) = owners.insert(key.key_data().clone(), identity.clone()) {
                    return Err(DuplicateKeyError {
                        first,
                        second: identity,
                    });
                }
            }
            identities.insert(identity, keys);
        }
        Ok(Self(identities))
    }
}

impl std::ops::Deref for Identities {
    type Target = std::collections::BTreeMap<gr_policy::IdentityName, Vec<ssh_key::PublicKey>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
