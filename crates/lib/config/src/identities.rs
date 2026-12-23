//! The identities of a configuration, and where a file says their keys are.

use mitsein::prelude::*;

/// The identities, each with its public keys: no key is of two of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identities(std::collections::BTreeMap<gr_policy::IdentityName, Vec<ssh_key::PublicKey>>);

/// A key as a file lists it for an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The key.
    pub key: ssh_key::PublicKey,

    /// The file that lists it: the configuration file, a file of identities or a file of
    /// keys, by its whole path.
    pub file: std::path::PathBuf,
}

/// One key is listed for two identities.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the key {fingerprint} is listed for {first} in {} and for {second} in {}",
    first_file.display(),
    second_file.display()
)]
pub struct DuplicateKeyError {
    /// The key's SHA-256 fingerprint.
    pub fingerprint: ssh_key::Fingerprint,

    /// The identity the key was listed for first.
    pub first: gr_policy::IdentityName,

    /// The file that lists it for that one.
    pub first_file: std::path::PathBuf,

    /// The identity it is listed for again.
    pub second: gr_policy::IdentityName,

    /// The file that lists it for this one.
    pub second_file: std::path::PathBuf,
}

impl Identities {
    /// The identities `listed` names, each with the keys listed for it, in the order they are
    /// listed. An identity that is named more than once has the keys of every time, and a key
    /// that is listed for it more than once is its key once.
    pub fn new(
        listed: impl IntoIterator<Item = (gr_policy::IdentityName, Vec<Listed>)>,
    ) -> Result<Self, Box<DuplicateKeyError>> {
        let mut owners = std::collections::HashMap::new();
        let mut identities = std::collections::BTreeMap::<_, Vec<_>>::new();
        for (identity, keys) in listed {
            let of_identity = identities.entry(identity.clone()).or_default();
            for Listed { key, file } in keys {
                match owners.entry(key.key_data().clone()) {
                    std::collections::hash_map::Entry::Vacant(owner) => {
                        owner.insert((identity.clone(), file));
                        of_identity.push(key);
                    }
                    std::collections::hash_map::Entry::Occupied(owner) => {
                        let (first, first_file) = owner.get();
                        if *first != identity {
                            return Err(Box::new(DuplicateKeyError {
                                fingerprint: key.fingerprint(ssh_key::HashAlg::Sha256),
                                first: first.clone(),
                                first_file: first_file.clone(),
                                second: identity,
                                second_file: file,
                            }));
                        }
                    }
                }
            }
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

/// The identities as a file says them: for each, where its keys are, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(from = "SourcesRead")]
pub struct Sources(pub std::collections::BTreeMap<gr_policy::IdentityName, Vec<Source>>);

/// The identities as they are read: names, each with a list.
type SourcesRead =
    std::collections::BTreeMap<gr_serde_parsed::Parsed<gr_policy::IdentityName>, Vec<Source>>;

impl From<SourcesRead> for Sources {
    fn from(read: SourcesRead) -> Self {
        Self(read.into_iter().map(|(name, of)| (name.0, of)).collect())
    }
}

/// Where keys of an identity are: a key that is written out, or files of keys.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(from = "SourceForms")]
pub enum Source {
    /// This key.
    Key(ssh_key::PublicKey),

    /// The keys these files hold, in the files' order. A file is named relative to the file
    /// that names it.
    KeysFrom(Vec1<crate::PathText>),
}

/// The forms an entry of an identity's list is written in: text, which is a key in OpenSSH
/// form, or a table that names files of keys.
type SourceForms = gr_serde_shaped::Shaped<
    gr_serde_shaped::No,
    gr_serde_parsed::Parsed<crate::Key>,
    gr_serde_shaped::No,
    KeysFrom,
>;

/// An entry that names files of keys.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysFrom {
    /// The files, of which one is written as itself.
    keys_from: gr_serde_one_or_many::OneOrMany<crate::PathText>,
}

impl From<SourceForms> for Source {
    fn from(read: SourceForms) -> Self {
        match read {
            gr_serde_shaped::Shaped::Text(key) => Self::Key(key.0.0),
            gr_serde_shaped::Shaped::Table(named) => Self::KeysFrom(named.keys_from.0),
            gr_serde_shaped::Shaped::Flag(never) | gr_serde_shaped::Shaped::List(never) => {
                match never {}
            }
        }
    }
}

/// A file of identities, which a configuration names in `identities_from`: it holds
/// identities, its own and files of more, and nothing else.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// Files of more identities.
    #[serde(default, deserialize_with = "files")]
    pub identities_from: Vec<crate::PathText>,

    /// The identities of this file.
    #[serde(default)]
    pub identities: Sources,
}

/// Reads `identities_from`: a file, or a list of files.
pub fn files<'de, Deserializer: serde::Deserializer<'de>>(
    deserializer: Deserializer,
) -> Result<Vec<crate::PathText>, Deserializer::Error> {
    type Read = gr_serde_shaped::Shaped<
        gr_serde_shaped::No,
        crate::PathText,
        Vec<crate::PathText>,
        gr_serde_shaped::No,
    >;
    Ok(
        match <Read as serde::Deserialize>::deserialize(deserializer)? {
            gr_serde_shaped::Shaped::Text(one) => vec![one],
            gr_serde_shaped::Shaped::List(many) => many,
            gr_serde_shaped::Shaped::Flag(never) | gr_serde_shaped::Shaped::Table(never) => {
                match never {}
            }
        },
    )
}

/// The keys a file of keys holds that is in one of the configuration's formats: a list of
/// keys in OpenSSH form, or a table with such a list as its `keys`, which is how a format
/// with no list of its own at the top says one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(from = "KeyListForms")]
pub struct KeyList(pub Vec<ssh_key::PublicKey>);

/// The forms a file of keys is written in.
type KeyListForms = gr_serde_shaped::Shaped<
    gr_serde_shaped::No,
    gr_serde_shaped::No,
    Vec<gr_serde_parsed::Parsed<crate::Key>>,
    KeysTable,
>;

/// A file of keys that is a table.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysTable {
    /// The keys.
    keys: Vec<gr_serde_parsed::Parsed<crate::Key>>,
}

impl From<KeyListForms> for KeyList {
    fn from(read: KeyListForms) -> Self {
        let keys = match read {
            gr_serde_shaped::Shaped::List(keys) => keys,
            gr_serde_shaped::Shaped::Table(table) => table.keys,
            gr_serde_shaped::Shaped::Flag(never) | gr_serde_shaped::Shaped::Text(never) => {
                match never {}
            }
        };
        Self(keys.into_iter().map(|key| key.0.0).collect())
    }
}

/// A line of a file of keys isn't a key.
#[derive(Debug, thiserror::Error)]
#[error(
    "line {line}: {error}; a line is a key in OpenSSH form, its type, the key and a comment if \
     any, with no options before them"
)]
pub struct KeyLineError {
    /// The line's number, counted from 1.
    pub line: std::num::NonZeroUsize,

    /// Why it is no key.
    pub error: crate::KeyError,
}

/// The keys `text` holds, the text of a file as `authorized_keys` is one: a key to a line, in
/// OpenSSH form, with empty lines and those that start with `#` left out. A line with options
/// before its key is refused, as nothing here would go by them.
pub fn authorized_keys(text: &str) -> Result<Vec<ssh_key::PublicKey>, KeyLineError> {
    let numbers = std::iter::successors(Some(std::num::NonZeroUsize::MIN), |line| {
        line.checked_add(1)
    });
    let mut keys = Vec::new();
    for (line, text) in numbers.zip(text.lines()) {
        let text = text.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        match text.parse::<crate::Key>() {
            Ok(key) => keys.push(key.0),
            Err(error) => return Err(KeyLineError { line, error }),
        }
    }
    Ok(keys)
}
