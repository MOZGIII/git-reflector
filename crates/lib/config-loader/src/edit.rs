//! Editing the files of a configuration: a file is edited as text, keeping its comments and
//! layout, and what the edit would make of the configuration is read before it is written.

pub mod repositories;

/// Why a key couldn't be added to a configuration's text.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// YAML has no editor here that keeps comments.
    #[error("YAML configurations can't be edited without losing their comments")]
    Yaml,

    /// The TOML text can't be edited as it is.
    #[error(transparent)]
    Toml(#[from] TomlError),

    /// The JSONC text can't be edited as it is.
    #[error(transparent)]
    Jsonc(#[from] JsoncError),
}

/// Why a key couldn't be added to a TOML configuration's text.
#[derive(Debug, thiserror::Error)]
pub enum TomlError {
    /// The text isn't valid TOML.
    #[error(transparent)]
    Parse(Box<toml_edit::TomlError>),

    /// The text is valid, but `identities` or the identity's entry isn't of the right type.
    #[error("{0} isn't of the right type to add a key to")]
    Shape(String),
}

/// Why a key couldn't be added to a JSONC configuration's text.
#[derive(Debug, thiserror::Error)]
pub enum JsoncError {
    /// The text isn't valid JSONC.
    #[error(transparent)]
    Parse(Box<jsonc_parser::errors::ParseError>),

    /// The text is valid, but `identities` or the identity's entry isn't of the right type.
    #[error("{0} isn't of the right type to add a key to")]
    Shape(String),
}

/// Adds the public key line `key` to `identity` under `identities` in `text`, creating either
/// if missing. Comments and layout elsewhere stay as they are.
pub fn add_identity_key(
    format: crate::Format,
    text: &str,
    identity: &gr_policy::IdentityName,
    key: &str,
) -> Result<String, Error> {
    match format {
        crate::Format::Toml => Ok(add_toml(text, identity.as_str(), key)?),
        crate::Format::Jsonc => Ok(add_jsonc(text, identity.as_str(), key)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// [`add_identity_key`] for TOML.
fn add_toml(text: &str, identity: &str, key: &str) -> Result<String, TomlError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| TomlError::Parse(Box::new(error)))?;
    let identities = document
        .entry("identities")
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .ok_or_else(|| TomlError::Shape("identities".to_owned()))?;
    let keys = identities
        .entry(identity)
        .or_insert(toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or_else(|| TomlError::Shape(format!("identities.{identity}")))?;
    keys.push(key);
    Ok(document.to_string())
}

/// [`add_identity_key`] for JSONC.
fn add_jsonc(text: &str, identity: &str, key: &str) -> Result<String, JsoncError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| JsoncError::Parse(Box::new(error)))?;
    let config = root
        .object_value_or_create()
        .ok_or_else(|| JsoncError::Shape("the top level".to_owned()))?;
    let identities = config
        .object_value_or_create("identities")
        .ok_or_else(|| JsoncError::Shape("identities".to_owned()))?;
    let keys = identities
        .array_value_or_create(identity)
        .ok_or_else(|| JsoncError::Shape(format!("identities.{identity}")))?;
    keys.append(jsonc_parser::cst::CstInputValue::String(key.to_owned()));
    Ok(root.to_string())
}

/// What taking an identity, or a key of one, out of a text came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Removed {
    /// It is out: the text without it.
    Done(String),

    /// The text lists no such identity.
    NoIdentity,

    /// The text lists the identity, and no such key for it.
    NoKey,
}

/// Puts `keys`, key lines, in the place of what `text` lists for `identity` under
/// `identities`, creating either if missing.
fn set_identity_text(
    format: crate::Format,
    text: &str,
    identity: &str,
    keys: &[String],
) -> Result<String, Error> {
    match format {
        crate::Format::Toml => {
            let mut document: toml_edit::DocumentMut = text
                .parse()
                .map_err(|error| TomlError::Parse(Box::new(error)))?;
            let identities = document
                .entry("identities")
                .or_insert_with(toml_edit::table)
                .as_table_like_mut()
                .ok_or_else(|| TomlError::Shape("identities".to_owned()))?;
            let listed: toml_edit::Array = keys.iter().collect();
            let mut listed = toml_edit::Value::Array(listed);
            match identities.get_mut(identity) {
                // The entry stays where it is, with the comments before and after it.
                Some(entry) => {
                    if let Some(old) = entry.as_value() {
                        *listed.decor_mut() = old.decor().clone();
                    }
                    *entry = toml_edit::Item::Value(listed);
                }
                None => {
                    identities.insert(identity, toml_edit::Item::Value(listed));
                }
            }
            Ok(document.to_string())
        }
        crate::Format::Jsonc => {
            let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
                .map_err(|error| JsoncError::Parse(Box::new(error)))?;
            let config = root
                .object_value_or_create()
                .ok_or_else(|| JsoncError::Shape("the top level".to_owned()))?;
            let identities = config
                .object_value_or_create("identities")
                .ok_or_else(|| JsoncError::Shape("identities".to_owned()))?;
            let listed = keys
                .iter()
                .map(|key| jsonc_parser::cst::CstInputValue::String(key.clone()));
            let listed = jsonc_parser::cst::CstInputValue::Array(listed.collect());
            match identities.get(identity) {
                Some(entry) => entry.set_value(listed),
                None => {
                    identities.append(identity, listed);
                }
            }
            Ok(root.to_string())
        }
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// Takes `identity` out of what `text` lists under `identities`, or, with `key`, the keys
/// of it that are written out there and whose lines `key` takes.
fn remove_identity_text(
    format: crate::Format,
    text: &str,
    identity: &str,
    key: Option<&dyn Fn(&str) -> bool>,
) -> Result<Removed, Error> {
    match format {
        crate::Format::Toml => {
            let mut document: toml_edit::DocumentMut = text
                .parse()
                .map_err(|error| TomlError::Parse(Box::new(error)))?;
            let Some(identities) = document.get_mut("identities") else {
                return Ok(Removed::NoIdentity);
            };
            let identities = identities
                .as_table_like_mut()
                .ok_or_else(|| TomlError::Shape("identities".to_owned()))?;
            let Some(key) = key else {
                return Ok(match identities.remove(identity) {
                    Some(_) => Removed::Done(document.to_string()),
                    None => Removed::NoIdentity,
                });
            };
            let Some(listed) = identities.get_mut(identity) else {
                return Ok(Removed::NoIdentity);
            };
            let listed = listed
                .as_array_mut()
                .ok_or_else(|| TomlError::Shape(format!("identities.{identity}")))?;
            let before = listed.len();
            listed.retain(|entry| !entry.as_str().is_some_and(key));
            if listed.len() == before {
                return Ok(Removed::NoKey);
            }
            Ok(Removed::Done(document.to_string()))
        }
        crate::Format::Jsonc => {
            let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
                .map_err(|error| JsoncError::Parse(Box::new(error)))?;
            let config = root
                .object_value()
                .ok_or_else(|| JsoncError::Shape("the top level".to_owned()))?;
            let Some(identities) = config.get("identities") else {
                return Ok(Removed::NoIdentity);
            };
            let identities = identities
                .object_value()
                .ok_or_else(|| JsoncError::Shape("identities".to_owned()))?;
            let Some(entry) = identities.get(identity) else {
                return Ok(Removed::NoIdentity);
            };
            let Some(key) = key else {
                entry.remove();
                return Ok(Removed::Done(root.to_string()));
            };
            let listed = entry
                .array_value()
                .ok_or_else(|| JsoncError::Shape(format!("identities.{identity}")))?;
            let mut any = false;
            for element in listed.elements() {
                let line = element
                    .as_string_lit()
                    .and_then(|line| line.decoded_value().ok());
                if line.is_some_and(|line| key(&line)) {
                    element.remove();
                    any = true;
                }
            }
            if !any {
                return Ok(Removed::NoKey);
            }
            Ok(Removed::Done(root.to_string()))
        }
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// A file of a configuration that is being edited: locked, so that no other edit comes
/// between, with what it holds and the configuration as it is.
#[derive(Debug)]
pub struct Editing {
    /// The configuration file.
    config_path: std::path::PathBuf,

    /// The file being edited, by the path that tells it from others: the one a link leads
    /// to is the one edited, so the link stays a link.
    file: std::path::PathBuf,

    /// The lock on the file, held until the edit is in place or given up.
    lock: std::fs::File,

    /// The format the file's extension names.
    format: crate::Format,

    /// What the file holds.
    text: String,

    /// The configuration as it is.
    before: crate::Loaded,
}

/// Why a file of a configuration can't be edited.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The file couldn't be found, locked or read.
    #[error("{}: {error}", path.display())]
    Io {
        /// The file that was to be edited.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The file's extension names no format.
    #[error(
        "{}: unknown format; a file that is edited is named *.json, *.jsonc, *.toml, *.yaml or \
         *.yml",
        path.display()
    )]
    UnknownFormat {
        /// The file that was to be edited.
        path: std::path::PathBuf,
    },

    /// The configuration is invalid as it is.
    #[error(transparent)]
    Config(crate::LoadError),

    /// The file is none of the configuration's.
    #[error(
        "{} is neither {} nor a file it includes",
        file.display(),
        config_path.display()
    )]
    NotOfConfig {
        /// The file that was to be edited.
        file: std::path::PathBuf,

        /// The configuration file.
        config_path: std::path::PathBuf,
    },
}

/// The edited file couldn't be put in place.
#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", path.display())]
pub struct CommitError {
    /// The file that was edited.
    pub path: std::path::PathBuf,

    /// What failed.
    pub error: std::io::Error,
}

impl Editing {
    /// Starts an edit of `file`, a file of the configuration at `config_path`, or of the
    /// configuration file itself if none is named.
    pub fn open(
        config_path: &std::path::Path,
        file: Option<&std::path::Path>,
    ) -> Result<Self, OpenError> {
        let named = file.unwrap_or(config_path);
        let io = |error| OpenError::Io {
            path: named.to_owned(),
            error,
        };
        let file = dunce::canonicalize(named).map_err(io)?;
        let format = crate::Format::from_path(named).ok_or_else(|| OpenError::UnknownFormat {
            path: named.to_owned(),
        })?;
        let lock = gr_atomic_file::lock(&file).map_err(io)?;
        // Read through the lock itself: on Windows a locked file can't be read any other way.
        let mut text = String::new();
        std::io::Read::read_to_string(&mut &lock, &mut text).map_err(io)?;
        let before = crate::load_with(config_path, &file, &text).map_err(OpenError::Config)?;
        let included = || {
            before
                .included_files
                .iter()
                .map(|path| crate::identity(path))
        };
        if crate::identity(config_path) != file && !included().any(|included| included == file) {
            return Err(OpenError::NotOfConfig {
                file: named.to_owned(),
                config_path: config_path.to_owned(),
            });
        }
        Ok(Self {
            config_path: config_path.to_owned(),
            file,
            lock,
            format,
            text,
            before,
        })
    }

    /// The file being edited, by the path that tells it from others.
    pub fn file(&self) -> &std::path::Path {
        &self.file
    }

    /// The format the file is in.
    pub fn format(&self) -> crate::Format {
        self.format
    }

    /// What the file holds.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The configuration as it is.
    pub fn before(&self) -> &crate::Loaded {
        &self.before
    }

    /// The configuration as it would be with `text` as what the file holds.
    pub fn propose(&self, text: &str) -> Result<crate::Loaded, crate::LoadError> {
        crate::load_with(&self.config_path, &self.file, text)
    }

    /// Puts `text` in place as what the file holds, in one step, and ends the edit.
    pub fn commit(self, text: &str) -> Result<(), CommitError> {
        let replaced = gr_atomic_file::replace(&self.file, text.as_bytes());
        drop(self.lock);
        replaced.map_err(|error| CommitError {
            path: self.file,
            error,
        })
    }
}

/// What adding a key to an identity came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAddition {
    /// The key is added.
    Added,

    /// The identity had the key already.
    AlreadyThere,
}

/// Why keys couldn't be added to an identity.
#[derive(Debug, thiserror::Error)]
pub enum AddKeysError {
    /// A key couldn't be written as an OpenSSH public key line.
    #[error("encoding the key: {0}")]
    Encode(ssh_key::Error),

    /// A key belongs to another identity already.
    #[error("the key {fingerprint} is listed for identity {owner} already")]
    KeyTaken {
        /// The key's SHA-256 fingerprint.
        fingerprint: ssh_key::Fingerprint,

        /// The identity that has it.
        owner: gr_policy::IdentityName,
    },

    /// The file can't be edited in its format.
    #[error(
        "{error}; add by hand, under identities:\n  {identity}:{}",
        by_hand(keys)
    )]
    Edit {
        /// Why it can't.
        error: Error,

        /// The identity the keys were to go to.
        identity: gr_policy::IdentityName,

        /// The lines of the keys that were to be added.
        keys: Vec<String>,
    },
}

/// The lines that list `keys` for an identity, as someone would write them by hand.
fn by_hand(keys: &[String]) -> String {
    keys.iter()
        .map(|key| format!("\n    - \"{key}\""))
        .collect()
}

/// The text of the file `editing` is of with `keys` added to `identity`, creating the
/// identity if needed, and what came of each key, in their order: one the identity has
/// already, in whichever file of the configuration, is not added again. There is no text
/// where none is to be added. The rest of the file stays as it is.
pub fn add_identity_keys(
    editing: &Editing,
    identity: &gr_policy::IdentityName,
    keys: &[ssh_key::PublicKey],
) -> Result<(Option<String>, Vec<KeyAddition>), AddKeysError> {
    // The keys that are to go into the file, each once, and what comes of every key.
    let mut lines = Vec::new();
    let mut adding = Vec::<&ssh_key::public::KeyData>::new();
    let mut additions = Vec::new();
    for key in keys {
        let has =
            |keys: &Vec<ssh_key::PublicKey>| keys.iter().any(|of| of.key_data() == key.key_data());
        let mut owners = editing.before.config.identities.iter();
        match owners.find(|(_, keys)| has(keys)).map(|(owner, _)| owner) {
            Some(owner) if owner == identity => {
                additions.push(KeyAddition::AlreadyThere);
                continue;
            }
            Some(owner) => {
                return Err(AddKeysError::KeyTaken {
                    fingerprint: key.fingerprint(ssh_key::HashAlg::Sha256),
                    owner: owner.clone(),
                });
            }
            None => {}
        }
        if !adding.contains(&key.key_data()) {
            adding.push(key.key_data());
            lines.push(key.to_openssh().map_err(AddKeysError::Encode)?);
        }
        additions.push(KeyAddition::Added);
    }
    if lines.is_empty() {
        return Ok((None, additions));
    }
    let mut new = editing.text.clone();
    for line in &lines {
        new = match add_identity_key(editing.format, &new, identity, line) {
            Ok(new) => new,
            Err(error) => {
                return Err(AddKeysError::Edit {
                    error,
                    identity: identity.clone(),
                    keys: lines,
                });
            }
        };
    }
    Ok((Some(new), additions))
}

/// Why an identity's keys couldn't be put in the place of those it had.
#[derive(Debug, thiserror::Error)]
pub enum SetKeysError {
    /// A key couldn't be written as an OpenSSH public key line.
    #[error("encoding the key: {0}")]
    Encode(ssh_key::Error),

    /// The file can't be edited in its format.
    #[error(
        "{error}; write by hand, under identities:\n  {identity}:{}",
        by_hand(keys)
    )]
    Edit {
        /// Why it can't.
        error: Error,

        /// The identity the keys were to be of.
        identity: gr_policy::IdentityName,

        /// The lines of the keys.
        keys: Vec<String>,
    },
}

/// The text of the file `editing` is of with `keys`, each once, as all that the file lists
/// for `identity`, creating the identity if needed. What other files of the configuration
/// list for it stays its too. The rest of the file stays as it is.
pub fn set_identity_keys(
    editing: &Editing,
    identity: &gr_policy::IdentityName,
    keys: &[ssh_key::PublicKey],
) -> Result<String, SetKeysError> {
    let mut lines = Vec::new();
    let mut listed = Vec::<&ssh_key::public::KeyData>::new();
    for key in keys {
        if !listed.contains(&key.key_data()) {
            listed.push(key.key_data());
            lines.push(key.to_openssh().map_err(SetKeysError::Encode)?);
        }
    }
    set_identity_text(editing.format, &editing.text, identity.as_str(), &lines).map_err(|error| {
        SetKeysError::Edit {
            error,
            identity: identity.clone(),
            keys: lines,
        }
    })
}

/// Says which key of an identity is meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySelector {
    /// This key, whatever its comment.
    Key(ssh_key::PublicKey),

    /// The key with this fingerprint.
    Fingerprint(ssh_key::Fingerprint),
}

impl KeySelector {
    /// Whether `key` is the one meant.
    fn takes(&self, key: &ssh_key::PublicKey) -> bool {
        match self {
            Self::Key(meant) => meant.key_data() == key.key_data(),
            Self::Fingerprint(meant) => key.fingerprint(meant.algorithm()) == *meant,
        }
    }
}

/// Why an identity, or a key of one, couldn't be taken out of a file.
#[derive(Debug, thiserror::Error)]
pub enum RemoveIdentityError {
    /// The file lists no such identity.
    #[error("{} lists no identity {identity}", file.display())]
    NoIdentity {
        /// The identity.
        identity: gr_policy::IdentityName,

        /// The file that was to be edited.
        file: std::path::PathBuf,
    },

    /// The file lists the identity, and doesn't write that key out for it.
    #[error("{} writes no such key out for identity {identity}", file.display())]
    NoKey {
        /// The identity.
        identity: gr_policy::IdentityName,

        /// The file that was to be edited.
        file: std::path::PathBuf,
    },

    /// The file can't be edited in its format.
    #[error("{0}; take it out by hand")]
    Edit(Error),
}

/// The text of the file `editing` is of without `identity`, or, with `key`, without that
/// key of it, which the file writes out for it. The rest of the file stays as it is.
pub fn remove_identity(
    editing: &Editing,
    identity: &gr_policy::IdentityName,
    key: Option<&KeySelector>,
) -> Result<String, RemoveIdentityError> {
    let takes = |line: &str| {
        line.parse::<gr_config::Key>()
            .is_ok_and(|listed| key.is_some_and(|key| key.takes(&listed)))
    };
    let takes: Option<&dyn Fn(&str) -> bool> = key.map(|_| &takes as _);
    let removed = remove_identity_text(editing.format, &editing.text, identity.as_str(), takes)
        .map_err(RemoveIdentityError::Edit)?;
    match removed {
        Removed::Done(text) => Ok(text),
        Removed::NoIdentity => Err(RemoveIdentityError::NoIdentity {
            identity: identity.clone(),
            file: editing.file.clone(),
        }),
        Removed::NoKey => Err(RemoveIdentityError::NoKey {
            identity: identity.clone(),
            file: editing.file.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    /// A key line.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev";

    /// Adds `KEY` to `identity` in `text`, which the test expects to work.
    fn add(format: crate::Format, text: &str, identity: &str) -> String {
        super::add_identity_key(format, text, &identity.parse().unwrap(), KEY).unwrap()
    }

    /// The keys `text` lists for `identity`.
    fn keys(format: crate::Format, text: &str, identity: &str) -> Vec<String> {
        let file = format.parse(text).unwrap();
        let sources = &file.identities.0[&identity.parse::<gr_policy::IdentityName>().unwrap()];
        let keys = sources.iter().map(|source| match source {
            gr_config::identities::Source::Key(key) => key.to_openssh().unwrap(),
            gr_config::identities::Source::KeysFrom(files) => panic!("files of keys: {files:?}"),
        });
        keys.collect()
    }

    #[test]
    fn toml_keeps_comments() {
        let text = indoc::indoc! {r#"
            # The reflector.
            listen = "127.0.0.1:2222" # here

            [identities]
            # who
            alice = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice"]
        "#};
        let new = add(crate::Format::Toml, text, "alice");
        assert!(
            new.contains("# The reflector.") && new.contains("# here") && new.contains("# who")
        );
        assert_eq!(
            keys(crate::Format::Toml, &new, "alice"),
            [
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice",
                KEY
            ]
        );

        let new = add(crate::Format::Toml, text, "bob");
        assert_eq!(keys(crate::Format::Toml, &new, "bob"), [KEY]);

        let new = add(crate::Format::Toml, "listen = \"127.0.0.1:2222\"\n", "bob");
        assert_eq!(keys(crate::Format::Toml, &new, "bob"), [KEY]);

        let inline = "identities = { alice = [] }\n";
        let new = add(crate::Format::Toml, inline, "alice");
        assert_eq!(keys(crate::Format::Toml, &new, "alice"), [KEY]);
    }

    #[test]
    fn jsonc_keeps_comments() {
        let text = indoc::indoc! {r#"
            // The reflector.
            {
              "listen": "127.0.0.1:2222", // here
              "identities": {
                // who
                "alice": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice"],
              },
            }
        "#};
        let new = add(crate::Format::Jsonc, text, "alice");
        assert!(
            new.contains("// The reflector.") && new.contains("// here") && new.contains("// who")
        );
        assert_eq!(
            keys(crate::Format::Jsonc, &new, "alice"),
            [
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice",
                KEY
            ]
        );

        let new = add(crate::Format::Jsonc, text, "bob");
        assert_eq!(keys(crate::Format::Jsonc, &new, "bob"), [KEY]);

        let new = add(crate::Format::Jsonc, "{}", "bob");
        assert_eq!(keys(crate::Format::Jsonc, &new, "bob"), [KEY]);
    }

    #[test]
    fn refusals() {
        let alice = "alice".parse().unwrap();
        for (format, text) in [
            (crate::Format::Yaml, "listen: x\n"),
            (crate::Format::Toml, "identities = 1\n"),
            (crate::Format::Toml, "[identities]\nalice = \"x\"\n"),
            (crate::Format::Toml, "listen = \n"),
            (crate::Format::Jsonc, "[]"),
            (crate::Format::Jsonc, "{ \"identities\": [] }"),
            (crate::Format::Jsonc, "{ \"identities\": { \"alice\": 1 } }"),
            (crate::Format::Jsonc, "{"),
        ] {
            assert!(
                super::add_identity_key(format, text, &alice, KEY).is_err(),
                "{format:?}: {text}"
            );
        }
    }

    /// Another key line, with the fingerprint of its key.
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice";

    #[test]
    fn keys_are_set_in_the_place_of_those_listed() {
        let toml = indoc::indoc! {r#"
            [identities]
            # who
            alice = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice"] # here
            bob = []
        "#};
        let jsonc = indoc::indoc! {r#"
            {
              "identities": {
                // who
                "alice": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf alice"], // here
                "bob": [],
              },
            }
        "#};
        for (format, text, comment) in [
            (crate::Format::Toml, toml, "# who"),
            (crate::Format::Jsonc, jsonc, "// who"),
        ] {
            let lines = [KEY.to_owned()];
            let new = super::set_identity_text(format, text, "alice", &lines).unwrap();
            assert!(new.contains(comment) && new.contains(" here"), "{new}");
            assert_eq!(keys(format, &new, "alice"), [KEY]);
            assert!(keys(format, &new, "bob").is_empty());
            // One that isn't there is made.
            let new = super::set_identity_text(format, text, "carol", &lines).unwrap();
            assert_eq!(keys(format, &new, "carol"), [KEY]);
            assert_eq!(keys(format, &new, "alice"), [OTHER]);
        }
        let lines = [KEY.to_owned()];
        assert!(super::set_identity_text(crate::Format::Yaml, "{}", "alice", &lines).is_err());
    }

    #[test]
    fn an_identity_or_a_key_of_it_is_taken_out() {
        let toml = indoc::formatdoc! {r#"
            [identities]
            # who
            alice = ["{OTHER}", "{KEY}", {{ keys_from = "more.pub" }}]
            bob = []
        "#};
        let jsonc = indoc::formatdoc! {r#"
            {{
              "identities": {{
                // who
                "alice": ["{OTHER}", "{KEY}", {{ "keys_from": "more.pub" }}],
                "bob": [],
              }},
            }}
        "#};
        // Takes the key whatever comment its line has.
        let other: gr_config::Key = OTHER.parse().unwrap();
        let takes = |line: &str| line.parse::<gr_config::Key>().is_ok_and(|key| key == other);
        for (format, text) in [(crate::Format::Toml, &toml), (crate::Format::Jsonc, &jsonc)] {
            let super::Removed::Done(new) =
                super::remove_identity_text(format, text, "alice", Some(&takes)).unwrap()
            else {
                panic!("the key wasn't taken out of {text}");
            };
            assert!(new.contains("who") && !new.contains(OTHER), "{new}");
            assert!(new.contains(KEY) && new.contains("more.pub"), "{new}");
            format.parse(&new).unwrap();
            // Taken out, it is no longer there to take out.
            assert_eq!(
                super::remove_identity_text(format, &new, "alice", Some(&takes)).unwrap(),
                super::Removed::NoKey
            );
            assert_eq!(
                super::remove_identity_text(format, text, "carol", Some(&takes)).unwrap(),
                super::Removed::NoIdentity
            );

            let super::Removed::Done(new) =
                super::remove_identity_text(format, text, "alice", None).unwrap()
            else {
                panic!("the identity wasn't taken out of {text}");
            };
            let file = format.parse(&new).unwrap();
            assert_eq!(file.identities.0.len(), 1, "{new}");
            assert_eq!(
                super::remove_identity_text(format, &new, "alice", None).unwrap(),
                super::Removed::NoIdentity
            );
        }
        assert_eq!(
            super::remove_identity_text(crate::Format::Toml, "", "alice", None).unwrap(),
            super::Removed::NoIdentity
        );
        assert!(super::remove_identity_text(crate::Format::Yaml, "{}", "alice", None).is_err());
    }

    /// An empty directory of its own for a test.
    #[cfg(unix)]
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("gr-config-loader-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Adds `keys` to `identity` in `file` of the configuration at `config_path`, as an edit
    /// from its start to its end.
    #[cfg(unix)]
    fn add_to_file(
        config_path: &std::path::Path,
        file: Option<&std::path::Path>,
        identity: &str,
        keys: &[ssh_key::PublicKey],
    ) -> Vec<super::KeyAddition> {
        let editing = super::Editing::open(config_path, file).unwrap();
        let identity = identity.parse().unwrap();
        let (new, additions) = super::add_identity_keys(&editing, &identity, keys).unwrap();
        if let Some(new) = new {
            editing.propose(&new).unwrap();
            editing.commit(&new).unwrap();
        }
        additions
    }

    /// A public key of its own.
    #[cfg(unix)]
    fn random_key() -> ssh_key::PublicKey {
        let key =
            ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        key.public_key().clone()
    }

    #[cfg(unix)]
    #[test]
    fn a_key_is_added_to_the_file_a_symlink_leads_to() {
        let dir = temp_dir("identities");
        let text = indoc::indoc! {"
            [identities]
            alice = []
        "};
        std::fs::write(dir.join("real.toml"), text).unwrap();
        std::os::unix::fs::symlink("real.toml", dir.join("config.toml")).unwrap();
        let key = random_key();
        let line = key.to_openssh().unwrap();

        let config_path = dir.join("config.toml");
        let added = add_to_file(&config_path, None, "alice", std::slice::from_ref(&key));
        assert_eq!(added, [super::KeyAddition::Added]);
        // Adding it again changes nothing, and with another, given twice, adds that one once.
        let other = random_key();
        let keys = [key, other.clone(), other.clone()];
        let again = add_to_file(&config_path, None, "alice", &keys);
        assert_eq!(
            again,
            [
                super::KeyAddition::AlreadyThere,
                super::KeyAddition::Added,
                super::KeyAddition::Added
            ]
        );
        let text = std::fs::read_to_string(dir.join("real.toml")).unwrap();
        assert_eq!(text.matches(&other.to_openssh().unwrap()).count(), 1);
        assert!(
            std::fs::symlink_metadata(dir.join("config.toml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(text.contains(&line));
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_key_is_added_to_a_file_of_identities_the_configuration_names() {
        let dir = temp_dir("identities-from");
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, "identities_from = \"team.json\"\n").unwrap();
        std::fs::write(dir.join("team.json"), "{ \"identities\": {} }\n").unwrap();
        std::fs::write(dir.join("stray.toml"), "[identities]\n").unwrap();
        let key = random_key();

        let team = dir.join("team.json");
        let keys = std::slice::from_ref(&key);
        let added = add_to_file(&config_path, Some(&team), "alice", keys);
        assert_eq!(added, [super::KeyAddition::Added]);
        assert!(
            std::fs::read_to_string(&team)
                .unwrap()
                .contains(&key.to_openssh().unwrap())
        );
        // The configuration file is as it was, and has the key all the same: adding it
        // there finds it.
        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            "identities_from = \"team.json\"\n"
        );
        let again = add_to_file(&config_path, None, "alice", keys);
        assert_eq!(again, [super::KeyAddition::AlreadyThere]);
        // What the edit would make of the configuration is read before any of it is written.
        let editing = super::Editing::open(&config_path, Some(&team)).unwrap();
        assert!(editing.propose("{ \"identities\": 1 }").is_err());
        assert_eq!(editing.propose("{}").unwrap().config.identities.len(), 0);
        drop(editing);
        // A file the configuration doesn't name is none of its files.
        let stray = super::Editing::open(&config_path, Some(&dir.join("stray.toml")));
        assert!(
            matches!(stray, Err(super::OpenError::NotOfConfig { .. })),
            "{stray:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
