//! Editing configuration text, keeping its comments and layout.

/// Why a configuration's text couldn't be edited.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// YAML has no editor here that keeps comments.
    #[error("YAML configurations can't be edited without losing their comments")]
    Yaml,

    /// The text can't be edited as it is.
    #[error(transparent)]
    Text(#[from] ApplyError),
}

/// Why a configuration's text, in a format that can be edited, couldn't be.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The text isn't valid TOML.
    #[error(transparent)]
    Toml(Box<toml_edit::TomlError>),

    /// The text isn't valid JSONC.
    #[error(transparent)]
    Jsonc(Box<jsonc_parser::errors::ParseError>),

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
fn add_toml(text: &str, identity: &str, key: &str) -> Result<String, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let identities = document
        .entry("identities")
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .ok_or_else(|| ApplyError::Shape("identities".to_owned()))?;
    let keys = identities
        .entry(identity)
        .or_insert(toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or_else(|| ApplyError::Shape(format!("identities.{identity}")))?;
    keys.push(key);
    Ok(document.to_string())
}

/// [`add_identity_key`] for JSONC.
fn add_jsonc(text: &str, identity: &str, key: &str) -> Result<String, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let config = root
        .object_value_or_create()
        .ok_or_else(|| ApplyError::Shape("the top level".to_owned()))?;
    let identities = config
        .object_value_or_create("identities")
        .ok_or_else(|| ApplyError::Shape("identities".to_owned()))?;
    let keys = identities
        .array_value_or_create(identity)
        .ok_or_else(|| ApplyError::Shape(format!("identities.{identity}")))?;
    keys.append(jsonc_parser::cst::CstInputValue::String(key.to_owned()));
    Ok(root.to_string())
}

/// What adding a key to an identity in a configuration file came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAddition {
    /// The key was added.
    Added,

    /// The identity had the key already, and the file is as it was.
    AlreadyThere,
}

/// Why a key couldn't be added to an identity in a configuration file.
#[derive(Debug, thiserror::Error)]
pub enum AddToFileError {
    /// The configuration file couldn't be read or replaced.
    #[error("{}: {error}", path.display())]
    Io {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The key couldn't be written as an OpenSSH public key line.
    #[error("encoding the key: {0}")]
    Encode(ssh_key::Error),

    /// The key belongs to another identity already.
    #[error("the key is listed for identity {0} already")]
    KeyTaken(gr_policy::IdentityName),

    /// The configuration file can't be edited in its format.
    #[error("{error}; add the key by hand, under identities:\n  {identity}:\n    - \"{key}\"")]
    Edit {
        /// Why it can't.
        error: Error,

        /// The identity the key was to go to.
        identity: gr_policy::IdentityName,

        /// The key's line.
        key: String,
    },

    /// The configuration file is invalid as it is.
    #[error(transparent)]
    Config(crate::TextError),

    /// The configuration would be invalid with the key added.
    #[error("adding the key would leave the configuration invalid: {0}")]
    Invalid(crate::TextError),
}

/// Takes `identity`, with its keys, out of `identities` in `text`. Comments and layout
/// elsewhere stay as they are. `None` if `text` has no such identity.
pub fn remove_identity(
    format: crate::Format,
    text: &str,
    identity: &gr_policy::IdentityName,
) -> Result<Option<String>, Error> {
    match format {
        crate::Format::Toml => Ok(remove_toml(text, identity.as_str())?),
        crate::Format::Jsonc => Ok(remove_jsonc(text, identity.as_str())?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// [`remove_identity`] for TOML.
fn remove_toml(text: &str, identity: &str) -> Result<Option<String>, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let Some(identities) = document.get_mut("identities") else {
        return Ok(None);
    };
    let identities = identities
        .as_table_like_mut()
        .ok_or_else(|| ApplyError::Shape("identities".to_owned()))?;
    Ok(identities.remove(identity).map(|_| document.to_string()))
}

/// [`remove_identity`] for JSONC.
fn remove_jsonc(text: &str, identity: &str) -> Result<Option<String>, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let Some(config) = root.object_value() else {
        return Ok(None);
    };
    let Some(identities) = config.object_value("identities") else {
        return Ok(None);
    };
    let Some(entry) = identities.get(identity) else {
        return Ok(None);
    };
    entry.remove();
    Ok(Some(root.to_string()))
}

/// Why an identity wasn't taken out of the configuration file.
#[derive(Debug, thiserror::Error)]
pub enum RemoveFromFileError {
    /// The configuration file couldn't be read or replaced.
    #[error("{}: {error}", path.display())]
    Io {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The file couldn't be edited.
    #[error("taking {identity} out of the configuration: {error}")]
    Edit {
        /// The identity.
        identity: gr_policy::IdentityName,

        /// What failed.
        error: Error,
    },

    /// The configuration as it is doesn't load.
    #[error(transparent)]
    Config(crate::TextError),

    /// Without the identity the configuration wouldn't be valid, as when a rule names it.
    #[error("without {identity} the configuration isn't valid: {error}")]
    Invalid {
        /// The identity.
        identity: gr_policy::IdentityName,

        /// Why it isn't.
        error: crate::TextError,
    },
}

/// Takes `identity`, with its keys, out of the configuration file at `config_path`, and says
/// whether it was there. The rest of the file stays as it is, and nothing is written unless
/// the result is a valid configuration.
pub fn remove_identity_from_file(
    config_path: &std::path::Path,
    identity: &gr_policy::IdentityName,
) -> Result<bool, RemoveFromFileError> {
    let io = |error| RemoveFromFileError::Io {
        path: config_path.to_owned(),
        error,
    };
    // The file a symlink leads to is the one edited, so the link stays a link.
    let target = std::fs::canonicalize(config_path).map_err(io)?;
    // Held until the edit is in place, so two edits don't overwrite each other.
    let _lock = gr_atomic_file::lock(&target).map_err(io)?;
    let old = std::fs::read_to_string(&target).map_err(io)?;
    let format = crate::Format::from_path(config_path).ok_or_else(|| {
        RemoveFromFileError::Config(crate::TextError::UnknownFormat {
            path: config_path.to_owned(),
        })
    })?;
    crate::load_text(config_path, &old).map_err(RemoveFromFileError::Config)?;
    let edited =
        remove_identity(format, &old, identity).map_err(|error| RemoveFromFileError::Edit {
            identity: identity.clone(),
            error,
        })?;
    let Some(new) = edited else {
        return Ok(false);
    };
    crate::load_text(config_path, &new).map_err(|error| RemoveFromFileError::Invalid {
        identity: identity.clone(),
        error,
    })?;
    gr_atomic_file::replace(&target, new.as_bytes()).map_err(io)?;
    Ok(true)
}

/// Adds `key` to `identity` in the configuration file at `config_path`, creating the identity
/// if needed, unless the identity has it already. The rest of the file stays as it is, and
/// nothing is written unless the result is a valid configuration.
pub fn add_identity_key_to_file(
    config_path: &std::path::Path,
    identity: &gr_policy::IdentityName,
    key: &ssh_key::PublicKey,
) -> Result<KeyAddition, AddToFileError> {
    let io = |error| AddToFileError::Io {
        path: config_path.to_owned(),
        error,
    };
    // The file a symlink leads to is the one edited, so the link stays a link.
    let target = std::fs::canonicalize(config_path).map_err(io)?;
    // Held until the edit is in place, so two edits don't overwrite each other.
    let _lock = gr_atomic_file::lock(&target).map_err(io)?;
    let old = std::fs::read_to_string(&target).map_err(io)?;
    let format = crate::Format::from_path(config_path).ok_or_else(|| {
        AddToFileError::Config(crate::TextError::UnknownFormat {
            path: config_path.to_owned(),
        })
    })?;
    let config = crate::load_text(config_path, &old).map_err(AddToFileError::Config)?;
    match config.policy.identify(key.key_data()) {
        Some(owner) if owner == identity => return Ok(KeyAddition::AlreadyThere),
        Some(owner) => return Err(AddToFileError::KeyTaken(owner.clone())),
        None => {}
    }
    let line = key.to_openssh().map_err(AddToFileError::Encode)?;
    let new =
        add_identity_key(format, &old, identity, &line).map_err(|error| AddToFileError::Edit {
            error,
            identity: identity.clone(),
            key: line.clone(),
        })?;
    crate::load_text(config_path, &new).map_err(AddToFileError::Invalid)?;
    gr_atomic_file::replace(&target, new.as_bytes()).map_err(io)?;
    Ok(KeyAddition::Added)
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
        format.parse(text).unwrap().identities[identity].clone()
    }

    #[test]
    fn toml_keeps_comments() {
        let text = indoc::indoc! {r#"
            # The reflector.
            listen = "127.0.0.1:2222" # here

            [identities]
            # who
            alice = ["ssh-ed25519 AAAA alice"]
        "#};
        let new = add(crate::Format::Toml, text, "alice");
        assert!(
            new.contains("# The reflector.") && new.contains("# here") && new.contains("# who")
        );
        assert_eq!(
            keys(crate::Format::Toml, &new, "alice"),
            ["ssh-ed25519 AAAA alice", KEY]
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
                "alice": ["ssh-ed25519 AAAA alice"],
              },
            }
        "#};
        let new = add(crate::Format::Jsonc, text, "alice");
        assert!(
            new.contains("// The reflector.") && new.contains("// here") && new.contains("// who")
        );
        assert_eq!(
            keys(crate::Format::Jsonc, &new, "alice"),
            ["ssh-ed25519 AAAA alice", KEY]
        );

        let new = add(crate::Format::Jsonc, text, "bob");
        assert_eq!(keys(crate::Format::Jsonc, &new, "bob"), [KEY]);

        let new = add(crate::Format::Jsonc, "{}", "bob");
        assert_eq!(keys(crate::Format::Jsonc, &new, "bob"), [KEY]);
    }

    #[test]
    fn an_identity_is_taken_out_and_the_rest_stays() {
        let bob = "bob".parse().unwrap();
        let toml = indoc::indoc! {r#"
            # The reflector.
            listen = "127.0.0.1:2222" # here

            [identities]
            # who
            alice = ["ssh-ed25519 AAAA alice"]
            bob = ["ssh-ed25519 BBBB bob"] # him
        "#};
        let new = super::remove_identity(crate::Format::Toml, toml, &bob)
            .unwrap()
            .unwrap();
        assert!(
            new.contains("# The reflector.") && new.contains("# here") && new.contains("# who")
        );
        assert!(new.contains("alice = ") && !new.contains("bob"), "{new}");
        // An identity that isn't there is none to take out.
        assert_eq!(
            super::remove_identity(crate::Format::Toml, &new, &bob).unwrap(),
            None
        );
        assert_eq!(
            super::remove_identity(crate::Format::Toml, "listen = \"127.0.0.1:1\"\n", &bob)
                .unwrap(),
            None
        );

        let jsonc = indoc::indoc! {r#"
            // The reflector.
            {
              "identities": {
                // who
                "alice": ["ssh-ed25519 AAAA alice"],
                "bob": ["ssh-ed25519 BBBB bob"],
              },
            }
        "#};
        let new = super::remove_identity(crate::Format::Jsonc, jsonc, &bob)
            .unwrap()
            .unwrap();
        assert!(new.contains("// The reflector.") && new.contains("// who"));
        assert_eq!(
            keys(crate::Format::Jsonc, &new, "alice"),
            ["ssh-ed25519 AAAA alice"]
        );
        assert!(!new.contains("bob"), "{new}");
        assert_eq!(
            super::remove_identity(crate::Format::Jsonc, &new, &bob).unwrap(),
            None
        );
        assert!(matches!(
            super::remove_identity(crate::Format::Yaml, "identities: {}", &bob),
            Err(super::Error::Yaml)
        ));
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

    /// An empty directory of its own for a test.
    #[cfg(unix)]
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("gr-config-loader-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn a_key_is_added_to_the_file_a_symlink_leads_to() {
        let dir = temp_dir("identities");
        std::fs::write(dir.join("real.toml"), "[identities]\nalice = []\n").unwrap();
        std::os::unix::fs::symlink("real.toml", dir.join("config.toml")).unwrap();
        let key =
            ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let line = key.public_key().to_openssh().unwrap();

        let alice = "alice".parse().unwrap();
        let added =
            super::add_identity_key_to_file(&dir.join("config.toml"), &alice, key.public_key());
        assert_eq!(added.unwrap(), super::KeyAddition::Added);
        // Adding it again changes nothing.
        let again =
            super::add_identity_key_to_file(&dir.join("config.toml"), &alice, key.public_key());
        assert_eq!(again.unwrap(), super::KeyAddition::AlreadyThere);
        assert!(
            std::fs::symlink_metadata(dir.join("config.toml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::read_to_string(dir.join("real.toml"))
                .unwrap()
                .contains(&line)
        );
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
