//! Adding a client's public key to an identity in a configuration's text, keeping the text's
//! comments and layout.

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
        /// The configuration file that was to be edited.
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

    /// The configuration wouldn't read as one with the key added.
    #[error("adding the key would leave the configuration invalid: {0}")]
    Invalid(crate::TextError),
}

/// Adds `key` to `identity` in the configuration file at `config_path`, creating the identity
/// if needed, unless the identity has it already. The rest of the file stays as it is, and
/// nothing is written unless the result reads as a configuration. Whether its rules name what
/// it has is not looked at here, and a key added changes none of that.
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
    let target = dunce::canonicalize(config_path).map_err(io)?;
    // Held until the edit is in place, so two edits don't overwrite each other.
    let lock = gr_atomic_file::lock(&target).map_err(io)?;
    // Read through the lock itself: on Windows a locked file can't be read any other way.
    let mut old = String::new();
    std::io::Read::read_to_string(&mut &lock, &mut old).map_err(io)?;
    let format = crate::Format::from_path(config_path).ok_or_else(|| {
        let unknown = crate::ParseTextError::UnknownFormat {
            path: config_path.to_owned(),
        };
        AddToFileError::Config(unknown.into())
    })?;
    let config = crate::load_text(config_path, &old).map_err(AddToFileError::Config)?;
    let has =
        |keys: &Vec<ssh_key::PublicKey>| keys.iter().any(|of| of.key_data() == key.key_data());
    let mut owners = config.config.identities.iter();
    match owners.find(|(_, keys)| has(keys)).map(|(owner, _)| owner) {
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
        let text = indoc::indoc! {"
            [identities]
            alice = []
        "};
        std::fs::write(dir.join("real.toml"), text).unwrap();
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
