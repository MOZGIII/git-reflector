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

/// Adds the access rule `rule` to `repositories` in `text`, ahead of the rules that are
/// there, creating the list if missing. Comments and layout elsewhere stay as they are.
pub fn add_repository(
    format: crate::Format,
    text: &str,
    rule: &gr_config::file::Repository,
) -> Result<String, Error> {
    match format {
        crate::Format::Toml => Ok(add_repository_toml(text, rule)?),
        crate::Format::Jsonc => Ok(add_repository_jsonc(text, rule)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// What an access rule allows, as a configuration file spells it.
fn allow_text(rule: &gr_config::file::Repository) -> &'static str {
    match rule.allow {
        gr_config::file::Permission::Ro => "ro",
        gr_config::file::Permission::Rw => "rw",
    }
}

/// [`add_repository`] for TOML.
fn add_repository_toml(
    text: &str,
    rule: &gr_config::file::Repository,
) -> Result<String, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let mut table = toml_edit::Table::new();
    let strings = |items: &[String]| toml_edit::Array::from_iter(items.iter().map(String::as_str));
    table["identities"] = toml_edit::value(strings(&rule.identities));
    table["url"] = toml_edit::value(rule.url.as_str());
    table["allow"] = toml_edit::value(allow_text(rule));
    table["upstream_credential"] = toml_edit::value(rule.upstream_credential.as_str());
    if let Some(push_refs) = &rule.push_refs {
        table["push_refs"] = toml_edit::value(strings(push_refs));
    }
    if let Some(allow_delete) = rule.allow_delete {
        table["allow_delete"] = toml_edit::value(allow_delete);
    }
    if let Some(confirm) = rule.confirm {
        table["confirm"] = toml_edit::value(confirm);
    }
    let rules = document
        .entry("repositories")
        .or_insert(toml_edit::Item::ArrayOfTables(
            toml_edit::ArrayOfTables::new(),
        ))
        .as_array_of_tables_mut()
        .ok_or_else(|| ApplyError::Shape("repositories".to_owned()))?;
    // A table is written where its position says, and among tables of one position in the
    // list's order: the new rule takes the first one's place, and goes into the list first.
    let others: Vec<toml_edit::Table> = rules.iter().cloned().collect();
    if let Some(position) = others.first().and_then(toml_edit::Table::position) {
        table.set_position(Some(position));
    }
    rules.clear();
    rules.push(table);
    for other in others {
        rules.push(other);
    }
    Ok(document.to_string())
}

/// [`add_repository`] for JSONC.
fn add_repository_jsonc(
    text: &str,
    rule: &gr_config::file::Repository,
) -> Result<String, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let config = root
        .object_value_or_create()
        .ok_or_else(|| ApplyError::Shape("the top level".to_owned()))?;
    let rules = config
        .array_value_or_create("repositories")
        .ok_or_else(|| ApplyError::Shape("repositories".to_owned()))?;
    let text_value = |text: &str| jsonc_parser::cst::CstInputValue::String(text.to_owned());
    let strings = |items: &[String]| {
        jsonc_parser::cst::CstInputValue::Array(items.iter().map(|item| text_value(item)).collect())
    };
    let mut fields = vec![
        ("identities".to_owned(), strings(&rule.identities)),
        ("url".to_owned(), text_value(&rule.url)),
        ("allow".to_owned(), text_value(allow_text(rule))),
        (
            "upstream_credential".to_owned(),
            text_value(&rule.upstream_credential),
        ),
    ];
    if let Some(push_refs) = &rule.push_refs {
        fields.push(("push_refs".to_owned(), strings(push_refs)));
    }
    if let Some(allow_delete) = rule.allow_delete {
        let value = jsonc_parser::cst::CstInputValue::Bool(allow_delete);
        fields.push(("allow_delete".to_owned(), value));
    }
    if let Some(confirm) = rule.confirm {
        let value = jsonc_parser::cst::CstInputValue::Bool(confirm);
        fields.push(("confirm".to_owned(), value));
    }
    rules.insert(0, jsonc_parser::cst::CstInputValue::Object(fields));
    Ok(root.to_string())
}

/// Takes the access rule at `index`, counted from 0, out of `repositories` in `text`. Comments
/// and layout elsewhere stay as they are. `None` if `text` has no rule there.
pub fn remove_repository(
    format: crate::Format,
    text: &str,
    index: usize,
) -> Result<Option<String>, Error> {
    match format {
        crate::Format::Toml => Ok(remove_repository_toml(text, index)?),
        crate::Format::Jsonc => Ok(remove_repository_jsonc(text, index)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// Takes the first access rule that `is_it` holds for out of `repositories` in `text`, which
/// is a configuration that loads. `None` if there is none.
pub fn remove_first_repository(
    format: crate::Format,
    text: &str,
    is_it: impl Fn(&gr_config::file::Repository) -> bool,
) -> Result<Option<String>, Error> {
    // A text that loads parses; one that doesn't has no rule to find.
    let Ok(file) = format.parse(text) else {
        return Ok(None);
    };
    match file.repositories.iter().position(is_it) {
        Some(index) => remove_repository(format, text, index),
        None => Ok(None),
    }
}

/// [`remove_repository`] for TOML.
fn remove_repository_toml(text: &str, index: usize) -> Result<Option<String>, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let Some(rules) = document.get_mut("repositories") else {
        return Ok(None);
    };
    let rules = rules
        .as_array_of_tables_mut()
        .ok_or_else(|| ApplyError::Shape("repositories".to_owned()))?;
    if index >= rules.len() {
        return Ok(None);
    }
    rules.remove(index);
    Ok(Some(document.to_string()))
}

/// [`remove_repository`] for JSONC.
fn remove_repository_jsonc(text: &str, index: usize) -> Result<Option<String>, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let Some(config) = root.object_value() else {
        return Ok(None);
    };
    let Some(rules) = config.array_value("repositories") else {
        return Ok(None);
    };
    let Some(rule) = rules.elements().into_iter().nth(index) else {
        return Ok(None);
    };
    rule.remove();
    Ok(Some(root.to_string()))
}

/// Why the configuration file wasn't edited.
#[derive(Debug, thiserror::Error)]
pub enum EditFileError {
    /// The configuration file couldn't be read or replaced.
    #[error("{}: {error}", path.display())]
    Io {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The file couldn't be edited.
    #[error("editing the configuration: {0}")]
    Edit(Error),

    /// The configuration as it is doesn't load.
    #[error(transparent)]
    Config(crate::TextError),

    /// With the edit the configuration wouldn't be valid, as when an identity is taken out
    /// that a rule names.
    #[error("with the change the configuration isn't valid: {0}")]
    Invalid(crate::TextError),
}

/// Makes `edit` to the configuration file at `config_path`, and says whether there was
/// anything to change: `edit` gets the file's format and text, and gives the new text, or
/// `None` if what it was to take out isn't there. The rest of the file stays as it is, and
/// nothing is written unless the result is a valid configuration.
pub fn edit_file(
    config_path: &std::path::Path,
    edit: impl FnOnce(crate::Format, &str) -> Result<Option<String>, Error>,
) -> Result<bool, EditFileError> {
    let io = |error| EditFileError::Io {
        path: config_path.to_owned(),
        error,
    };
    // The file a symlink leads to is the one edited, so the link stays a link.
    let target = std::fs::canonicalize(config_path).map_err(io)?;
    // Held until the edit is in place, so two edits don't overwrite each other.
    let _lock = gr_atomic_file::lock(&target).map_err(io)?;
    let old = std::fs::read_to_string(&target).map_err(io)?;
    let format = crate::Format::from_path(config_path).ok_or_else(|| {
        EditFileError::Config(crate::TextError::UnknownFormat {
            path: config_path.to_owned(),
        })
    })?;
    crate::load_text(config_path, &old).map_err(EditFileError::Config)?;
    let Some(new) = edit(format, &old).map_err(EditFileError::Edit)? else {
        return Ok(false);
    };
    crate::load_text(config_path, &new).map_err(EditFileError::Invalid)?;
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
    fn a_rule_goes_in_first_and_comes_out_by_its_place() {
        let rule = gr_config::file::Repository {
            identities: vec!["bob".to_owned(), "carol".to_owned()],
            url: "git@github.com:org/new".to_owned(),
            allow: gr_config::file::Permission::Rw,
            upstream_credential: "me".to_owned(),
            push_refs: Some(vec!["refs/heads/x/*".to_owned()]),
            allow_delete: None,
            confirm: Some(true),
        };
        let toml = indoc::indoc! {r#"
            listen = "127.0.0.1:2222" # here

            # the first rule
            [[repositories]]
            identities = ["alice"]
            url = "git@github.com:org/a"
            allow = "ro"
            upstream_credential = "me"

            # the second rule
            [[repositories]]
            identities = ["alice"]
            url = "git@github.com:org/b"
            allow = "ro"
            upstream_credential = "me"

            [limits]
            connections = 2
        "#};
        let urls = |format: crate::Format, text: &str| -> Vec<String> {
            let rules = format.parse(text).unwrap().repositories;
            rules.into_iter().map(|rule| rule.url).collect()
        };
        let added = super::add_repository(crate::Format::Toml, toml, &rule).unwrap();
        assert_eq!(
            urls(crate::Format::Toml, &added),
            [
                "git@github.com:org/new",
                "git@github.com:org/a",
                "git@github.com:org/b"
            ]
        );
        // The rule reads back as it was given, and the rest is as it was written.
        assert_eq!(
            crate::Format::Toml.parse(&added).unwrap().repositories[0],
            rule
        );
        assert!(
            added.contains("# here") && added.contains("# the first rule"),
            "{added}"
        );
        assert!(added.find("org/new").unwrap() < added.find("# the first rule").unwrap());
        assert!(
            added.find("[limits]").unwrap() > added.find("org/b").unwrap(),
            "{added}"
        );
        // Taken out by its place, a rule takes its comment along and leaves the others.
        let removed = super::remove_repository(crate::Format::Toml, &added, 1)
            .unwrap()
            .unwrap();
        assert_eq!(
            urls(crate::Format::Toml, &removed),
            ["git@github.com:org/new", "git@github.com:org/b"]
        );
        assert!(!removed.contains("# the first rule") && removed.contains("# the second rule"));
        assert_eq!(
            super::remove_repository(crate::Format::Toml, &removed, 2).unwrap(),
            None
        );
        // A file with no rules gets its first.
        let alone = super::add_repository(crate::Format::Toml, "listen = \"127.0.0.1:1\"\n", &rule);
        assert_eq!(
            urls(crate::Format::Toml, &alone.unwrap()),
            ["git@github.com:org/new"]
        );

        let jsonc = indoc::indoc! {r#"
            {
              // the rules
              "repositories": [
                // the first rule
                {"identities": ["alice"], "url": "git@github.com:org/a", "allow": "ro", "upstream_credential": "me"},
              ],
            }
        "#};
        let added = super::add_repository(crate::Format::Jsonc, jsonc, &rule).unwrap();
        assert_eq!(
            urls(crate::Format::Jsonc, &added),
            ["git@github.com:org/new", "git@github.com:org/a"]
        );
        assert_eq!(
            crate::Format::Jsonc.parse(&added).unwrap().repositories[0],
            rule
        );
        assert!(added.contains("// the rules") && added.contains("// the first rule"));
        let removed = super::remove_repository(crate::Format::Jsonc, &added, 0)
            .unwrap()
            .unwrap();
        assert_eq!(
            urls(crate::Format::Jsonc, &removed),
            ["git@github.com:org/a"]
        );
        assert_eq!(
            super::remove_repository(crate::Format::Jsonc, &removed, 1).unwrap(),
            None
        );
        assert_eq!(
            super::remove_repository(crate::Format::Jsonc, "{}", 0).unwrap(),
            None
        );
        assert!(matches!(
            super::add_repository(crate::Format::Yaml, "{}", &rule),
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
