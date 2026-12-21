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

    /// The text is valid, but what the edit is to change isn't of the type it is to be.
    #[error("{0} isn't of the right type to edit")]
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
        crate::Format::Toml => Ok(remove_list_entry_toml(text, "repositories", index)?),
        crate::Format::Jsonc => Ok(remove_list_entry_jsonc(text, "repositories", index)?),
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

/// Takes the table at `index`, counted from 0, out of the list of tables `list` in the TOML
/// `text`. `None` if there is none there.
fn remove_list_entry_toml(
    text: &str,
    list: &str,
    index: usize,
) -> Result<Option<String>, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let Some(entries) = document.get_mut(list) else {
        return Ok(None);
    };
    let entries = entries
        .as_array_of_tables_mut()
        .ok_or_else(|| ApplyError::Shape(list.to_owned()))?;
    if index >= entries.len() {
        return Ok(None);
    }
    entries.remove(index);
    Ok(Some(document.to_string()))
}

/// Takes the element at `index`, counted from 0, out of the list `list` in the JSONC `text`.
/// `None` if there is none there.
fn remove_list_entry_jsonc(
    text: &str,
    list: &str,
    index: usize,
) -> Result<Option<String>, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let Some(config) = root.object_value() else {
        return Ok(None);
    };
    let Some(entries) = config.array_value(list) else {
        return Ok(None);
    };
    let Some(entry) = entries.elements().into_iter().nth(index) else {
        return Ok(None);
    };
    entry.remove();
    Ok(Some(root.to_string()))
}

/// Adds `rewrite` to `rewrites` in `text`, ahead of the ones that are there, creating the
/// list if missing. Comments and layout elsewhere stay as they are.
pub fn add_rewrite(
    format: crate::Format,
    text: &str,
    rewrite: &gr_config::file::Rewrite,
) -> Result<String, Error> {
    match format {
        crate::Format::Toml => Ok(add_rewrite_toml(text, rewrite)?),
        crate::Format::Jsonc => Ok(add_rewrite_jsonc(text, rewrite)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// [`add_rewrite`] for TOML.
fn add_rewrite_toml(text: &str, rewrite: &gr_config::file::Rewrite) -> Result<String, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let mut table = toml_edit::Table::new();
    table["path"] = toml_edit::value(rewrite.path.as_str());
    table["url"] = toml_edit::value(rewrite.url.as_str());
    let rewrites = document
        .entry("rewrites")
        .or_insert(toml_edit::Item::ArrayOfTables(
            toml_edit::ArrayOfTables::new(),
        ))
        .as_array_of_tables_mut()
        .ok_or_else(|| ApplyError::Shape("rewrites".to_owned()))?;
    // As with an access rule: the new table takes the first one's place, and goes in first.
    let others: Vec<toml_edit::Table> = rewrites.iter().cloned().collect();
    if let Some(position) = others.first().and_then(toml_edit::Table::position) {
        table.set_position(Some(position));
    }
    rewrites.clear();
    rewrites.push(table);
    for other in others {
        rewrites.push(other);
    }
    Ok(document.to_string())
}

/// [`add_rewrite`] for JSONC.
fn add_rewrite_jsonc(text: &str, rewrite: &gr_config::file::Rewrite) -> Result<String, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let config = root
        .object_value_or_create()
        .ok_or_else(|| ApplyError::Shape("the top level".to_owned()))?;
    let rewrites = config
        .array_value_or_create("rewrites")
        .ok_or_else(|| ApplyError::Shape("rewrites".to_owned()))?;
    let text_value = |text: &str| jsonc_parser::cst::CstInputValue::String(text.to_owned());
    let fields = vec![
        ("path".to_owned(), text_value(&rewrite.path)),
        ("url".to_owned(), text_value(&rewrite.url)),
    ];
    rewrites.insert(0, jsonc_parser::cst::CstInputValue::Object(fields));
    Ok(root.to_string())
}

/// Takes the first rewrite that `is_it` holds for out of `rewrites` in `text`, which is a
/// configuration that loads. Comments and layout elsewhere stay as they are. `None` if there
/// is none.
pub fn remove_first_rewrite(
    format: crate::Format,
    text: &str,
    is_it: impl Fn(&gr_config::file::Rewrite) -> bool,
) -> Result<Option<String>, Error> {
    // A text that loads parses; one that doesn't has no rewrite to find.
    let Ok(file) = format.parse(text) else {
        return Ok(None);
    };
    let Some(index) = file.rewrites.iter().position(is_it) else {
        return Ok(None);
    };
    match format {
        crate::Format::Toml => Ok(remove_list_entry_toml(text, "rewrites", index)?),
        crate::Format::Jsonc => Ok(remove_list_entry_jsonc(text, "rewrites", index)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// What `host` says, as the keys and values a configuration file has for it: strings, and for
/// its keys a list of them.
fn host_fields(host: &gr_config::file::Host) -> Vec<(&'static str, HostField<'_>)> {
    let mut fields = Vec::new();
    if let Some(case) = host.case {
        let text = match case {
            gr_config::file::Case::Sensitive => "sensitive",
            gr_config::file::Case::Insensitive => "insensitive",
        };
        fields.push(("case", HostField::Text(text)));
    }
    if let Some(leading_slash) = host.leading_slash {
        let text = match leading_slash {
            gr_config::file::LeadingSlash::Significant => "significant",
            gr_config::file::LeadingSlash::Ignored => "ignored",
        };
        fields.push(("leading_slash", HostField::Text(text)));
    }
    if let Some(git_suffix) = host.git_suffix {
        let text = match git_suffix {
            gr_config::file::GitSuffix::Significant => "significant",
            gr_config::file::GitSuffix::Ignored => "ignored",
        };
        fields.push(("git_suffix", HostField::Text(text)));
    }
    if !host.keys.is_empty() {
        fields.push(("keys", HostField::Keys(&host.keys)));
    }
    fields
}

/// The value of one of a host's keys in a configuration file.
enum HostField<'a> {
    /// A word.
    Text(&'static str),

    /// The host's SSH host keys.
    Keys(&'a [String]),
}

/// Sets the entry for the host `name` under `hosts` in `text` to `host`, in place of one that
/// is there, creating `hosts` if missing. Comments and layout elsewhere stay as they are.
pub fn set_host(
    format: crate::Format,
    text: &str,
    name: &str,
    host: &gr_config::file::Host,
) -> Result<String, Error> {
    match format {
        crate::Format::Toml => Ok(set_host_toml(text, name, host)?),
        crate::Format::Jsonc => Ok(set_host_jsonc(text, name, host)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// [`set_host`] for TOML.
fn set_host_toml(
    text: &str,
    name: &str,
    host: &gr_config::file::Host,
) -> Result<String, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    let mut entry = toml_edit::Table::new();
    for (key, field) in host_fields(host) {
        entry[key] = match field {
            HostField::Text(text) => toml_edit::value(text),
            HostField::Keys(keys) => {
                let mut list = toml_edit::Array::from_iter(keys.iter().map(String::as_str));
                // A key to a line, as a list of long lines reads best.
                for key in list.iter_mut() {
                    key.decor_mut().set_prefix("\n    ");
                }
                list.set_trailing("\n");
                list.set_trailing_comma(true);
                toml_edit::value(list)
            }
        };
    }
    let hosts = document.entry("hosts").or_insert_with(|| {
        // No `[hosts]` line of its own: the host's table names it.
        let mut hosts = toml_edit::Table::new();
        hosts.set_implicit(true);
        toml_edit::Item::Table(hosts)
    });
    match hosts {
        toml_edit::Item::Table(hosts) => {
            // An entry that is there keeps its place and the comment over it.
            if let Some(toml_edit::Item::Table(old)) = hosts.get(name) {
                entry.set_position(old.position());
                *entry.decor_mut() = old.decor().clone();
            }
            hosts.insert(name, toml_edit::Item::Table(entry));
        }
        toml_edit::Item::Value(toml_edit::Value::InlineTable(hosts)) => {
            hosts.insert(
                name,
                toml_edit::Value::InlineTable(entry.into_inline_table()),
            );
        }
        _ => return Err(ApplyError::Shape("hosts".to_owned())),
    }
    Ok(document.to_string())
}

/// [`set_host`] for JSONC.
fn set_host_jsonc(
    text: &str,
    name: &str,
    host: &gr_config::file::Host,
) -> Result<String, ApplyError> {
    let text_value = |text: &str| jsonc_parser::cst::CstInputValue::String(text.to_owned());
    let fields = host_fields(host).into_iter().map(|(key, field)| {
        let value = match field {
            HostField::Text(text) => text_value(text),
            HostField::Keys(keys) => jsonc_parser::cst::CstInputValue::Array(
                keys.iter().map(|key| text_value(key)).collect(),
            ),
        };
        (key.to_owned(), value)
    });
    let entry = jsonc_parser::cst::CstInputValue::Object(fields.collect());
    set_jsonc_entry(text, "hosts", name, entry)
}

/// Sets `name` in the object `section` of the JSONC `text` to `value`, in place of what is
/// there, creating `section` if missing.
fn set_jsonc_entry(
    text: &str,
    section: &str,
    name: &str,
    value: jsonc_parser::cst::CstInputValue,
) -> Result<String, ApplyError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| ApplyError::Jsonc(Box::new(error)))?;
    let config = root
        .object_value_or_create()
        .ok_or_else(|| ApplyError::Shape("the top level".to_owned()))?;
    let entries = config
        .object_value_or_create(section)
        .ok_or_else(|| ApplyError::Shape(section.to_owned()))?;
    match entries.get(name) {
        Some(entry) => entry.set_value(value),
        None => {
            entries.append(name, value);
        }
    }
    Ok(root.to_string())
}

/// What `credential` says, as the keys and values a configuration file has for it.
fn credential_fields(credential: &gr_config::file::Credential) -> Vec<(&'static str, &str)> {
    let fields = [
        ("agent", &credential.agent),
        ("key_file", &credential.key_file),
        ("passphrase_env", &credential.passphrase_env),
    ];
    let set = fields.into_iter();
    set.filter_map(|(key, value)| Some((key, value.as_deref()?)))
        .collect()
}

/// Sets the list `name` under `upstream_credentials` in `text` to `credentials`, in place of
/// one that is there, creating `upstream_credentials` if missing. Comments and layout
/// elsewhere stay as they are.
pub fn set_upstream_credentials(
    format: crate::Format,
    text: &str,
    name: &str,
    credentials: &[gr_config::file::Credential],
) -> Result<String, Error> {
    match format {
        crate::Format::Toml => Ok(set_upstream_credentials_toml(text, name, credentials)?),
        crate::Format::Jsonc => Ok(set_upstream_credentials_jsonc(text, name, credentials)?),
        crate::Format::Yaml => Err(Error::Yaml),
    }
}

/// [`set_upstream_credentials`] for TOML.
fn set_upstream_credentials_toml(
    text: &str,
    name: &str,
    credentials: &[gr_config::file::Credential],
) -> Result<String, ApplyError> {
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| ApplyError::Toml(Box::new(error)))?;
    // A list of inline tables, a credential each, as such lists are usually written.
    let list = toml_edit::Array::from_iter(credentials.iter().map(|credential| {
        let mut entry = toml_edit::InlineTable::new();
        for (key, value) in credential_fields(credential) {
            entry.insert(key, value.into());
        }
        entry
    }));
    let lists = document
        .entry("upstream_credentials")
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .ok_or_else(|| ApplyError::Shape("upstream_credentials".to_owned()))?;
    // A list that is there gives way where it is, so that the comment over it stays.
    match lists.get_mut(name) {
        Some(old) => *old = toml_edit::value(list),
        None => {
            lists.insert(name, toml_edit::value(list));
        }
    }
    Ok(document.to_string())
}

/// [`set_upstream_credentials`] for JSONC.
fn set_upstream_credentials_jsonc(
    text: &str,
    name: &str,
    credentials: &[gr_config::file::Credential],
) -> Result<String, ApplyError> {
    let entries = credentials.iter().map(|credential| {
        let fields = credential_fields(credential)
            .into_iter()
            .map(|(key, value)| {
                let value = jsonc_parser::cst::CstInputValue::String(value.to_owned());
                (key.to_owned(), value)
            });
        jsonc_parser::cst::CstInputValue::Object(fields.collect())
    });
    let list = jsonc_parser::cst::CstInputValue::Array(entries.collect());
    set_jsonc_entry(text, "upstream_credentials", name, list)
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
    fn a_rewrite_goes_in_first() {
        let rewrite = gr_config::file::Rewrite {
            path: "/new/*".to_owned(),
            url: "git@github.com:new/*".to_owned(),
        };
        let paths = |format: crate::Format, text: &str| -> Vec<String> {
            let rewrites = format.parse(text).unwrap().rewrites;
            rewrites.into_iter().map(|rewrite| rewrite.path).collect()
        };
        let toml = indoc::indoc! {r#"
            listen = "127.0.0.1:2222" # here

            # the first rewrite
            [[rewrites]]
            path = "/gh/*"
            url = "git@github.com:*"

            [limits]
            connections = 2
        "#};
        let added = super::add_rewrite(crate::Format::Toml, toml, &rewrite).unwrap();
        assert_eq!(paths(crate::Format::Toml, &added), ["/new/*", "/gh/*"]);
        assert_eq!(
            crate::Format::Toml.parse(&added).unwrap().rewrites[0],
            rewrite
        );
        assert!(
            added.contains("# here") && added.contains("# the first rewrite"),
            "{added}"
        );
        assert!(added.find("/new/*").unwrap() < added.find("# the first rewrite").unwrap());
        assert!(
            added.find("[limits]").unwrap() > added.find("/gh/*").unwrap(),
            "{added}"
        );
        let alone = super::add_rewrite(crate::Format::Toml, "listen = \"127.0.0.1:1\"\n", &rewrite);
        assert_eq!(paths(crate::Format::Toml, &alone.unwrap()), ["/new/*"]);

        let jsonc = indoc::indoc! {r#"
            {
              // the rewrites
              "rewrites": [
                {"path": "/gh/*", "url": "git@github.com:*"}, // the first
              ],
            }
        "#};
        let added = super::add_rewrite(crate::Format::Jsonc, jsonc, &rewrite).unwrap();
        assert_eq!(paths(crate::Format::Jsonc, &added), ["/new/*", "/gh/*"]);
        assert!(added.contains("// the rewrites") && added.contains("// the first"));
        let alone = super::add_rewrite(crate::Format::Jsonc, "{}", &rewrite).unwrap();
        assert_eq!(paths(crate::Format::Jsonc, &alone), ["/new/*"]);
        assert!(matches!(
            super::add_rewrite(crate::Format::Yaml, "{}", &rewrite),
            Err(super::Error::Yaml)
        ));

        // A rewrite comes out by what it says, with its comment, and the rest stays.
        let added = super::add_rewrite(crate::Format::Toml, toml, &rewrite).unwrap();
        let is_old = |rewrite: &gr_config::file::Rewrite| rewrite.path == "/gh/*";
        let removed = super::remove_first_rewrite(crate::Format::Toml, &added, is_old);
        let removed = removed.unwrap().unwrap();
        assert_eq!(paths(crate::Format::Toml, &removed), ["/new/*"]);
        assert!(removed.contains("# here") && !removed.contains("# the first rewrite"));
        assert!(removed.contains("[limits]"), "{removed}");
        let again = super::remove_first_rewrite(crate::Format::Toml, &removed, is_old);
        assert_eq!(again.unwrap(), None);
        let added = super::add_rewrite(crate::Format::Jsonc, jsonc, &rewrite).unwrap();
        let removed = super::remove_first_rewrite(crate::Format::Jsonc, &added, is_old);
        let removed = removed.unwrap().unwrap();
        assert_eq!(paths(crate::Format::Jsonc, &removed), ["/new/*"]);
        assert!(removed.contains("// the rewrites"), "{removed}");
        let none = super::remove_first_rewrite(crate::Format::Jsonc, "{}", is_old);
        assert_eq!(none.unwrap(), None);
    }

    #[test]
    fn a_host_is_set_in_place_of_what_was_there() {
        let host = gr_config::file::Host {
            case: Some(gr_config::file::Case::Insensitive),
            leading_slash: None,
            git_suffix: Some(gr_config::file::GitSuffix::Ignored),
            keys: vec![
                "ssh-ed25519 AAAA one".to_owned(),
                "ssh-ed25519 BBBB two".to_owned(),
            ],
        };
        let toml = indoc::indoc! {r#"
            listen = "127.0.0.1:2222" # here

            # the forge
            [hosts."git.example"]
            case = "sensitive"
            leading_slash = "ignored"

            # another
            [hosts."other.example"]
            case = "insensitive"

            [limits]
            connections = 2
        "#};
        // An entry that is there is replaced whole, where it was, under its comment.
        let set = super::set_host(crate::Format::Toml, toml, "git.example", &host).unwrap();
        let hosts = crate::Format::Toml.parse(&set).unwrap().hosts;
        assert_eq!(hosts["git.example"], host);
        assert_eq!(
            hosts["other.example"].case,
            Some(gr_config::file::Case::Insensitive)
        );
        assert!(set.contains("# here") && set.contains("# the forge") && set.contains("# another"));
        let forge = set.find("[hosts.\"git.example\"]").unwrap();
        assert!(set.find("# the forge").unwrap() < forge, "{set}");
        assert!(forge < set.find("# another").unwrap(), "{set}");
        assert!(
            set.find("[limits]").unwrap() > set.find("other.example").unwrap(),
            "{set}"
        );
        // A key is on a line of its own.
        assert!(
            set.contains("keys = [\n    \"ssh-ed25519 AAAA one\",\n"),
            "{set}"
        );
        // A new host goes with the others, and a file with none gets its first.
        let added = super::set_host(crate::Format::Toml, toml, "new.example", &host).unwrap();
        assert_eq!(crate::Format::Toml.parse(&added).unwrap().hosts.len(), 3);
        assert!(
            added.find("[limits]").unwrap() > added.find("new.example").unwrap(),
            "{added}"
        );
        let alone = "listen = \"127.0.0.1:1\"\n";
        let alone = super::set_host(crate::Format::Toml, alone, "new.example", &host).unwrap();
        assert_eq!(
            crate::Format::Toml.parse(&alone).unwrap().hosts["new.example"],
            host
        );
        assert!(!alone.contains("[hosts]\n"), "{alone}");
        let inline = "hosts = { \"a.example\" = { case = \"sensitive\" } }\n";
        let set = super::set_host(crate::Format::Toml, inline, "a.example", &host).unwrap();
        assert_eq!(
            crate::Format::Toml.parse(&set).unwrap().hosts["a.example"],
            host
        );

        let jsonc = indoc::indoc! {r#"
            {
              "hosts": {
                // the forge
                "git.example": {"case": "sensitive"},
              },
            }
        "#};
        let set = super::set_host(crate::Format::Jsonc, jsonc, "git.example", &host).unwrap();
        assert_eq!(
            crate::Format::Jsonc.parse(&set).unwrap().hosts["git.example"],
            host
        );
        assert!(set.contains("// the forge"), "{set}");
        let added = super::set_host(crate::Format::Jsonc, &set, "new.example", &host).unwrap();
        assert_eq!(crate::Format::Jsonc.parse(&added).unwrap().hosts.len(), 2);
        let alone = super::set_host(crate::Format::Jsonc, "{}", "new.example", &host).unwrap();
        assert_eq!(
            crate::Format::Jsonc.parse(&alone).unwrap().hosts["new.example"],
            host
        );
        assert!(matches!(
            super::set_host(crate::Format::Yaml, "{}", "x", &host),
            Err(super::Error::Yaml)
        ));
        assert!(super::set_host(crate::Format::Toml, "hosts = 1\n", "x", &host).is_err());
    }

    #[test]
    fn a_list_of_credentials_is_set_in_place_of_what_was_there() {
        let credentials = vec![
            gr_config::file::Credential {
                agent: Some("SHA256:abc".to_owned()),
                key_file: None,
                passphrase_env: None,
            },
            gr_config::file::Credential {
                agent: None,
                key_file: Some("~/.ssh/deploy".to_owned()),
                passphrase_env: Some("DEPLOY_PASSPHRASE".to_owned()),
            },
        ];
        let toml = indoc::indoc! {r#"
            listen = "127.0.0.1:2222" # here

            [upstream_credentials]
            # mine
            me = [{ agent = "*" }]
            # theirs
            deploy = [{ key_file = "k" }]

            [limits]
            connections = 2
        "#};
        let lists =
            |format: crate::Format, text: &str| format.parse(text).unwrap().upstream_credentials;
        let set = super::set_upstream_credentials(crate::Format::Toml, toml, "me", &credentials);
        let set = set.unwrap();
        assert_eq!(lists(crate::Format::Toml, &set)["me"], credentials);
        assert_eq!(lists(crate::Format::Toml, &set)["deploy"].len(), 1);
        assert!(set.contains("# here") && set.contains("# mine") && set.contains("# theirs"));
        assert!(
            set.find("# mine").unwrap() < set.find("SHA256:abc").unwrap(),
            "{set}"
        );
        assert!(
            set.find("SHA256:abc").unwrap() < set.find("# theirs").unwrap(),
            "{set}"
        );
        // A new list goes with the others, and a file with none gets its first.
        let added = super::set_upstream_credentials(crate::Format::Toml, toml, "new", &credentials);
        let added = added.unwrap();
        assert_eq!(lists(crate::Format::Toml, &added).len(), 3);
        assert!(
            added.find("[limits]").unwrap() > added.find("SHA256:abc").unwrap(),
            "{added}"
        );
        let alone = "listen = \"127.0.0.1:1\"\n";
        let alone =
            super::set_upstream_credentials(crate::Format::Toml, alone, "new", &credentials);
        assert_eq!(
            lists(crate::Format::Toml, &alone.unwrap())["new"],
            credentials
        );
        // A list written as tables of its own is replaced too.
        let tables = "[[upstream_credentials.me]]\nagent = \"*\"\n";
        let set = super::set_upstream_credentials(crate::Format::Toml, tables, "me", &credentials);
        assert_eq!(lists(crate::Format::Toml, &set.unwrap())["me"], credentials);

        let jsonc = indoc::indoc! {r#"
            {
              "upstream_credentials": {
                // mine
                "me": [{"agent": "*"}],
              },
            }
        "#};
        let set = super::set_upstream_credentials(crate::Format::Jsonc, jsonc, "me", &credentials);
        let set = set.unwrap();
        assert_eq!(lists(crate::Format::Jsonc, &set)["me"], credentials);
        assert!(set.contains("// mine"), "{set}");
        let alone =
            super::set_upstream_credentials(crate::Format::Jsonc, "{}", "new", &credentials);
        assert_eq!(
            lists(crate::Format::Jsonc, &alone.unwrap())["new"],
            credentials
        );
        assert!(matches!(
            super::set_upstream_credentials(crate::Format::Yaml, "{}", "x", &credentials),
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
