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
}
