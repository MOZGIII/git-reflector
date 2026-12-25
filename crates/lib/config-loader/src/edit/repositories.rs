//! Editing the `repositories` of a file: its entries, access rules and inclusions of files
//! of more, are read as the file writes them, one is found by its place or by what it says,
//! and one is put in, put in another's place or taken out, keeping the rest of the text.
//!
//! An entry is JSON here, whatever the file's format: what a JSON configuration would write
//! for it.

/// Why the entries of a file's `repositories` couldn't be read.
#[derive(Debug, thiserror::Error)]
pub enum EntriesError {
    /// The text isn't of the file's format.
    #[error(transparent)]
    Parse(crate::ParseError),

    /// The text is of the format, but `repositories` isn't a list in a table.
    #[error("repositories isn't a list")]
    Shape,
}

/// The entries of `repositories` in `text`, which is in `format`, as the text writes them:
/// none where it has no `repositories`.
pub fn entries(format: crate::Format, text: &str) -> Result<Vec<serde_json::Value>, EntriesError> {
    let whole: serde_json::Value = format.parse_any(text).map_err(EntriesError::Parse)?;
    let serde_json::Value::Object(mut whole) = whole else {
        return Err(EntriesError::Shape);
    };
    match whole.remove("repositories") {
        None => Ok(Vec::new()),
        Some(serde_json::Value::Array(entries)) => Ok(entries),
        Some(_) => Err(EntriesError::Shape),
    }
}

/// Says which entry of a file's `repositories` is meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The entry at a place.
    Index {
        /// The place, counted from 0.
        index: usize,

        /// What the entry there is to be, as the file writes it, if that is to be held to:
        /// a place alone means another entry once the file has changed.
        expect: Option<serde_json::Value>,
    },

    /// The one entry that says all of this: each key of it with this value, as the file
    /// writes it.
    Match(serde_json::Map<String, serde_json::Value>),
}

/// Why a [`Target`] means no entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// There is no entry at the place.
    #[error("there is no repositories[{index}]: the file has {len}")]
    NoEntry {
        /// The place.
        index: usize,

        /// How many entries the file has.
        len: usize,
    },

    /// The entry at the place isn't the one expected.
    #[error("repositories[{index}] isn't as expected; it is {found}")]
    Unexpected {
        /// The place.
        index: usize,

        /// The entry there.
        found: serde_json::Value,
    },

    /// No entry says what was to match.
    #[error("no entry of repositories matches")]
    NoMatch,

    /// More than one entry says what was to match.
    #[error(
        "more than one entry of repositories matches: {}",
        indices.iter().map(|index| format!("repositories[{index}]")).collect::<Vec<_>>().join(", ")
    )]
    SeveralMatch {
        /// The places of those that do.
        indices: Vec<usize>,
    },
}

impl Target {
    /// The place among `entries` of the entry meant.
    pub fn resolve(&self, entries: &[serde_json::Value]) -> Result<usize, TargetError> {
        match self {
            Self::Index { index, expect } => {
                let found = entries.get(*index).ok_or(TargetError::NoEntry {
                    index: *index,
                    len: entries.len(),
                })?;
                if expect.as_ref().is_some_and(|expect| expect != found) {
                    return Err(TargetError::Unexpected {
                        index: *index,
                        found: found.clone(),
                    });
                }
                Ok(*index)
            }
            Self::Match(says) => {
                let matches = |entry: &serde_json::Value| {
                    says.iter()
                        .all(|(key, value)| entry.get(key) == Some(value))
                };
                let places = entries.iter().enumerate();
                let indices: Vec<_> = places
                    .filter_map(|(index, entry)| matches(entry).then_some(index))
                    .collect();
                match indices.as_slice() {
                    [] => Err(TargetError::NoMatch),
                    [index] => Ok(*index),
                    _ => Err(TargetError::SeveralMatch { indices }),
                }
            }
        }
    }
}

/// A change to the entries of a file's `repositories`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// An entry is put in at a place, before the one that was there: at the end, with the
    /// place one past the last.
    Insert {
        /// The place the entry gets, counted from 0.
        index: usize,

        /// The entry.
        entry: serde_json::Map<String, serde_json::Value>,
    },

    /// An entry is put in the place of the one at a place.
    Replace {
        /// The place, counted from 0.
        index: usize,

        /// The entry.
        entry: serde_json::Map<String, serde_json::Value>,
    },

    /// The entry at a place is taken out.
    Remove {
        /// The place, counted from 0.
        index: usize,
    },
}

impl Change {
    /// What `entries` are with the change made, if they have the place it is at.
    fn made(&self, mut entries: Vec<serde_json::Value>) -> Option<Vec<serde_json::Value>> {
        match self {
            Self::Insert { index, entry } => {
                (*index <= entries.len()).then(|| entries.insert(*index, entry.clone().into()))?;
            }
            Self::Replace { index, entry } => {
                *entries.get_mut(*index)? = entry.clone().into();
            }
            Self::Remove { index } => {
                (*index < entries.len()).then(|| entries.remove(*index))?;
            }
        }
        Some(entries)
    }
}

/// Why a [`Change`] couldn't be made to a file's text.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    /// The file's entries couldn't be read.
    #[error(transparent)]
    Entries(#[from] EntriesError),

    /// The file has no entry at the place the change is at.
    #[error("the file has {len} entries of repositories, and none at {index}")]
    NoPlace {
        /// The place.
        index: usize,

        /// How many entries the file has.
        len: usize,
    },

    /// The entry holds what the file's format has no way to write.
    #[error("{at} is null, which TOML can't say; leave the key out")]
    Null {
        /// Where in the entry.
        at: String,
    },

    /// The entry holds a number the file's format has no way to write.
    #[error("{at} is a number TOML can't say")]
    Number {
        /// Where in the entry.
        at: String,
    },

    /// The file can't be edited in its format, or as it is laid out.
    #[error("{0}; edit repositories by hand")]
    Edit(#[from] super::Error),

    /// The edit didn't leave the entries as they were to be: the file is laid out in a way
    /// the editor doesn't keep the order of.
    #[error("the file's layout doesn't take the change; edit repositories by hand")]
    Layout,
}

/// The text of the file `editing` is of with `change` made to its `repositories`. The rest
/// of the file stays as it is, and the entries of the text that is made are the file's with
/// the change made, in that order, or there is none.
pub fn change(editing: &super::Editing, change: &Change) -> Result<String, ChangeError> {
    change_text(editing.format, &editing.text, change)
}

/// [`change`], of a text in a format.
fn change_text(format: crate::Format, text: &str, change: &Change) -> Result<String, ChangeError> {
    let before = entries(format, text)?;
    let len = before.len();
    let index = match change {
        Change::Insert { index, .. } | Change::Replace { index, .. } | Change::Remove { index } => {
            *index
        }
    };
    let meant = change
        .made(before)
        .ok_or(ChangeError::NoPlace { index, len })?;
    let new = match format {
        crate::Format::Toml => change_toml(text, change)?,
        crate::Format::Jsonc => change_jsonc(text, change).map_err(super::Error::Jsonc)?,
        crate::Format::Yaml => return Err(super::Error::Yaml.into()),
    };
    // The editors keep the text; this keeps them to what the change means.
    match entries(format, &new) {
        Ok(made) if made == meant => Ok(new),
        Ok(_) | Err(_) => Err(ChangeError::Layout),
    }
}

/// `value` as TOML writes it in one line, where it is at `at` in an entry.
fn toml_value(value: &serde_json::Value, at: &str) -> Result<toml_edit::Value, ChangeError> {
    Ok(match value {
        serde_json::Value::Null => return Err(ChangeError::Null { at: at.to_owned() }),
        serde_json::Value::Bool(flag) => (*flag).into(),
        serde_json::Value::Number(number) => match (number.as_i64(), number.as_f64()) {
            (Some(whole), _) => whole.into(),
            (None, Some(real)) if !number.is_u64() => real.into(),
            (None, _) => return Err(ChangeError::Number { at: at.to_owned() }),
        },
        serde_json::Value::String(text) => text.as_str().into(),
        serde_json::Value::Array(values) => {
            let mut list = toml_edit::Array::new();
            for (index, value) in values.iter().enumerate() {
                list.push(toml_value(value, &format!("{at}[{index}]"))?);
            }
            list.into()
        }
        serde_json::Value::Object(values) => {
            let mut table = toml_edit::InlineTable::new();
            for (key, value) in values {
                table.insert(key, toml_value(value, &format!("{at}.{key}"))?);
            }
            table.into()
        }
    })
}

/// The keys of `entry` with their values, in the order an entry is written in by hand: who,
/// what, with which credential, and then what is allowed. The JSON it comes as keeps no
/// order of its own.
fn in_order(
    entry: &serde_json::Map<String, serde_json::Value>,
) -> Vec<(&String, &serde_json::Value)> {
    const ORDER: [&str; 8] = [
        "include",
        "identities",
        "url",
        "urls",
        "upstream_credential",
        "fetch",
        "push",
        "confirm",
    ];
    let rank = |key: &str| {
        ORDER
            .iter()
            .position(|known| *known == key)
            .unwrap_or(ORDER.len())
    };
    let mut keys: Vec<_> = entry.iter().collect();
    // The rest stay in the order they come in, which is by name.
    keys.sort_by_key(|(key, _)| rank(key));
    keys
}

/// `entry` as a table of its own in TOML: each of its keys with its value in one line.
fn toml_table(
    entry: &serde_json::Map<String, serde_json::Value>,
) -> Result<toml_edit::Table, ChangeError> {
    let mut table = toml_edit::Table::new();
    for (key, value) in in_order(entry) {
        table.insert(key, toml_edit::Item::Value(toml_value(value, key)?));
    }
    Ok(table)
}

/// Moves every table that is written at `from` or after it one place on, which leaves
/// `from` for a table that is to be written there.
struct MakeRoom {
    /// The place in the document that is left free.
    from: isize,
}

impl toml_edit::visit_mut::VisitMut for MakeRoom {
    fn visit_table_mut(&mut self, node: &mut toml_edit::Table) {
        if let Some(position) = node.position()
            && position >= self.from
        {
            node.set_position(Some(position.saturating_add(1)));
        }
        toml_edit::visit_mut::visit_table_mut(self, node);
    }
}

/// [`change`] for TOML: `repositories` is a list of tables, each under `[[repositories]]`,
/// or a list in one value.
fn change_toml(text: &str, change: &Change) -> Result<String, ChangeError> {
    let shape = || super::TomlError::Shape("repositories".to_owned());
    let mut document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| super::Error::Toml(super::TomlError::Parse(Box::new(error))))?;
    let listed = document
        .entry("repositories")
        .or_insert_with(|| toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()));
    match listed {
        toml_edit::Item::ArrayOfTables(tables) => match change {
            Change::Insert { index, entry } => {
                // Tables are written in the order of their places in the document, which
                // those that were read have, and not in the list's: the new one takes the
                // place of the one it comes before, and all from there on move one on.
                let place = tables.get(*index).and_then(toml_edit::Table::position);
                let mut table = toml_table(entry)?;
                table.set_position(place);
                if let Some(from) = place {
                    toml_edit::visit_mut::VisitMut::visit_document_mut(
                        &mut MakeRoom { from },
                        &mut document,
                    );
                }
                let Some(toml_edit::Item::ArrayOfTables(tables)) = document.get_mut("repositories")
                else {
                    return Err(super::Error::Toml(shape()).into());
                };
                tables.insert(*index, table);
            }
            Change::Replace { index, entry } => {
                let mut table = toml_table(entry)?;
                if let Some(old) = tables.get(*index) {
                    // It is written where the old one was, under the comments before it.
                    table.set_position(old.position());
                    *table.decor_mut() = old.decor().clone();
                }
                tables.replace(*index, table);
            }
            Change::Remove { index } => {
                tables.remove(*index);
            }
        },
        toml_edit::Item::Value(toml_edit::Value::Array(list)) => match change {
            Change::Insert { index, entry } => {
                list.insert(*index, toml_table(entry)?.into_inline_table());
            }
            Change::Replace { index, entry } => {
                list.replace(*index, toml_table(entry)?.into_inline_table());
            }
            Change::Remove { index } => {
                list.remove(*index);
            }
        },
        toml_edit::Item::None | toml_edit::Item::Value(_) | toml_edit::Item::Table(_) => {
            return Err(super::Error::Toml(shape()).into());
        }
    }
    Ok(document.to_string())
}

/// `value` as what the JSONC editor writes.
fn jsonc_value(value: &serde_json::Value) -> jsonc_parser::cst::CstInputValue {
    match value {
        serde_json::Value::Null => jsonc_parser::cst::CstInputValue::Null,
        serde_json::Value::Bool(flag) => jsonc_parser::cst::CstInputValue::Bool(*flag),
        serde_json::Value::Number(number) => {
            jsonc_parser::cst::CstInputValue::Number(number.to_string())
        }
        serde_json::Value::String(text) => jsonc_parser::cst::CstInputValue::String(text.clone()),
        serde_json::Value::Array(values) => {
            jsonc_parser::cst::CstInputValue::Array(values.iter().map(jsonc_value).collect())
        }
        serde_json::Value::Object(values) => jsonc_parser::cst::CstInputValue::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), jsonc_value(value)))
                .collect(),
        ),
    }
}

/// [`change`] for JSONC.
fn change_jsonc(text: &str, change: &Change) -> Result<String, super::JsoncError> {
    let root = jsonc_parser::cst::CstRootNode::parse(text, &crate::jsonc_options())
        .map_err(|error| super::JsoncError::Parse(Box::new(error)))?;
    let config = root
        .object_value_or_create()
        .ok_or_else(|| super::JsoncError::Shape("the top level".to_owned()))?;
    let listed = config
        .array_value_or_create("repositories")
        .ok_or_else(|| super::JsoncError::Shape("repositories".to_owned()))?;
    let written = |entry: &serde_json::Map<String, serde_json::Value>| {
        let keys = in_order(entry).into_iter();
        jsonc_parser::cst::CstInputValue::Object(
            keys.map(|(key, value)| (key.clone(), jsonc_value(value)))
                .collect(),
        )
    };
    let take_out = |index: usize| {
        if let Some(old) = listed.elements().into_iter().nth(index) {
            old.remove();
        }
    };
    match change {
        Change::Insert { index, entry } => {
            listed.insert(*index, written(entry));
        }
        Change::Replace { index, entry } => {
            // The new one goes in before the old, which is then one place on.
            listed.insert(*index, written(entry));
            take_out(index.saturating_add(1));
        }
        Change::Remove { index } => take_out(*index),
    }
    Ok(root.to_string())
}

#[cfg(test)]
mod tests;
