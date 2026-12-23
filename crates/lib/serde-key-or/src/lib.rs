//! A table that is a certain key with its value, or else something other, read as the one it
//! is: what is wrong with it is then what is wrong with that one, a key at a time, and
//! not that it is neither.
//!
//! With the key, the table is that key's value and has no other key, so the two can't be
//! mixed and which it is doesn't go by what else is there. The other can be one of these too,
//! with a key of its own, and so on for as many keys as there are. It is read as it comes, with
//! nothing of it held, so what is wrong in it is still at its own place for whoever keeps
//! track of places.

/// What names the key that tells the two apart.
pub trait Key {
    /// The key's name, as a file writes it.
    const KEY: &'static str;
}

/// A table that is the value of the key `Named` names, if that is its one key, and `Otherwise`
/// if it has no such key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyOr<Named, Value, Otherwise> {
    /// The one it is.
    pub value: Either<Value, Otherwise>,

    /// Which key tells the two apart: it is in the type alone.
    key: std::marker::PhantomData<Named>,
}

/// One of the two things a table can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Either<Value, Otherwise> {
    /// The value of the key, in a table of that key alone.
    Key(Value),

    /// What it is without the key.
    Otherwise(Otherwise),
}

impl<'de, Named, Value, Otherwise> serde::Deserialize<'de> for KeyOr<Named, Value, Otherwise>
where
    Named: Key,
    Value: serde::Deserialize<'de>,
    Otherwise: serde::Deserialize<'de>,
{
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        deserializer.deserialize_map(Visitor(std::marker::PhantomData))
    }
}

/// What reads a table as the one of the two it is.
struct Visitor<Named, Value, Otherwise>(std::marker::PhantomData<(Named, Value, Otherwise)>);

/// What is wrong with a table that has the key and another.
fn not_alone<Named: Key, Error: serde::de::Error>() -> Error {
    Error::custom(format_args!(
        "`{}` is the only key of a table that has it",
        Named::KEY
    ))
}

impl<'de, Named, Value, Otherwise> serde::de::Visitor<'de> for Visitor<Named, Value, Otherwise>
where
    Named: Key,
    Value: serde::Deserialize<'de>,
    Otherwise: serde::Deserialize<'de>,
{
    type Value = KeyOr<Named, Value, Otherwise>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a table")
    }

    fn visit_map<Table: serde::de::MapAccess<'de>>(
        self,
        mut table: Table,
    ) -> Result<Self::Value, Table::Error> {
        let first: Option<String> = table.next_key()?;
        let value = if first.as_deref() == Some(Named::KEY) {
            let value = table.next_value()?;
            if table.next_key::<serde::de::IgnoredAny>()?.is_some() {
                return Err(not_alone::<Named, _>());
            }
            Either::Key(value)
        } else {
            let rest = Rest::<Named, _> {
                first,
                table,
                key: std::marker::PhantomData,
            };
            let rest = serde::de::value::MapAccessDeserializer::new(rest);
            Either::Otherwise(Otherwise::deserialize(rest)?)
        };
        Ok(KeyOr {
            value,
            key: std::marker::PhantomData,
        })
    }
}

/// A table that started with another key than `Named`'s: it gives its first key again, then
/// the rest, and refuses the key among them.
struct Rest<Named, Table> {
    /// The first key, until it has been given again. None from the start in an empty table.
    first: Option<String>,

    /// The table, at the first key's value.
    table: Table,

    /// Which key is refused among the rest: it is in the type alone.
    key: std::marker::PhantomData<Named>,
}

impl<'de, Named: Key, Table: serde::de::MapAccess<'de>> serde::de::MapAccess<'de>
    for Rest<Named, Table>
{
    type Error = Table::Error;

    fn next_key_seed<Seed: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: Seed,
    ) -> Result<Option<Seed::Value>, Self::Error> {
        let key = match self.first.take() {
            Some(first) => first,
            None => match self.table.next_key::<String>()? {
                Some(key) if key == Named::KEY => return Err(not_alone::<Named, _>()),
                Some(key) => key,
                None => return Ok(None),
            },
        };
        seed.deserialize(serde::de::value::StringDeserializer::new(key))
            .map(Some)
    }

    fn next_value_seed<Seed: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: Seed,
    ) -> Result<Seed::Value, Self::Error> {
        self.table.next_value_seed(seed)
    }
}

#[cfg(test)]
mod tests {
    /// The key `include`.
    #[derive(Debug, PartialEq, Eq)]
    struct Include;

    impl super::Key for Include {
        const KEY: &'static str = "include";
    }

    /// A table of numbers.
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Numbers {
        /// The numbers.
        numbers: Vec<u8>,
    }

    #[test]
    fn a_table_is_what_its_key_says_and_what_is_wrong_is_said_of_that() {
        type Entry = super::KeyOr<Include, String, Numbers>;
        let entry = |text: &str| toml::from_str::<Entry>(text).map(|entry| entry.value);
        assert_eq!(
            entry("include = \"f\"").unwrap(),
            super::Either::Key("f".to_owned())
        );
        let numbers = Numbers { numbers: vec![1] };
        assert_eq!(
            entry("numbers = [1]").unwrap(),
            super::Either::Otherwise(numbers)
        );
        // With the key it is that key's value, and has no other key, wherever the key is.
        let alone = "`include` is the only key of a table that has it";
        for mixed in [
            "include = \"f\"\nnumbers = [1]",
            "numbers = [1]\ninclude = \"f\"",
        ] {
            let error = entry(mixed).unwrap_err().to_string();
            assert!(error.contains(alone), "{error}");
        }
        // Otherwise it is the other, and what is wrong is said where it is.
        let error = entry("numbers = [1, 256]").unwrap_err().to_string();
        assert!(error.contains("line 1, column 15"), "{error}");
        // A table of nothing is the one without.
        let error = entry("").unwrap_err().to_string();
        assert!(error.contains("missing field `numbers`"), "{error}");
        let error = entry("number = [1]").unwrap_err().to_string();
        assert!(error.contains("unknown field `number`"), "{error}");
    }
}
