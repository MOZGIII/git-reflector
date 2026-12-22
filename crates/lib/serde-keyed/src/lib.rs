//! A table that is one thing if it has a certain key and another if it doesn't, read as the
//! one it is: what is wrong with it is then what is wrong with that one, a key at a time, and
//! not that it is neither.

/// What names the key that tells the two apart.
pub trait Key {
    /// The key.
    const KEY: &'static str;
}

/// A table that is `With` if it has the key `Named` names, and `Without` if not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyed<Named, With, Without> {
    /// The one it is.
    pub value: Either<With, Without>,

    /// The key.
    key: std::marker::PhantomData<Named>,
}

/// One of the two things a table can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Either<With, Without> {
    /// What it is with the key.
    With(With),

    /// What it is without.
    Without(Without),
}

impl<'de, Named, With, Without> serde::Deserialize<'de> for Keyed<Named, With, Without>
where
    Named: Key,
    With: serde::Deserialize<'de>,
    Without: serde::Deserialize<'de>,
{
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        // Which it is can only be told once its keys are known, so it is held as it is
        // written until then.
        let table = <serde_valuable::Value as serde::Deserialize>::deserialize(deserializer)?;
        let key = serde_valuable::Value::String(Named::KEY.to_owned());
        let has = matches!(&table, serde_valuable::Value::Map(keys) if keys.contains_key(&key));
        let held = serde_valuable::ValueDeserializer::<Deserializer::Error>::new(table);
        let value = if has {
            at_its_key(held).map(Either::With)
        } else {
            at_its_key(held).map(Either::Without)
        }?;
        Ok(Self {
            value,
            key: std::marker::PhantomData,
        })
    }
}

/// Reads a value, and says what is wrong with it after the key it is wrong at.
fn at_its_key<'de, Deserializer, Value>(
    deserializer: Deserializer,
) -> Result<Value, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    Value: serde::Deserialize<'de>,
{
    serde_path_to_error::deserialize(deserializer).map_err(|error| {
        let path = error.path().to_string();
        let error = error.into_inner();
        let said = error.to_string();
        match (path.as_str(), said.starts_with('[')) {
            (".", _) => error,
            // What is wrong is at a place in a list that is at the key.
            (_, true) => serde::de::Error::custom(format_args!("{path}{said}")),
            (_, false) => serde::de::Error::custom(format_args!("{path}: {said}")),
        }
    })
}

#[cfg(test)]
mod tests {
    /// The key `include`.
    #[derive(Debug, PartialEq, Eq)]
    struct Include;

    impl super::Key for Include {
        const KEY: &'static str = "include";
    }

    /// A table that includes a file.
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Including {
        /// The file.
        include: String,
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
        type Entry = super::Keyed<Include, Including, Numbers>;
        let entry = |text: &str| toml::from_str::<Entry>(text).map(|entry| entry.value);
        let including = Including {
            include: "f".to_owned(),
        };
        assert_eq!(
            entry("include = \"f\"").unwrap(),
            super::Either::With(including)
        );
        let numbers = Numbers { numbers: vec![1] };
        assert_eq!(
            entry("numbers = [1]").unwrap(),
            super::Either::Without(numbers)
        );
        // With the key it is the one, and what else it has is wrong for that one.
        let error = entry("include = \"f\"\nnumbers = [1]")
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown field `numbers`"), "{error}");
        // Without it it is the other, and what is wrong is said where it is.
        let error = entry("numbers = [1, 256]").unwrap_err().to_string();
        assert!(error.contains("numbers[1]: "), "{error}");
        let error = entry("number = [1]").unwrap_err().to_string();
        assert!(error.contains("unknown field `number`"), "{error}");
    }
}
