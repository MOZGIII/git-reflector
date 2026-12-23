//! A list that a file may write as its one value where it has one.

use mitsein::prelude::*;

/// One value or more: written as the value itself, which is text, where there is one, or as
/// a list of them, which isn't empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneOrMany<Value>(pub Vec1<Value>);

impl<'de, Value: serde::Deserialize<'de>> serde::Deserialize<'de> for OneOrMany<Value> {
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        type Written<Value> =
            gr_serde_shaped::Shaped<gr_serde_shaped::No, Value, Vec1<Value>, gr_serde_shaped::No>;
        Ok(Self(match Written::deserialize(deserializer)? {
            gr_serde_shaped::Shaped::Text(one) => Vec1::from_one(one),
            gr_serde_shaped::Shaped::List(many) => many,
            gr_serde_shaped::Shaped::Flag(never) | gr_serde_shaped::Shaped::Table(never) => {
                match never {}
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    /// A file with one key.
    #[derive(Debug, serde::Deserialize)]
    struct File {
        /// A key that takes one value or a list of them.
        key: super::OneOrMany<String>,
    }

    #[test]
    fn one_is_written_as_itself_and_several_as_a_list() {
        let key = |text: &str| toml::from_str::<File>(text).map(|file| file.key.0.into_vec());
        assert_eq!(key("key = \"a\"").unwrap(), ["a"]);
        assert_eq!(key("key = [\"a\", \"b\"]").unwrap(), ["a", "b"]);
        assert!(key("key = []").is_err());
        assert!(key("key = 5").is_err());
    }
}
