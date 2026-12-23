//! A value that a file may write in more than one form, read by the form it has: a yes or
//! no, text, a list or a table. Each form is read as the type that is for it, so what is wrong
//! with a value is what is wrong with it in the form it was written in, where it is, and not
//! that it fits none of several.

/// A value in the form it was written in. A form the value can't be written in is [`No`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shaped<Flag, Text, List, Table> {
    /// `true` or `false`.
    Flag(Flag),

    /// Text, read as `Text`.
    Text(Text),

    /// A list, read as `List`.
    List(List),

    /// A table, read as `Table`.
    Table(Table),
}

/// The form a value can't be written in: there is none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum No {}

impl<'de> serde::Deserialize<'de> for No {
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        _deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        Err(serde::de::Error::custom(
            "the value is in a form this key doesn't take",
        ))
    }
}

/// What reads a value by its form.
struct ByForm<Flag, Text, List, Table>(std::marker::PhantomData<(Flag, Text, List, Table)>);

impl<'de, Flag, Text, List, Table> serde::de::Visitor<'de> for ByForm<Flag, Text, List, Table>
where
    Flag: serde::Deserialize<'de>,
    Text: serde::Deserialize<'de>,
    List: serde::Deserialize<'de>,
    Table: serde::Deserialize<'de>,
{
    type Value = Shaped<Flag, Text, List, Table>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("true or false, text, a list or a table")
    }

    fn visit_bool<Error: serde::de::Error>(self, flag: bool) -> Result<Self::Value, Error> {
        Flag::deserialize(serde::de::value::BoolDeserializer::new(flag)).map(Shaped::Flag)
    }

    fn visit_str<Error: serde::de::Error>(self, text: &str) -> Result<Self::Value, Error> {
        Text::deserialize(serde::de::value::StrDeserializer::new(text)).map(Shaped::Text)
    }

    fn visit_string<Error: serde::de::Error>(self, text: String) -> Result<Self::Value, Error> {
        Text::deserialize(serde::de::value::StringDeserializer::new(text)).map(Shaped::Text)
    }

    fn visit_seq<Access: serde::de::SeqAccess<'de>>(
        self,
        list: Access,
    ) -> Result<Self::Value, Access::Error> {
        List::deserialize(serde::de::value::SeqAccessDeserializer::new(list)).map(Shaped::List)
    }

    fn visit_map<Access: serde::de::MapAccess<'de>>(
        self,
        table: Access,
    ) -> Result<Self::Value, Access::Error> {
        Table::deserialize(serde::de::value::MapAccessDeserializer::new(table)).map(Shaped::Table)
    }
}

impl<'de, Flag, Text, List, Table> serde::Deserialize<'de> for Shaped<Flag, Text, List, Table>
where
    Flag: serde::Deserialize<'de>,
    Text: serde::Deserialize<'de>,
    List: serde::Deserialize<'de>,
    Table: serde::Deserialize<'de>,
{
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        deserializer.deserialize_any(ByForm(std::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    /// A table with one key.
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Named {
        /// The one key the table takes.
        name: String,
    }

    /// A file with one key, which is written as a yes or no, a list of numbers or a table.
    #[derive(Debug, serde::Deserialize)]
    struct File {
        /// A key that takes a yes or no, a list or a table, and no text.
        key: super::Shaped<bool, super::No, Vec<u8>, Named>,
    }

    #[test]
    fn a_value_is_read_by_its_form_and_what_is_wrong_is_said_of_that_form() {
        let key = |text: &str| toml::from_str::<File>(text).map(|file| file.key);
        assert_eq!(key("key = true").unwrap(), super::Shaped::Flag(true));
        assert_eq!(
            key("key = [1, 2]").unwrap(),
            super::Shaped::List(vec![1, 2])
        );
        let named = Named {
            name: "n".to_owned(),
        };
        assert_eq!(
            key("key = { name = \"n\" }").unwrap(),
            super::Shaped::Table(named)
        );
        // A table that is wrong is a wrong table, and not something that fits no form.
        let error = key("key = { title = \"n\" }").unwrap_err().to_string();
        assert!(error.contains("unknown field `title`"), "{error}");
        let error = key("key = [1, 256]").unwrap_err().to_string();
        assert!(error.contains("256"), "{error}");
        // A form the key doesn't take is said to be one.
        let error = key("key = \"text\"").unwrap_err().to_string();
        assert!(error.contains("a form this key doesn't take"), "{error}");
    }
}
