//! A value that a file writes as text, read as what the text says.

/// A value that is written as text and is read as what the text says, through its
/// [`std::str::FromStr`], so that there is no text left to be checked and the type of the
/// value needs to know nothing of files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Parsed<Value>(pub Value);

impl<'de, Value> serde::Deserialize<'de> for Parsed<Value>
where
    Value: std::str::FromStr<Err: std::fmt::Display>,
{
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        text.parse().map(Self).map_err(serde::de::Error::custom)
    }
}

impl<Value> std::borrow::Borrow<Value> for Parsed<Value> {
    fn borrow(&self) -> &Value {
        &self.0
    }
}

impl<Value: std::fmt::Display> std::fmt::Display for Parsed<Value> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Reads a value that is written as text, as what the text says: for a key whose value is
/// held as it is, with nothing around it.
pub fn value<'de, Deserializer, Value>(
    deserializer: Deserializer,
) -> Result<Value, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    Value: std::str::FromStr<Err: std::fmt::Display>,
{
    <Parsed<Value> as serde::Deserialize>::deserialize(deserializer).map(|parsed| parsed.0)
}
