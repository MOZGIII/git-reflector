//! Identity names.

/// The name of an identity: a client of the reflector, such as another host, a container or a
/// CI job.
///
/// Letters, digits, `.`, `_` and `-`, starting with a letter, a digit or `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityName(String);

/// A string that isn't a valid identity name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid identity name {0:?}: use letters, digits, `.`, `_` and `-`")]
pub struct ParseError(pub String);

impl std::str::FromStr for IdentityName {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseError(s.to_owned()))
        }
    }
}

impl IdentityName {
    /// The name as text, which is valid as [`IdentityName`] says.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for IdentityName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for IdentityName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        for ok in ["dev-box", "ci_1", "a.b", "_x"] {
            assert!(ok.parse::<crate::IdentityName>().is_ok(), "{ok}");
        }
        for bad in ["", "-x", ".x", "a b", "a/b", "ä"] {
            assert!(bad.parse::<crate::IdentityName>().is_err(), "{bad}");
        }
    }
}
