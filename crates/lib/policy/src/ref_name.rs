//! Ref names.

/// The name of a git ref, such as `refs/heads/main`.
///
/// Not every rule of `git check-ref-format` is checked, only enough that a glob can't be fooled
/// by a name the upstream would read differently: it starts with `refs/`, and has no `..`, `//`,
/// `@{`, trailing `/`, control characters, spaces or any of `~^:?*[\`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RefName(String);

/// A string that isn't a valid ref name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid ref name {0:?}")]
pub struct ParseError(pub String);

impl std::str::FromStr for RefName {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let valid = s.starts_with("refs/")
            && !s.ends_with('/')
            && !s.contains("..")
            && !s.contains("//")
            && !s.contains("@{")
            && !s.chars().any(|c| {
                c.is_ascii_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\')
            });
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseError(s.to_owned()))
        }
    }
}

impl RefName {
    /// The full name as text, `refs/` included.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for RefName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RefName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn names() {
        for ok in ["refs/heads/main", "refs/heads/agent/x", "refs/tags/v1.0"] {
            assert!(ok.parse::<crate::RefName>().is_ok(), "{ok}");
        }
        for bad in [
            "",
            "HEAD",
            "main",
            "refs/heads/",
            "refs/heads/a/../../x",
            "refs//heads/x",
            "refs/heads/a@{1}",
            "refs/heads/a b",
            "refs/heads/a*",
            "refs/heads/a\\b",
            "refs/heads/a\nb",
        ] {
            assert!(bad.parse::<crate::RefName>().is_err(), "{bad:?}");
        }
    }
}
