//! Globs over ref names.

use mitsein::prelude::*;

/// A glob over ref names, such as `refs/heads/agent/*`. It isn't empty: an empty glob matches
/// no ref.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RefGlob(String1);

/// An empty string, which is no ref glob.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("an empty ref glob matches no ref")]
pub struct ParseRefGlobError;

impl std::str::FromStr for RefGlob {
    type Err = ParseRefGlobError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        String1::try_from(s)
            .map(Self)
            .map_err(|_| ParseRefGlobError)
    }
}

impl RefGlob {
    /// The glob as the configuration spells it.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the glob matches `name`. Case counts.
    pub fn matches(&self, name: &crate::RefName) -> bool {
        gr_repo::glob::matches(&self.0, name.as_str(), gr_repo::glob::Case::Sensitive)
    }
}

impl std::fmt::Display for RefGlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_empty_glob_is_refused() {
        assert!("".parse::<crate::RefGlob>().is_err());
        let glob: crate::RefGlob = "refs/heads/agent/*".parse().unwrap();
        assert!(glob.matches(&"refs/heads/agent/x".parse().unwrap()));
        assert!(!glob.matches(&"refs/heads/main".parse().unwrap()));
        assert_eq!(glob.to_string(), "refs/heads/agent/*");
    }
}
