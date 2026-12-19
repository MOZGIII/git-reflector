//! The starts of repository URLs.

/// The start of repository URLs: an address, then optionally the first path segments.
///
/// Written like a URL whose path is `*` or ends in `/*`: `git@github.com:*`,
/// `ssh://git@git.example:2222/team/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlPrefix {
    /// Where the repositories live.
    pub address: crate::Address,

    /// The segments every path starts with, if any.
    pub path: Option<crate::url::Path>,
}

/// Why a string isn't a URL prefix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The part before the path is malformed.
    #[error(transparent)]
    Address(#[from] crate::address::ParseError),

    /// The path isn't `*` and doesn't end in `/*`.
    #[error("the path must be `*` or end in `/*`")]
    NoWildcard,

    /// The path before the final `/*` is malformed.
    #[error(transparent)]
    Path(#[from] crate::url::ParsePathError),
}

impl std::str::FromStr for UrlPrefix {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, path) = crate::address::split(s)?;
        let path = match path {
            "*" => None,
            path => {
                let path = path.strip_suffix("/*").ok_or(ParseError::NoWildcard)?;
                Some(path.parse()?)
            }
        };
        Ok(Self { address, path })
    }
}

impl UrlPrefix {
    /// Whether `url` is under this prefix, with at least one more path segment, on a host that
    /// treats the leading `/` as `leading_slash` says.
    pub fn contains(
        &self,
        url: &crate::Url,
        leading_slash: crate::url_pattern::LeadingSlash,
    ) -> bool {
        let (ours, theirs) = (&self.address, &url.address);
        let root_fits = match leading_slash {
            crate::url_pattern::LeadingSlash::Significant => ours.root == theirs.root,
            crate::url_pattern::LeadingSlash::Ignored => true,
        };
        if ours.user != theirs.user || ours.host != theirs.host || ours.port != theirs.port {
            return false;
        }
        let prefix: Vec<&str> = self
            .path
            .as_ref()
            .map(|path| path.segments().collect())
            .unwrap_or_default();
        let segments: Vec<&str> = url.path.segments().collect();
        root_fits && segments.len() > prefix.len() && segments.starts_with(&prefix)
    }

    /// The URL of the repository at `rest` under this prefix.
    pub fn join(&self, rest: &crate::url::Path, git_suffix: bool) -> crate::Url {
        crate::Url {
            address: self.address.clone(),
            path: match &self.path {
                Some(path) => path.join(rest),
                None => rest.clone(),
            },
            git_suffix,
        }
    }
}

impl std::fmt::Display for UrlPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(path) => write!(f, "{}{path}/*", self.address),
            None => write!(f, "{}*", self.address),
        }
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s`, which the test expects to be a valid prefix.
    fn prefix(s: &str) -> crate::UrlPrefix {
        s.parse().unwrap()
    }

    /// Parses `s`, which the test expects to be a valid path.
    fn path(s: &str) -> crate::url::Path {
        s.parse().unwrap()
    }

    #[test]
    fn joins() {
        let all = prefix("git@github.com:*");
        assert_eq!(
            all.join(&path("org/repo"), true).upstream_path(),
            "org/repo.git"
        );
        let team = prefix("ssh://git@git.example:2222/team/*");
        let url = team.join(&path("sub/proj"), false);
        assert_eq!(url.to_string(), "ssh://git@git.example:2222/team/sub/proj");
        assert_eq!(url.upstream_path(), "/team/sub/proj");
    }

    #[test]
    fn contains() {
        let url = |s: &str| s.parse::<crate::Url>().unwrap();
        let strict = crate::url_pattern::LeadingSlash::Significant;
        let team = prefix("git@h.example:team/*");
        assert!(team.contains(&url("git@h.example:team/x.git"), strict));
        assert!(team.contains(&url("git@h.example:team/a/b"), strict));
        assert!(!team.contains(&url("git@h.example:team"), strict));
        assert!(!team.contains(&url("git@h.example:teams/x"), strict));
        assert!(!team.contains(&url("git@h.example:/team/x"), strict));
        assert!(team.contains(
            &url("git@h.example:/team/x"),
            crate::url_pattern::LeadingSlash::Ignored
        ));
        assert!(!team.contains(&url("ssh://git@h.example:2222/~/team/x"), strict));
        assert!(prefix("git@h.example:*").contains(&url("git@h.example:x"), strict));
    }

    #[test]
    fn display_round_trips() {
        for s in [
            "git@github.com:*",
            "git@h.example:/srv/git/*",
            "ssh://git@h.example:2222/~/a/*",
        ] {
            assert_eq!(prefix(s).to_string(), s);
        }
    }

    #[test]
    fn rejects_bad_prefixes() {
        for s in [
            "git@github.com:",
            "git@github.com:org",
            "git@github.com:org/",
            "git@github.com:org*",
            "git@github.com:org/**",
            "git@github.com:../*",
            "github.com:*",
        ] {
            assert!(s.parse::<crate::UrlPrefix>().is_err(), "{s}");
        }
    }
}
