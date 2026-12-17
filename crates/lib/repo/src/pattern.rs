//! Patterns over repository URLs.

/// A pattern over repository URLs, written like a URL whose path segments may hold globs.
///
/// `*` and `?` match within one path segment; a final `**` segment matches one or more
/// further segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The user the URL must have.
    pub user: crate::User,

    /// The host the URL must have.
    pub host: crate::Host,

    /// The port the URL must have.
    pub port: std::num::NonZeroU16,

    /// Where the URL's path must start from, unless [`MatchOptions::root`] says it doesn't
    /// matter.
    pub root: crate::Root,

    /// What the URL's path must look like.
    pub path: PathPattern,
}

/// How an upstream host treats repository paths, which decides what a pattern matches there.
///
/// The default fits a plain git server over SSH. A forge that treats paths case-insensitively
/// needs [`glob::Case::Insensitive`](crate::glob::Case::Insensitive): with case-sensitive
/// matching, a client that spells a path in another case slips past the rules written for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchOptions {
    /// Whether paths match regardless of case.
    pub case: crate::glob::Case,

    /// Whether the root a path starts from matters.
    pub root: RootMatching,
}

/// Whether a path relative to the login directory and the same path under `/` are one
/// repository.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RootMatching {
    /// They are different repositories, as on a plain git server.
    #[default]
    Distinct,

    /// They are the same repository, as on most forges.
    Equivalent,
}

/// A pattern over repository paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPattern {
    /// Matches paths with exactly as many segments, each matching its glob.
    Exact(mitsein::vec1::Vec1<SegmentGlob>),

    /// `prefix/**`: matches paths that start with segments matching these globs and have at
    /// least one more.
    Prefix(Vec<SegmentGlob>),
}

/// A glob over one path segment: the characters of a safe segment, plus `*` and `?`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentGlob(String);

impl SegmentGlob {
    /// Checks `s` and wraps it.
    fn parse(s: &str) -> Option<Self> {
        let probe = s.replace(['*', '?'], "a");
        (!s.contains("**") && crate::address::valid_segment(&probe)).then(|| Self(s.to_owned()))
    }

    /// The glob.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a string isn't a repository pattern.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParsePatternError {
    /// The part before the path is malformed.
    #[error(transparent)]
    Address(#[from] crate::ParseAddressError),

    /// Nothing follows the host.
    #[error("the repository path is empty")]
    EmptyPath,

    /// A path segment is neither a safe segment glob nor a final `**`.
    #[error("invalid path segment {0:?}")]
    Segment(String),
}

impl std::str::FromStr for Pattern {
    type Err = ParsePatternError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts = crate::address::split(s)?;
        let path = parts.path.strip_suffix('/').unwrap_or(parts.path);
        let path = path.strip_suffix(".git").unwrap_or(path);
        if path.is_empty() {
            return Err(ParsePatternError::EmptyPath);
        }
        let (fixed, prefix) = match path.strip_suffix("**") {
            Some("") => ("", true),
            Some(fixed) => match fixed.strip_suffix('/') {
                Some(fixed) => (fixed, true),
                None => (path, false),
            },
            None => (path, false),
        };
        let globs = if fixed.is_empty() {
            Vec::new()
        } else {
            fixed
                .split('/')
                .map(|seg| {
                    SegmentGlob::parse(seg)
                        .ok_or_else(|| ParsePatternError::Segment(seg.to_owned()))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let path = if prefix {
            PathPattern::Prefix(globs)
        } else {
            PathPattern::Exact(globs.try_into().map_err(|_| ParsePatternError::EmptyPath)?)
        };
        Ok(Self {
            user: parts.user,
            host: parts.host,
            port: parts.port,
            root: parts.root,
            path,
        })
    }
}

impl Pattern {
    /// Whether `url` matches this pattern on a host that treats paths as `options` say.
    pub fn matches(&self, url: &crate::Url, options: MatchOptions) -> bool {
        let root_fits = match options.root {
            RootMatching::Distinct => self.root == url.root,
            RootMatching::Equivalent => true,
        };
        if self.user != url.user || self.host != url.host || self.port != url.port || !root_fits {
            return false;
        }
        let segments: Vec<&str> = url.path.segments().collect();
        let (globs, count_fits): (&[SegmentGlob], bool) = match &self.path {
            PathPattern::Exact(globs) => (globs, segments.len() == globs.len().get()),
            PathPattern::Prefix(globs) => (globs, segments.len() > globs.len()),
        };
        count_fits
            && globs
                .iter()
                .zip(&segments)
                .all(|(glob, seg)| crate::glob::matches(glob.as_str(), seg, options.case))
    }
}

impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::address::fmt_prefix(f, &self.user, &self.host, self.port, self.root)?;
        let (globs, prefix): (&[SegmentGlob], bool) = match &self.path {
            PathPattern::Exact(globs) => (globs, false),
            PathPattern::Prefix(globs) => (globs, true),
        };
        let mut sep = "";
        for glob in globs {
            write!(f, "{sep}{}", glob.as_str())?;
            sep = "/";
        }
        if prefix {
            write!(f, "{sep}**")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s`, which the test expects to be a valid pattern.
    fn pattern(s: &str) -> crate::Pattern {
        s.parse().unwrap()
    }

    /// Parses `s`, which the test expects to be a valid URL.
    fn url(s: &str) -> crate::Url {
        s.parse().unwrap()
    }

    /// Matches `url` against `pattern` with the default options.
    fn strict(pattern: &crate::Pattern, url: &crate::Url) -> bool {
        pattern.matches(url, crate::MatchOptions::default())
    }

    #[test]
    fn single_segment_globs() {
        let p = pattern("git@github.com:myorg/*");
        assert!(strict(&p, &url("git@github.com:myorg/backend.git")));
        assert!(!strict(&p, &url("git@github.com:myorg/a/b")));
        assert!(!strict(&p, &url("git@gitlab.com:myorg/a")));
        assert!(!strict(&p, &url("other@github.com:myorg/a")));
        assert!(strict(
            &pattern("git@h.example:a/b?"),
            &url("git@h.example:a/bc")
        ));
        assert!(strict(
            &pattern("git@h.example:a/*-svc"),
            &url("git@h.example:a/x-svc")
        ));
    }

    #[test]
    fn any_depth() {
        let p = pattern("git@gitlab.com:group/**");
        assert!(strict(&p, &url("git@gitlab.com:group/sub/proj")));
        assert!(strict(&p, &url("git@gitlab.com:group/proj")));
        assert!(!strict(&p, &url("git@gitlab.com:group")));
        assert!(!strict(&p, &url("git@gitlab.com:other/sub/proj")));
        let all = pattern("git@gitlab.com:**");
        assert!(strict(&all, &url("git@gitlab.com:a")));
        assert!(strict(&all, &url("git@gitlab.com:a/b/c")));
    }

    #[test]
    fn case_and_root_matter_by_default() {
        let p = pattern("git@git.example:Team/Repo");
        assert!(strict(&p, &url("git@git.example:Team/Repo")));
        assert!(!strict(&p, &url("git@git.example:team/repo")));
        assert!(!strict(&p, &url("git@git.example:/Team/Repo")));
        assert!(!strict(&p, &url("ssh://git@git.example/Team/Repo")));
    }

    #[test]
    fn options_relax_case_and_root() {
        let p = pattern("git@github.com:myorg/*");
        let other_case = url("git@github.com:MyOrg/backend");
        let absolute = url("ssh://git@github.com/myorg/backend");

        let any_case = crate::MatchOptions {
            case: crate::glob::Case::Insensitive,
            ..Default::default()
        };
        assert!(p.matches(&other_case, any_case));
        assert!(!p.matches(&absolute, any_case));

        let any_root = crate::MatchOptions {
            root: crate::RootMatching::Equivalent,
            ..Default::default()
        };
        assert!(p.matches(&absolute, any_root));
        assert!(!p.matches(&other_case, any_root));
    }

    #[test]
    fn ports_must_match() {
        let p = pattern("ssh://git@h.example:2222/x/*");
        assert!(strict(&p, &url("ssh://git@h.example:2222/x/y")));
        assert!(!strict(&p, &url("ssh://git@h.example/x/y")));
    }

    #[test]
    fn display_round_trips() {
        for s in [
            "git@github.com:myorg/*",
            "git@github.com:**",
            "git@gitlab.com:group/**",
            "git@h.example:/srv/*",
            "ssh://git@h.example:2222/~/a/b?",
        ] {
            assert_eq!(pattern(s).to_string(), s);
        }
    }

    #[test]
    fn rejects_bad_patterns() {
        for s in [
            "git@github.com:",
            "git@github.com:a/**/b",
            "git@github.com:a**",
            "git@github.com:a/../*",
            "git@github.com:-*",
            "git@github.com:a//b",
            "github.com:*",
        ] {
            assert!(s.parse::<crate::Pattern>().is_err(), "{s}");
        }
    }
}
