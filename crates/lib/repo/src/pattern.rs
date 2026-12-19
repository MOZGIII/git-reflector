//! Patterns over repository URLs.

use mitsein::prelude::*;

/// A pattern over repository URLs, written like a URL whose path segments may hold globs.
///
/// `*` and `?` match within one path segment; a final `**` segment matches one or more
/// further segments. On a host where a `.git` suffix counts, the suffix is part of the last
/// segment's name: `org/x` matches only `org/x`, `org/*` matches `org/x.git` too, and `org/*.git`
/// matches only names with the suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The address the URL must have. Its root counts only if [`MatchOptions::leading_slash`]
    /// says so.
    pub address: crate::Address,

    /// What the URL's path must look like.
    pub path: PathPattern,

    /// Whether the pattern ends in `.git`. It counts only if [`MatchOptions::git_suffix`]
    /// says so.
    pub git_suffix: bool,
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

    /// Whether a leading `/` changes which repository a path names.
    pub leading_slash: LeadingSlash,

    /// Whether a `.git` suffix changes which repository a path names.
    pub git_suffix: GitSuffix,
}

/// Whether a `.git` suffix changes which repository a path names: whether `x` and `x.git` are
/// different repositories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GitSuffix {
    /// The suffix is part of the name, so a rule for `x` doesn't reach `x.git`, as on a plain
    /// git server, where both can exist. A wildcard matches it as it matches the rest of the
    /// name.
    #[default]
    Significant,

    /// The suffix makes no difference, as on the forges: `org/repo` and `org/repo.git` are the
    /// same repository.
    Ignored,
}

/// Whether a leading `/` changes which repository a path names: whether `host:path` (relative
/// to the login directory, also spelled `host:~/path` or `ssh://host/~/path`) and `host:/path`
/// (absolute, also spelled `ssh://host/path`) are different repositories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LeadingSlash {
    /// The slash makes the path absolute, so the two are different repositories, as on a
    /// plain git server.
    #[default]
    Significant,

    /// The slash makes no difference, as on most forges: `git@github.com:org/repo` and
    /// `ssh://git@github.com/org/repo` are the same repository.
    Ignored,
}

/// A pattern over repository paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathPattern {
    /// Matches paths with exactly as many segments, each matching its glob.
    Exact(Vec1<SegmentGlob>),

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
        let (address, path) = crate::address::split(s)?;
        let path = path.strip_suffix('/').unwrap_or(path);
        let (path, git_suffix) = match path.strip_suffix(".git") {
            Some(path) => (path, true),
            None => (path, false),
        };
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
            address,
            path,
            git_suffix,
        })
    }
}

impl Pattern {
    /// Whether `url` matches this pattern on a host that treats paths as `options` say.
    pub fn matches(&self, url: &crate::Url, options: MatchOptions) -> bool {
        let (ours, theirs) = (&self.address, &url.address);
        let root_fits = match options.leading_slash {
            LeadingSlash::Significant => ours.root == theirs.root,
            LeadingSlash::Ignored => true,
        };
        if ours.user != theirs.user
            || ours.host != theirs.host
            || ours.port != theirs.port
            || !root_fits
        {
            return false;
        }
        let segments: Vec<&str> = url.path.segments().collect();
        let (globs, prefix): (&[SegmentGlob], bool) = match &self.path {
            PathPattern::Exact(globs) => (globs, false),
            PathPattern::Prefix(globs) => (globs, true),
        };
        let count_fits = if prefix {
            segments.len() > globs.len()
        } else {
            segments.len() == globs.len()
        };
        if !count_fits {
            return false;
        }
        // Where the suffix counts, it is part of the last segment's name, on both sides. A `**`
        // pattern's globs never reach the last segment.
        let suffix_counts = !prefix && options.git_suffix == GitSuffix::Significant;
        let suffixed = |text: &str, suffix: bool| {
            if suffix_counts && suffix {
                format!("{text}.git")
            } else {
                text.to_owned()
            }
        };
        let last = globs.len().saturating_sub(1);
        globs
            .iter()
            .zip(&segments)
            .enumerate()
            .all(|(index, (glob, seg))| {
                if index == last {
                    let glob = suffixed(glob.as_str(), self.git_suffix);
                    let seg = suffixed(seg, url.git_suffix);
                    crate::glob::matches(&glob, &seg, options.case)
                } else {
                    crate::glob::matches(glob.as_str(), seg, options.case)
                }
            })
    }
}

impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.address)?;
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
        } else if self.git_suffix {
            f.write_str(".git")?;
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
        assert!(strict(&p, &url("git@github.com:myorg/backend")));
        // By default `x.git` is a name of its own, which the wildcard takes like any other.
        assert!(strict(&p, &url("git@github.com:myorg/backend.git")));
        let forge = crate::MatchOptions {
            git_suffix: crate::GitSuffix::Ignored,
            ..Default::default()
        };
        assert!(p.matches(&url("git@github.com:myorg/backend.git"), forge));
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
            leading_slash: crate::LeadingSlash::Ignored,
            ..Default::default()
        };
        assert!(p.matches(&absolute, any_root));
        assert!(!p.matches(&other_case, any_root));
    }

    #[test]
    fn git_suffix() {
        let plain = pattern("ssh://up@h.example/srv/scratch");
        let suffixed = pattern("ssh://up@h.example/srv/scratch.git");
        let bare = url("ssh://up@h.example/srv/scratch");
        let dot_git = url("ssh://up@h.example/srv/scratch.git");
        let strict = crate::MatchOptions::default();
        assert!(plain.matches(&bare, strict));
        assert!(
            !plain.matches(&dot_git, strict),
            "x.git can be another repository"
        );
        assert!(suffixed.matches(&dot_git, strict));
        assert!(!suffixed.matches(&bare, strict));
        let forge = crate::MatchOptions {
            git_suffix: crate::GitSuffix::Ignored,
            ..Default::default()
        };
        assert!(plain.matches(&dot_git, forge));
        assert!(suffixed.matches(&bare, forge));
        // Where the suffix counts, a wildcard sees it as part of the name.
        let any = pattern("ssh://up@h.example/srv/*");
        assert!(any.matches(&bare, strict) && any.matches(&dot_git, strict));
        let any_suffixed = pattern("ssh://up@h.example/srv/*.git");
        assert!(any_suffixed.matches(&dot_git, strict));
        assert!(!any_suffixed.matches(&bare, strict));
        assert!(any_suffixed.matches(&bare, forge));
        let partly = pattern("ssh://up@h.example/srv/scr*");
        assert!(partly.matches(&bare, strict) && partly.matches(&dot_git, strict));
        assert!(!pattern("ssh://up@h.example/srv/scratc?").matches(&dot_git, strict));
        // The suffix belongs to the last segment, whatever comes before it.
        let nested = url("ssh://up@h.example/srv/a/x.git");
        assert!(!pattern("ssh://up@h.example/srv/*/x").matches(&nested, strict));
        assert!(pattern("ssh://up@h.example/srv/*/x.git").matches(&nested, strict));
        assert!(pattern("ssh://up@h.example/srv/*/*").matches(&nested, strict));
        // `**` stands for everything under the prefix.
        assert!(pattern("ssh://up@h.example/srv/**").matches(&dot_git, strict));
        assert_eq!(suffixed.to_string(), "up@h.example:/srv/scratch.git");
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
