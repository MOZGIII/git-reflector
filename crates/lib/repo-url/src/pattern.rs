//! Patterns over repository URLs.

use mitsein::prelude::*;

/// A pattern over repository URLs, written like a URL whose path segments may hold globs.
///
/// `*` in the place of the user matches any user: `*@host:org/repo`. `*` and `?` match within
/// one path segment; a final `**` segment matches one or more
/// further segments. On a host where a `.git` suffix counts, the suffix is part of the last
/// segment's name: `org/x` matches only `org/x`, `org/*` matches `org/x.git` too, and `org/*.git`
/// matches only names with the suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The address the URL must have. Its root counts only if [`MatchOptions::leading_slash`]
    /// says so.
    pub address: crate::Address<User>,

    /// What the URL's path must look like.
    pub path: PathPattern,
}

/// The user a URL must have to match a pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum User {
    /// Any user: `*`.
    Any,

    /// This user.
    Named(crate::address::User),
}

impl User {
    /// The user pattern `s` spells: `*`, or a user name.
    fn parse(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            name => crate::address::User::parse(name).map(Self::Named),
        }
    }

    /// Whether `user` is one the pattern takes.
    fn matches(&self, user: &crate::address::User) -> bool {
        match self {
            Self::Any => true,
            Self::Named(named) => named == user,
        }
    }
}

impl std::fmt::Display for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Named(user) => user.fmt(f),
        }
    }
}

/// How an upstream treats repository paths, which decides what a pattern matches there.
///
/// A client spells a repository's path, so for what a client can vary, its case and a `.git`
/// suffix, the default is the loose one: they make no difference. That is how the forges
/// are, and it is the safe guess about any other upstream: where two spellings do name two
/// repositories, a loose match only makes them share their rules, and where they name one,
/// a strict match would let one spelling past the rules written for the other. The strict
/// ones are claims about an upstream that is known to tell the spellings apart.
///
/// Whether a path starts at the login directory or at the root is not the client's to say:
/// the rewrite that maps its request says it. So there the default is the strict one, which
/// is what a plain git server does.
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
    /// The suffix is part of the name, so a rule for `x` doesn't reach `x.git`: for an
    /// upstream where both exist and are different repositories. A wildcard matches the
    /// suffix as it matches the rest of the name. A plain git server is no such upstream by
    /// itself: asked for `x`, it serves `x.git` if there is no `x`.
    Significant,

    /// The suffix makes no difference, as on the forges: `org/repo` and `org/repo.git` are the
    /// same repository.
    #[default]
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
    Exact {
        /// The glob for each segment of the path.
        globs: Vec1<SegmentGlob>,

        /// Whether the pattern ends in `.git`. It counts only if [`MatchOptions::git_suffix`]
        /// says so.
        git_suffix: bool,
    },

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

    /// The glob as it was written, wildcards included.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a string isn't a repository pattern.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The part before the path is malformed.
    #[error(transparent)]
    Address(#[from] crate::address::ParseError),

    /// Nothing follows the host.
    #[error("the repository path is empty")]
    EmptyPath,

    /// A path segment is neither a safe segment glob nor a final `**`. A `**` with `.git` after
    /// it isn't final.
    #[error("invalid path segment {0:?}")]
    Segment(String),
}

impl std::str::FromStr for Pattern {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, path) = crate::address::split_with(s, User::parse)?;
        let path = path.strip_suffix('/').unwrap_or(path);
        if path.is_empty() {
            return Err(ParseError::EmptyPath);
        }
        let globs = |fixed: &str| {
            if fixed.is_empty() {
                return Ok(Vec::new());
            }
            fixed
                .split('/')
                .map(|seg| {
                    SegmentGlob::parse(seg).ok_or_else(|| ParseError::Segment(seg.to_owned()))
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let prefix = match path.strip_suffix("**") {
            Some("") => Some(""),
            Some(fixed) => fixed.strip_suffix('/'),
            None => None,
        };
        let path = match prefix {
            Some(fixed) => PathPattern::Prefix(globs(fixed)?),
            None => {
                let (fixed, git_suffix) = match path.strip_suffix(".git") {
                    Some(fixed) => (fixed, true),
                    None => (path, false),
                };
                PathPattern::Exact {
                    globs: globs(fixed)?
                        .try_into()
                        .map_err(|_| ParseError::EmptyPath)?,
                    git_suffix,
                }
            }
        };
        Ok(Self { address, path })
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
        if !ours.user.matches(&theirs.user)
            || ours.host != theirs.host
            || ours.port != theirs.port
            || !root_fits
        {
            return false;
        }
        let segments: Vec<&str> = url.path.segments().collect();
        let fits = |(glob, seg): (&SegmentGlob, &&str)| {
            crate::glob::matches(glob.as_str(), seg, options.case)
        };
        match &self.path {
            PathPattern::Prefix(globs) => {
                segments.len() > globs.len() && globs.iter().zip(&segments).all(fits)
            }
            PathPattern::Exact { globs, git_suffix } => {
                let (last_glob, globs) = globs.split_last();
                let Some((last_seg, segments)) = segments.split_last() else {
                    return false;
                };
                if segments.len() != globs.len() {
                    return false;
                }
                // Where the suffix counts, it is part of the last segment's name, on both sides.
                let suffixed = |text: &str, suffix: bool| {
                    if suffix && options.git_suffix == GitSuffix::Significant {
                        format!("{text}.git")
                    } else {
                        text.to_owned()
                    }
                };
                let last_glob = suffixed(last_glob.as_str(), *git_suffix);
                let last_seg = suffixed(last_seg, url.git_suffix);
                crate::glob::matches(&last_glob, &last_seg, options.case)
                    && globs.iter().zip(segments).all(fits)
            }
        }
    }
}

impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.address)?;
        match &self.path {
            PathPattern::Exact { globs, git_suffix } => {
                let (first, rest) = globs.split_first();
                f.write_str(first.as_str())?;
                for glob in rest {
                    write!(f, "/{}", glob.as_str())?;
                }
                if *git_suffix {
                    f.write_str(".git")?;
                }
            }
            PathPattern::Prefix(globs) => {
                for glob in globs {
                    write!(f, "{}/", glob.as_str())?;
                }
                f.write_str("**")?;
            }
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

    /// The options of an upstream that tells every spelling apart.
    const STRICT: crate::pattern::MatchOptions = crate::pattern::MatchOptions {
        case: crate::glob::Case::Sensitive,
        leading_slash: crate::pattern::LeadingSlash::Significant,
        git_suffix: crate::pattern::GitSuffix::Significant,
    };

    /// Matches `url` against `pattern` where every spelling is told apart.
    fn strict(pattern: &crate::Pattern, url: &crate::Url) -> bool {
        pattern.matches(url, STRICT)
    }

    #[test]
    fn single_segment_globs() {
        let p = pattern("git@github.com:myorg/*");
        assert!(strict(&p, &url("git@github.com:myorg/backend")));
        // Where the suffix counts, `x.git` is a name of its own, which the wildcard takes like any other.
        assert!(strict(&p, &url("git@github.com:myorg/backend.git")));
        let forge = crate::pattern::MatchOptions {
            git_suffix: crate::pattern::GitSuffix::Ignored,
            ..STRICT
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
    fn case_and_root_matter_where_they_are_said_to() {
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

        let any_case = crate::pattern::MatchOptions {
            case: crate::glob::Case::Insensitive,
            ..STRICT
        };
        assert!(p.matches(&other_case, any_case));
        assert!(!p.matches(&absolute, any_case));

        let any_root = crate::pattern::MatchOptions {
            leading_slash: crate::pattern::LeadingSlash::Ignored,
            ..STRICT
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
        let strict = STRICT;
        assert!(plain.matches(&bare, strict));
        assert!(
            !plain.matches(&dot_git, strict),
            "x.git can be another repository"
        );
        assert!(suffixed.matches(&dot_git, strict));
        assert!(!suffixed.matches(&bare, strict));
        let forge = crate::pattern::MatchOptions {
            git_suffix: crate::pattern::GitSuffix::Ignored,
            ..STRICT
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
    fn a_star_for_the_user_matches_any_user() {
        let any = pattern("*@h.example:x/*");
        assert!(strict(&any, &url("git@h.example:x/y")));
        assert!(strict(&any, &url("deploy@h.example:x/y")));
        // Everything else of the address still has to fit.
        assert!(!strict(&any, &url("git@other.example:x/y")));
        assert!(!strict(&any, &url("ssh://git@h.example:2222/~/x/y")));
        assert!(!strict(&any, &url("git@h.example:/x/y")));
        assert!(!strict(&any, &url("git@h.example:z/y")));
        assert!(strict(
            &pattern("ssh://*@h.example:2222/x/*"),
            &url("ssh://deploy@h.example:2222/x/y")
        ));
        // A named user matches that user alone.
        assert!(!strict(
            &pattern("git@h.example:x/*"),
            &url("deploy@h.example:x/y")
        ));
        // The star is the whole user or none of it, and only a pattern has one.
        for bad in ["g*@h.example:x", "**@h.example:x", "?@h.example:x"] {
            assert!(bad.parse::<crate::Pattern>().is_err(), "{bad}");
        }
        assert!("*@h.example:x/y".parse::<crate::Url>().is_err());
        assert!("*@h.example:x/*".parse::<crate::Prefix>().is_err());
    }

    #[test]
    fn display_round_trips() {
        for s in [
            "*@github.com:myorg/*",
            "ssh://*@h.example:2222/a/**",
            "git@github.com:myorg/*",
            "git@github.com:**",
            "git@gitlab.com:group/**",
            "git@h.example:/srv/*",
            "git@h.example:a/*.git",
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
            // `**` already takes names with the suffix, so `.git` after it has nothing to say.
            "git@github.com:a/**.git",
            "git@github.com:**.git",
            "git@github.com:.git",
            "git@github.com:a/../*",
            "git@github.com:-*",
            "git@github.com:a//b",
            "github.com:*",
        ] {
            assert!(s.parse::<crate::Pattern>().is_err(), "{s}");
        }
    }
}
