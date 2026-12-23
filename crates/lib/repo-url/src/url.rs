//! Concrete repository URLs.

/// A repository on an upstream host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Url {
    /// Where the repository lives.
    pub address: crate::Address,

    /// Where the repository is on the host, less any `.git` suffix.
    pub path: Path,

    /// Whether the path was given with a `.git` suffix. It counts in matching only if
    /// [`MatchOptions::git_suffix`](crate::pattern::MatchOptions::git_suffix) says so.
    pub git_suffix: bool,
}

/// A repository path: one or more safe segments joined with `/`, without a leading or trailing
/// `/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path(String);

/// Why a string isn't a repository path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParsePathError {
    /// There are no segments.
    #[error("the repository path is empty")]
    Empty,

    /// A segment isn't safe to pass upstream.
    #[error("invalid path segment {0:?}")]
    Segment(String),
}

impl std::str::FromStr for Path {
    type Err = ParsePathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ParsePathError::Empty);
        }
        match s.split('/').find(|seg| !crate::address::valid_segment(seg)) {
            Some(seg) => Err(ParsePathError::Segment(seg.to_owned())),
            None => Ok(Self(s.to_owned())),
        }
    }
}

impl Path {
    /// Parses a path as a git remote spells it: an optional trailing `/`, then an optional
    /// `.git` suffix. Returns the path and whether the suffix was there.
    ///
    /// The suffix is one in any case, `.GIT` as much as `.git`: where a host takes paths
    /// regardless of case, `x.GIT` is the repository `x.git` is, and a suffix that was read as
    /// a part of the name would get it past a rule for `x`.
    pub fn parse_with_git_suffix(s: &str) -> Result<(Self, bool), ParsePathError> {
        /// The suffix as it is looked for, in the case git writes it in.
        const SUFFIX: &str = ".git";
        let s = s.strip_suffix('/').unwrap_or(s);
        // The split is where the suffix would begin, if that is a place a string can be split at.
        let split = s.len().checked_sub(SUFFIX.len());
        let (s, git_suffix) = match split.and_then(|at| s.split_at_checked(at)) {
            Some((rest, suffix)) if suffix.eq_ignore_ascii_case(SUFFIX) => (rest, true),
            _ => (s, false),
        };
        Ok((s.parse()?, git_suffix))
    }

    /// The path, segments joined with `/`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path segments.
    pub fn segments(&self) -> std::str::Split<'_, char> {
        self.0.split('/')
    }

    /// What follows the segments of `prefix` in this path, if it starts with them and goes on.
    pub fn strip_prefix(&self, prefix: &Self) -> Option<Self> {
        // The `/` after the prefix keeps it to whole segments, and what is left of a checked
        // path after one is a run of its segments, so it is a path whenever it isn't empty.
        let rest = self.0.strip_prefix(&prefix.0)?.strip_prefix('/')?;
        (!rest.is_empty()).then(|| Self(rest.to_owned()))
    }

    /// The segments of `self`, then those of `rest`.
    pub fn join(&self, rest: &Self) -> Self {
        Self(format!("{}/{}", self.0, rest.0))
    }
}

impl std::fmt::Display for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a string isn't a repository URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The part before the path is malformed.
    #[error(transparent)]
    Address(#[from] crate::address::ParseError),

    /// The path is malformed.
    #[error(transparent)]
    Path(#[from] ParsePathError),
}

impl std::str::FromStr for Url {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, path) = crate::address::split(s)?;
        let (path, git_suffix) = Path::parse_with_git_suffix(path)?;
        Ok(Self {
            address,
            path,
            git_suffix,
        })
    }
}

impl Url {
    /// The URL as it names one repository where a `.git` suffix counts: the canonical spelling,
    /// with the suffix if the URL was given with one.
    pub fn exact_spelling(&self) -> String {
        let suffix = if self.git_suffix { ".git" } else { "" };
        format!("{self}{suffix}")
    }

    /// The path to ask the upstream git server for.
    pub fn upstream_path(&self) -> String {
        let root = match self.address.root {
            crate::address::PathRoot::Home => "",
            crate::address::PathRoot::Absolute => "/",
        };
        let suffix = if self.git_suffix { ".git" } else { "" };
        format!("{root}{}{suffix}", self.path)
    }
}

/// The canonical spelling, without a `.git` suffix.
impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.address, self.path)
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s`, which the test expects to be valid.
    fn url(s: &str) -> crate::Url {
        s.parse().unwrap()
    }

    #[test]
    fn a_path_less_its_first_segments() {
        let path = |s: &str| s.parse::<super::Path>().unwrap();
        let rest = |whole: &str, prefix: &str| path(whole).strip_prefix(&path(prefix));
        assert_eq!(rest("a/b/c", "a"), Some(path("b/c")));
        assert_eq!(rest("a/b/c", "a/b"), Some(path("c")));
        // Whole segments only, and something has to be left.
        assert_eq!(rest("ab/c", "a"), None);
        assert_eq!(rest("a/b", "a/b"), None);
        assert_eq!(rest("a/b", "b"), None);
        assert_eq!(rest("a", "a/b"), None);
    }

    #[test]
    fn scp_form() {
        let u = url("git@GitHub.com:myorg/backend.git");
        assert_eq!(u.address.user.as_str(), "git");
        assert_eq!(u.address.host.as_str(), "github.com");
        assert_eq!(u.address.port, crate::address::DEFAULT_PORT);
        assert_eq!(u.address.root, crate::address::PathRoot::Home);
        assert_eq!(u.path.as_str(), "myorg/backend");
        assert!(u.git_suffix);
        assert_eq!(u.upstream_path(), "myorg/backend.git");
        assert_eq!(u.to_string(), "git@github.com:myorg/backend");
    }

    #[test]
    fn ssh_form() {
        let u = url("ssh://git@git.corp.example:2222/team/sub/proj");
        assert_eq!(u.address.host.as_str(), "git.corp.example");
        assert_eq!(u.address.port.get(), 2222);
        assert_eq!(u.address.root, crate::address::PathRoot::Absolute);
        assert_eq!(u.path.as_str(), "team/sub/proj");
        assert_eq!(u.upstream_path(), "/team/sub/proj");
        assert_eq!(
            u.to_string(),
            "ssh://git@git.corp.example:2222/team/sub/proj"
        );
    }

    #[test]
    fn roots() {
        let home = url("git@h.example:srv/x");
        let tilde = url("git@h.example:~/srv/x");
        let ssh_tilde = url("ssh://git@h.example/~/srv/x");
        assert_eq!(home, tilde);
        assert_eq!(home, ssh_tilde);
        assert_eq!(home.upstream_path(), "srv/x");

        let abs = url("git@h.example:/srv/x");
        assert_eq!(abs, url("ssh://git@h.example/srv/x"));
        assert_ne!(home, abs);
        assert_eq!(abs.upstream_path(), "/srv/x");
        assert_eq!(abs.to_string(), "git@h.example:/srv/x");

        let other_port = url("ssh://git@h.example:2222/~/x");
        assert_eq!(other_port.to_string(), "ssh://git@h.example:2222/~/x");
        assert_eq!(other_port.upstream_path(), "x");
    }

    #[test]
    fn ipv6_hosts() {
        let u = url("ssh://git@[2001:DB8::1]:2222/x");
        assert_eq!(u.address.host.as_str(), "[2001:db8::1]");
        assert_eq!(u.address.host.connect_name(), "2001:db8::1");
        assert_eq!(u.address.port.get(), 2222);
        assert_eq!(url("git@[::1]:x").address.host.as_str(), "[::1]");
    }

    #[test]
    fn rejects_bad_urls() {
        for s in [
            "github.com:a/b",
            "git@github.com",
            "git@github.com:",
            "git@github.com:.git",
            "git@github.com:../x",
            "git@github.com:a/./x",
            "git@github.com:a//x",
            "git@github.com:a/-x",
            "git@github.com:a/.hidden",
            "git@h:a/'b",
            "git@h:a b",
            "-oProxyCommand=x@h:a",
            "git@-h:a",
            "git@h/x:a",
            "git@[nope]:a",
            "ssh://git@h:99999/a",
            "ssh://git@h:0/a",
            "ssh://git@h:/a",
            "ssh://git@h",
            "ssh://h/a",
        ] {
            assert!(s.parse::<crate::Url>().is_err(), "{s}");
        }
    }

    #[test]
    fn the_git_suffix_is_one_in_any_case() {
        for spelling in ["x.git", "x.GIT", "x.Git", "x.git/", "x.gIt/"] {
            let (path, git_suffix) = super::Path::parse_with_git_suffix(spelling).unwrap();
            assert_eq!((path.as_str(), git_suffix), ("x", true), "{spelling}");
        }
        for spelling in ["x", "x.gitx", "xgit", "git", "é.gi"] {
            let (path, git_suffix) = super::Path::parse_with_git_suffix(spelling)
                .unwrap_or_else(|_| ("none".parse().unwrap(), false));
            assert!(!git_suffix, "{spelling}: {path:?}");
        }
        // The upstream is asked for the suffix as git spells it.
        assert_eq!(url("git@h.example:org/x.GIT").upstream_path(), "org/x.git");
    }

    #[test]
    fn the_exact_spelling_keeps_the_git_suffix() {
        let with: crate::Url = "git@git.example:team/x.git".parse().unwrap();
        let without: crate::Url = "git@git.example:team/x".parse().unwrap();
        assert_eq!(with.to_string(), without.to_string());
        assert_eq!(with.exact_spelling(), "git@git.example:team/x.git");
        assert_eq!(without.exact_spelling(), "git@git.example:team/x");
    }
}
