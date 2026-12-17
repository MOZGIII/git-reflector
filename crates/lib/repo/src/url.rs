//! Concrete repository URLs.

/// A repository on an upstream host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Url {
    /// The user to log in as.
    pub user: crate::User,

    /// The host to connect to.
    pub host: crate::Host,

    /// The port to connect to.
    pub port: std::num::NonZeroU16,

    /// Where the path starts from.
    pub root: crate::Root,

    /// The repository path.
    pub path: Path,

    /// Whether the path was given with a `.git` suffix.
    ///
    /// Matching ignores it, but a plain git server can't find `x.git` as `x`, so the request
    /// upstream keeps it.
    pub git_suffix: bool,
}

/// A repository path: one or more safe segments joined with `/`, without a leading or trailing
/// `/` and without a `.git` suffix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path(String);

impl Path {
    /// The path, segments joined with `/`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path segments.
    pub fn segments(&self) -> std::str::Split<'_, char> {
        self.0.split('/')
    }
}

impl std::fmt::Display for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a string isn't a repository URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseUrlError {
    /// The part before the path is malformed.
    #[error(transparent)]
    Address(#[from] crate::ParseAddressError),

    /// Nothing names a repository after the host.
    #[error("the repository path is empty")]
    EmptyPath,

    /// A path segment isn't safe to pass upstream.
    #[error("invalid path segment {0:?}")]
    Segment(String),
}

impl std::str::FromStr for Url {
    type Err = ParseUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts = crate::address::split(s)?;
        let path = parts.path.strip_suffix('/').unwrap_or(parts.path);
        let (path, git_suffix) = match path.strip_suffix(".git") {
            Some(path) => (path, true),
            None => (path, false),
        };
        if path.is_empty() {
            return Err(ParseUrlError::EmptyPath);
        }
        if let Some(seg) = path
            .split('/')
            .find(|seg| !crate::address::valid_segment(seg))
        {
            return Err(ParseUrlError::Segment(seg.to_owned()));
        }
        Ok(Self {
            user: parts.user,
            host: parts.host,
            port: parts.port,
            root: parts.root,
            path: Path(path.to_owned()),
            git_suffix,
        })
    }
}

impl Url {
    /// The path to ask the upstream git server for.
    pub fn upstream_path(&self) -> String {
        let root = match self.root {
            crate::Root::Home => "",
            crate::Root::Absolute => "/",
        };
        let suffix = if self.git_suffix { ".git" } else { "" };
        format!("{root}{}{suffix}", self.path)
    }
}

/// The canonical spelling, without a `.git` suffix.
impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::address::fmt_prefix(f, &self.user, &self.host, self.port, self.root)?;
        write!(f, "{}", self.path)
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s`, which the test expects to be valid.
    fn url(s: &str) -> crate::Url {
        s.parse().unwrap()
    }

    #[test]
    fn scp_form() {
        let u = url("git@GitHub.com:myorg/backend.git");
        assert_eq!(u.user.as_str(), "git");
        assert_eq!(u.host.as_str(), "github.com");
        assert_eq!(u.port, crate::DEFAULT_PORT);
        assert_eq!(u.root, crate::Root::Home);
        assert_eq!(u.path.as_str(), "myorg/backend");
        assert!(u.git_suffix);
        assert_eq!(u.upstream_path(), "myorg/backend.git");
        assert_eq!(u.to_string(), "git@github.com:myorg/backend");
    }

    #[test]
    fn ssh_form() {
        let u = url("ssh://git@git.corp.example:2222/team/sub/proj");
        assert_eq!(u.host.as_str(), "git.corp.example");
        assert_eq!(u.port.get(), 2222);
        assert_eq!(u.root, crate::Root::Absolute);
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
        assert_eq!(u.host.as_str(), "[2001:db8::1]");
        assert_eq!(u.host.connect_name(), "2001:db8::1");
        assert_eq!(u.port.get(), 2222);
        assert_eq!(url("git@[::1]:x").host.as_str(), "[::1]");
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
}
