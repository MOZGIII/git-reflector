//! The part of a repository URL that names the SSH endpoint: user, host, port, and where the
//! path starts from.

use mitsein::prelude::*;

/// The port SSH uses when a URL names none.
pub const DEFAULT_PORT: std::num::NonZeroU16 = std::num::NonZeroU16::new(22).unwrap();

/// A user name to log in as on an upstream host.
///
/// Letters, digits, `.`, `_` and `-`, not starting with `-`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct User(String);

impl User {
    /// Checks `s` and wraps it.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let first = s.chars().next()?;
        let valid = first != '-'
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        valid.then(|| Self(s.to_owned()))
    }

    /// The user name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An upstream host: a DNS name, an IPv4 address, or an IPv6 address in brackets.
///
/// Kept in lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Host(String);

impl Host {
    /// Checks `s` and wraps it in lower case.
    fn parse(s: &str) -> Option<Self> {
        // An IPv6 address has many spellings; kept in its canonical one, each names one host.
        if let Some(inner) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let ip = inner.parse::<std::net::Ipv6Addr>().ok()?;
            return Some(Self(format!("[{ip}]")));
        }
        let valid = s.split('.').all(|label| {
            label.chars().next().is_some_and(|c| c != '-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        });
        valid.then(|| Self(s.to_ascii_lowercase()))
    }

    /// The host as it appears in a URL, IPv6 brackets included.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The host name or address to connect to, without IPv6 brackets.
    pub fn connect_name(&self) -> &str {
        self.0
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.0)
    }
}

/// A string that is neither a DNS name nor an IP address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid host {0:?}")]
pub struct ParseHostError(pub String);

/// An address is a host as it is: an IPv6 one in its brackets.
impl From<std::net::IpAddr> for Host {
    fn from(ip: std::net::IpAddr) -> Self {
        match ip {
            std::net::IpAddr::V4(ip) => Self(ip.to_string()),
            std::net::IpAddr::V6(ip) => Self(format!("[{ip}]")),
        }
    }
}

impl std::str::FromStr for Host {
    type Err = ParseHostError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ParseHostError(s.to_owned()))
    }
}

impl std::fmt::Display for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a repository path starts from on the upstream host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathRoot {
    /// The upstream user's login directory: `host:path`, `host:~/path` or
    /// `ssh://host/~/path`.
    Home,

    /// The root of the upstream file system: `host:/path` or `ssh://host/path`.
    Absolute,
}

/// Why a string doesn't start with an address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The text has neither URL form: the `@`, the `:` or the `/` before the path is missing.
    #[error(
        "expected user@host:path or ssh://user@host[:port]/path (git+ssh:// and ssh+git:// \
         are read as ssh://)"
    )]
    Syntax,

    /// The user name has characters a user name can't have.
    #[error("invalid user name {0:?}")]
    User(String),

    /// The host is neither a DNS name nor an IP address.
    #[error("invalid host {0:?}")]
    Host(String),

    /// The port isn't a number from 1 to 65535.
    #[error("invalid port {0:?}")]
    Port(String),
}

/// Where repositories live: the SSH endpoint, the user to log in as, and where paths start from.
///
/// A URL's address has a user; a pattern's has what [`crate::pattern::User`] says of one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address<Login = User> {
    /// The user to log in as.
    pub user: Login,

    /// The host to connect to.
    pub host: Host,

    /// The port to connect to.
    pub port: std::num::NonZeroU16,

    /// Where repository paths start from.
    pub root: PathRoot,
}

/// The URL up to where the path starts, in the shortest git remote form that keeps the port
/// and the root.
impl<Login: std::fmt::Display> std::fmt::Display for Address<Login> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            user,
            host,
            port,
            root,
        } = self;
        match (*port == DEFAULT_PORT, root) {
            (true, PathRoot::Home) => write!(f, "{user}@{host}:"),
            (true, PathRoot::Absolute) => write!(f, "{user}@{host}:/"),
            (false, PathRoot::Home) => write!(f, "ssh://{user}@{host}:{port}/~/"),
            (false, PathRoot::Absolute) => write!(f, "ssh://{user}@{host}:{port}/"),
        }
    }
}

impl Address {
    /// Every way a git remote can spell this address, up to where the path starts: the scp
    /// form on the default port, and the `ssh://` form. When `leading_slash` says the root
    /// doesn't matter, the spellings for the other root name the same repositories, so they are
    /// in too.
    pub fn spellings(&self, leading_slash: crate::pattern::LeadingSlash) -> Vec1<String> {
        match leading_slash {
            crate::pattern::LeadingSlash::Significant => self.root_spellings(self.root),
            crate::pattern::LeadingSlash::Ignored => {
                let mut spellings = self.root_spellings(PathRoot::Home);
                spellings.extend(self.root_spellings(PathRoot::Absolute));
                spellings
            }
        }
    }

    /// Every way a git remote can spell this address with paths starting from `root`.
    fn root_spellings(&self, root: PathRoot) -> Vec1<String> {
        let Self {
            user, host, port, ..
        } = self;
        let (scp_root, ssh_root) = match root {
            PathRoot::Home => ("", "~/"),
            PathRoot::Absolute => ("/", ""),
        };
        if *port == DEFAULT_PORT {
            let mut spellings = Vec1::from_one(format!("{user}@{host}:{scp_root}"));
            spellings.push(format!("ssh://{user}@{host}/{ssh_root}"));
            spellings
        } else {
            Vec1::from_one(format!("ssh://{user}@{host}:{port}/{ssh_root}"))
        }
    }
}

/// Splits a URL in either git remote form into its address and the rest, with the `/` or `~/`
/// that gave the root taken off.
pub(crate) fn split(s: &str) -> Result<(Address, &str), ParseError> {
    split_with(s, User::parse)
}

/// Splits as [`split`] does, with the user read by `parse_user`.
pub(crate) fn split_with<Login>(
    s: &str,
    parse_user: impl FnOnce(&str) -> Option<Login>,
) -> Result<(Address<Login>, &str), ParseError> {
    // git takes `git+ssh://` and `ssh+git://` for `ssh://`, as older spellings of it.
    let ssh_url = ["ssh://", "git+ssh://", "ssh+git://"]
        .iter()
        .find_map(|scheme| s.strip_prefix(scheme));
    let (user, host, port, root, path) = if let Some(rest) = ssh_url {
        let (authority, path) = rest.split_once('/').ok_or(ParseError::Syntax)?;
        let (user, host_port) = authority.split_once('@').ok_or(ParseError::Syntax)?;
        let (host, port) = split_host(host_port);
        let port = match port {
            "" => DEFAULT_PORT,
            port => port
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .ok_or_else(|| ParseError::Port(port.to_owned()))?,
        };
        let (root, path) = match path.strip_prefix("~/") {
            Some(path) => (PathRoot::Home, path),
            None => (PathRoot::Absolute, path),
        };
        (user, host, port, root, path)
    } else {
        let (user, rest) = s.split_once('@').ok_or(ParseError::Syntax)?;
        let (host, rest) = split_host(rest);
        let path = rest.strip_prefix(':').ok_or(ParseError::Syntax)?;
        let (root, path) = match path.strip_prefix('/') {
            Some(path) => (PathRoot::Absolute, path),
            None => (PathRoot::Home, path.strip_prefix("~/").unwrap_or(path)),
        };
        (user, host, DEFAULT_PORT, root, path)
    };
    let user = parse_user(user).ok_or_else(|| ParseError::User(user.to_owned()))?;
    let host = Host::parse(host).ok_or_else(|| ParseError::Host(host.to_owned()))?;
    let address = Address {
        user,
        host,
        port,
        root,
    };
    Ok((address, path))
}

/// Splits `s` after its host: a bracketed IPv6 address, or everything up to the first `:`.
fn split_host(s: &str) -> (&str, &str) {
    let end = if s.starts_with('[') {
        s.find(']').map_or(s.len(), |i| i + 1)
    } else {
        s.find(':').unwrap_or(s.len())
    };
    s.split_at(end)
}

/// Whether `seg` is a safe path segment: it starts with a letter, a digit or `_`, and has only
/// letters, digits, `.`, `_` and `-`.
///
/// That rules out `.`, `..`, hidden names, and anything an upstream could read as an option.
pub(crate) fn valid_segment(seg: &str) -> bool {
    let mut chars = seg.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_address_is_a_host_as_one_is_parsed() {
        for ip in ["192.0.2.7", "2001:db8::1", "::1"] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            let spelled = match ip {
                std::net::IpAddr::V4(ip) => ip.to_string(),
                std::net::IpAddr::V6(ip) => format!("[{ip}]"),
            };
            let host = super::Host::from(ip);
            assert_eq!(host, spelled.parse::<super::Host>().unwrap(), "{ip}");
        }
    }

    /// The address of the URL `s`, which the test expects to be valid.
    fn address(s: &str) -> crate::Address {
        s.parse::<crate::Url>().unwrap().address
    }

    #[test]
    fn the_older_spellings_of_the_ssh_scheme_are_the_same_address() {
        let plain = address("ssh://git@h.example:2222/srv/x");
        for scheme in ["git+ssh", "ssh+git"] {
            assert_eq!(
                address(&format!("{scheme}://git@h.example:2222/srv/x")),
                plain
            );
        }
        // Another scheme is none the reflector takes.
        for other in [
            "https://h.example/x",
            "git://h.example/x",
            "git+https://h.example/x",
        ] {
            assert!(other.parse::<crate::Url>().is_err(), "{other}");
        }
    }

    #[test]
    fn address_spellings() {
        let strict = crate::pattern::LeadingSlash::Significant;
        assert_eq!(
            address("git@h.example:x").spellings(strict),
            ["git@h.example:", "ssh://git@h.example/~/"]
        );
        assert_eq!(
            address("ssh://git@h.example/srv/x").spellings(strict),
            ["git@h.example:/", "ssh://git@h.example/"]
        );
        assert_eq!(
            address("ssh://git@h.example:2222/x").spellings(strict),
            ["ssh://git@h.example:2222/"]
        );
        assert_eq!(
            address("git@github.com:x").spellings(crate::pattern::LeadingSlash::Ignored),
            [
                "git@github.com:",
                "ssh://git@github.com/~/",
                "git@github.com:/",
                "ssh://git@github.com/",
            ]
        );
        // Each spelling, with a path after it, parses back to the same address.
        for spelling in address("ssh://git@[::1]:2222/~/x").spellings(strict) {
            assert_eq!(
                address(&format!("{spelling}x")),
                address("ssh://git@[::1]:2222/~/x")
            );
        }
    }

    #[test]
    fn hosts() {
        assert_eq!(
            "GitHub.com".parse::<super::Host>().unwrap().as_str(),
            "github.com"
        );
        assert!("[::1]".parse::<super::Host>().is_ok());
        for bad in ["", "a..b", "-a", "a/b", "[nope]", "a:22"] {
            assert!(bad.parse::<super::Host>().is_err(), "{bad}");
        }
    }
}
