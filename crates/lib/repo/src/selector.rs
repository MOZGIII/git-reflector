//! Selectors of upstream hosts, for settings that apply per host.

/// An upstream host, or one port of it: `host`, `host:port`, `[v6]` or `[v6]:port`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostSelector {
    /// The host, whatever the user and the path.
    pub host: crate::Host,

    /// The port, or none for every port of the host.
    pub port: Option<std::num::NonZeroU16>,
}

/// Why a string isn't a host selector.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseHostSelectorError {
    /// The host is invalid.
    #[error(transparent)]
    Host(#[from] crate::ParseHostError),

    /// The port isn't a number from 1 to 65535.
    #[error("invalid port {0:?}")]
    Port(String),
}

impl std::str::FromStr for HostSelector {
    type Err = ParseHostSelectorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // An IPv6 address keeps its colons inside the brackets.
        let split = match s.rfind(']') {
            Some(end) => s[end..].find(':').map(|i| end + i),
            None => s.find(':'),
        };
        let (host, port) = match split {
            Some(i) => (&s[..i], Some(&s[i + 1..])),
            None => (s, None),
        };
        let port = port
            .map(|port| {
                port.parse()
                    .map_err(|_| ParseHostSelectorError::Port(port.to_owned()))
            })
            .transpose()?;
        Ok(Self {
            host: host.parse()?,
            port,
        })
    }
}

impl std::fmt::Display for HostSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(port) => write!(f, "{}:{port}", self.host),
            None => write!(f, "{}", self.host),
        }
    }
}

impl HostSelector {
    /// The value `map` holds for `address`'s host: the one for its exact port if there is one,
    /// else the one for the whole host.
    pub fn lookup<'a, V>(
        map: &'a std::collections::HashMap<Self, V>,
        address: &crate::Address,
    ) -> Option<&'a V> {
        let mut selector = Self {
            host: address.host.clone(),
            port: Some(address.port),
        };
        map.get(&selector).or_else(|| {
            selector.port = None;
            map.get(&selector)
        })
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s`, which the test expects to be valid.
    fn selector(s: &str) -> crate::HostSelector {
        s.parse().unwrap()
    }

    #[test]
    fn parses() {
        assert_eq!(selector("GitHub.com").to_string(), "github.com");
        assert_eq!(selector("h.example:2222").port.map(|p| p.get()), Some(2222));
        assert_eq!(selector("[::1]").to_string(), "[::1]");
        assert_eq!(selector("[::1]:2222").to_string(), "[::1]:2222");
        for bad in ["", "h:", "h:0", "h:x", "h:99999", "::1", "[::1]x", "a/b:22"] {
            assert!(bad.parse::<crate::HostSelector>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_exact_port_wins() {
        let map: std::collections::HashMap<_, _> = [
            (selector("h.example"), "host"),
            (selector("h.example:2222"), "port"),
        ]
        .into();
        let address = |url: &str| url.parse::<crate::Url>().unwrap().address;
        let lookup = |url| crate::HostSelector::lookup(&map, &address(url)).copied();
        assert_eq!(lookup("ssh://git@h.example:2222/x"), Some("port"));
        assert_eq!(lookup("git@h.example:x"), Some("host"));
        assert_eq!(lookup("ssh://git@h.example:2200/x"), Some("host"));
        assert_eq!(lookup("git@other.example:x"), None);
    }
}
