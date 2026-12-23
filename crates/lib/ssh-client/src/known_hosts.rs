//! A `known_hosts` file's entries, read in advance and matched in memory.

/// The entries of a `known_hosts` file.
#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    /// The entries, in file order.
    entries: Vec<ssh_key::known_hosts::Entry>,
}

/// A `known_hosts` line that didn't parse, and was left out.
#[derive(Debug, thiserror::Error)]
#[error("line {line}: {error}")]
pub struct SkippedLine {
    /// The line's number, counted from 1.
    pub line: std::num::NonZeroUsize,

    /// Why it didn't parse.
    pub error: ssh_key::Error,
}

/// What `known_hosts` says about a host's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStanding {
    /// It lists the key for the host.
    Known,

    /// It lists no key of that type for the host.
    Unknown,

    /// It lists another key of the same type for the host.
    Changed,

    /// It marks the key `@revoked`.
    Revoked,
}

impl KnownHosts {
    /// Parses the text of a `known_hosts` file. Lines that don't parse are left out, as
    /// OpenSSH leaves them out, and listed.
    pub fn parse(text: &str) -> (Self, Vec<SkippedLine>) {
        let mut entries = Vec::new();
        let mut skipped = Vec::new();
        for (line, text) in std::iter::successors(Some(std::num::NonZeroUsize::MIN), |line| {
            line.checked_add(1)
        })
        .zip(text.lines())
        {
            let text = text.split_once('#').map_or(text, |(text, _)| text).trim();
            if text.is_empty() {
                continue;
            }
            match text.parse() {
                Ok(entry) => entries.push(entry),
                Err(error) => skipped.push(SkippedLine { line, error }),
            }
        }
        (Self { entries }, skipped)
    }

    /// The types of the keys the entries list for the host `host` on `port`, revoked ones
    /// and those of certificate authorities left out.
    pub fn algorithms(&self, host: &str, port: std::num::NonZeroU16) -> Vec<ssh_key::Algorithm> {
        let name = entry_name(host, port);
        let listed = self
            .entries
            .iter()
            .filter(|entry| entry.marker().is_none() && matches_host(entry.host_patterns(), &name));
        listed.map(|entry| entry.public_key().algorithm()).collect()
    }

    /// What the entries say about `key` for the host `host` on `port`.
    pub fn standing(
        &self,
        host: &str,
        port: std::num::NonZeroU16,
        key: &ssh_key::PublicKey,
    ) -> KeyStanding {
        let name = entry_name(host, port);
        let mut standing = KeyStanding::Unknown;
        for entry in &self.entries {
            if !matches_host(entry.host_patterns(), &name) {
                continue;
            }
            let same_key = entry.public_key().key_data() == key.key_data();
            match entry.marker() {
                Some(ssh_key::known_hosts::Marker::Revoked) if same_key => {
                    return KeyStanding::Revoked;
                }
                Some(_) => {}
                None if same_key => standing = KeyStanding::Known,
                None if entry.public_key().algorithm() == key.algorithm()
                    && standing == KeyStanding::Unknown =>
                {
                    standing = KeyStanding::Changed;
                }
                None => {}
            }
        }
        standing
    }
}

/// The name `known_hosts` has for the host `host` on `port`: `host`, or `[host]:port` for a
/// port that isn't SSH's own.
fn entry_name(host: &str, port: std::num::NonZeroU16) -> String {
    if port.get() == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Whether `patterns` match the host `name`, `host` or `[host]:port`.
fn matches_host(patterns: &ssh_key::known_hosts::HostPatterns, name: &str) -> bool {
    match patterns {
        ssh_key::known_hosts::HostPatterns::Patterns(patterns) => {
            let mut matched = false;
            for pattern in patterns {
                if let Some(negated) = pattern.strip_prefix('!') {
                    if matches_glob(negated, name) {
                        return false;
                    }
                } else if matches_glob(pattern, name) {
                    matched = true;
                }
            }
            matched
        }
        ssh_key::known_hosts::HostPatterns::HashedName { salt, hash } => {
            use hmac::KeyInit as _;
            use hmac::Mac as _;
            hmac::Hmac::<sha1::Sha1>::new_from_slice(salt)
                .is_ok_and(|mac| mac.chain_update(name).verify_slice(hash).is_ok())
        }
    }
}

/// Whether `text` matches `pattern`, where `*` stands for any run of characters and `?` for any
/// one, ignoring ASCII case.
fn matches_glob(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    // Where the last `*` was, and the text position it has been stretched to.
    let mut star: Option<(usize, usize)> = None;
    let (mut p, mut t) = (0, 0);
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || c.eq_ignore_ascii_case(&text[t]) => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    star = Some((star_p, star_t + 1));
                    p = star_p + 1;
                    t = star_t + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    /// A host key.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// Another host key of the same type.
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf";

    /// Parses an OpenSSH public key line.
    fn key(line: &str) -> ssh_key::PublicKey {
        ssh_key::PublicKey::from_openssh(line).unwrap()
    }

    /// The standing of `presented` for `host` on `port`, under a file with `text`.
    fn standing(text: &str, host: &str, port: u16, presented: &str) -> super::KeyStanding {
        let (known_hosts, skipped) = super::KnownHosts::parse(text);
        assert!(skipped.is_empty(), "{skipped:?}");
        let port = std::num::NonZeroU16::new(port).unwrap();
        known_hosts.standing(host, port, &key(presented))
    }

    #[test]
    fn plain_names_and_ports() {
        let text = indoc::formatdoc! {"
            # hosts
            git.example {KEY}
            [git.example]:2222 {OTHER}

        "};
        assert_eq!(
            standing(&text, "git.example", 22, KEY),
            super::KeyStanding::Known
        );
        assert_eq!(
            standing(&text, "git.example", 2222, OTHER),
            super::KeyStanding::Known
        );
        assert_eq!(
            standing(&text, "elsewhere.example", 22, KEY),
            super::KeyStanding::Unknown
        );
        assert_eq!(
            standing(&text, "git.example", 22, OTHER),
            super::KeyStanding::Changed
        );
    }

    #[test]
    fn several_keys_for_a_host() {
        let text = indoc::formatdoc! {"
            git.example {OTHER}
            git.example {KEY}
        "};
        assert_eq!(
            standing(&text, "git.example", 22, KEY),
            super::KeyStanding::Known
        );
    }

    #[test]
    fn patterns() {
        let text = format!("*.example,!bad.example,Git.Other {KEY}\n");
        assert_eq!(
            standing(&text, "git.example", 22, KEY),
            super::KeyStanding::Known
        );
        assert_eq!(
            standing(&text, "git.other", 22, KEY),
            super::KeyStanding::Known
        );
        assert_eq!(
            standing(&text, "bad.example", 22, KEY),
            super::KeyStanding::Unknown
        );
        assert!(super::matches_glob("g?t.*", "git.example"));
        assert!(!super::matches_glob("g?t.*", "gt.example"));
        assert!(super::matches_glob("*", ""));
        assert!(super::matches_glob("a*b*c", "aXbYbZc"));
        assert!(!super::matches_glob("a*b", "aXbY"));
    }

    #[test]
    fn hashed_names() {
        // `ssh-keygen -H` output for `git.example`, with the salt and hash this test computes.
        use base64ct::Encoding as _;
        use hmac::KeyInit as _;
        use hmac::Mac as _;
        let salt = b"0123456789abcdefghij";
        let hash = hmac::Hmac::<sha1::Sha1>::new_from_slice(salt)
            .unwrap()
            .chain_update("git.example")
            .finalize()
            .into_bytes();
        let text = format!(
            "|1|{}|{} {KEY}\n",
            base64ct::Base64::encode_string(salt),
            base64ct::Base64::encode_string(&hash)
        );
        assert_eq!(
            standing(&text, "git.example", 22, KEY),
            super::KeyStanding::Known
        );
        assert_eq!(
            standing(&text, "other.example", 22, KEY),
            super::KeyStanding::Unknown
        );
    }

    #[test]
    fn markers() {
        let text = indoc::formatdoc! {"
            git.example {KEY}
            @revoked git.example {KEY}
        "};
        assert_eq!(
            standing(&text, "git.example", 22, KEY),
            super::KeyStanding::Revoked
        );
        let text = format!("@cert-authority git.example {KEY}\n");
        assert_eq!(
            standing(&text, "git.example", 22, KEY),
            super::KeyStanding::Unknown
        );
    }

    #[test]
    fn bad_lines_are_skipped() {
        let text = indoc::formatdoc! {"
            garbage
            git.example {KEY}
        "};
        let (known_hosts, skipped) = super::KnownHosts::parse(&text);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].line.get(), 1);
        assert_eq!(
            known_hosts.standing(
                "git.example",
                std::num::NonZeroU16::new(22).unwrap(),
                &key(KEY)
            ),
            super::KeyStanding::Known
        );
    }
}
