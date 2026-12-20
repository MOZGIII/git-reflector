//! What the reflector's SSH server and its SSH client share: the algorithms they prefer and how
//! they keep connections alive.

/// How often a peer that sends nothing is asked whether it is still there.
pub const KEEPALIVE_INTERVAL: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap();

/// How many keepalives in a row may go unanswered before the connection is dropped.
pub const KEEPALIVE_MAX: usize = 4;

/// Which SSH key exchanges the reflector takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchangePolicy {
    /// Post-quantum hybrids first, then classical ones for peers without them.
    #[default]
    PostQuantumFirst,

    /// Post-quantum hybrids only: a peer without one can't connect.
    PostQuantumOnly,
}

/// The post-quantum hybrid key exchanges, most preferred first.
const POST_QUANTUM_KEX: [russh::kex::Name; 5] = [
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::SNTRUP761X25519_SHA512,
    russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
    russh::kex::MLKEM768NISTP256_SHA256,
    russh::kex::MLKEM1024NISTP384_SHA384,
];

/// The preferred algorithms for `key_exchange`: russh's defaults, with every post-quantum hybrid
/// key exchange first, and the classical ones after them or not at all. The markers russh lists
/// among the key exchanges, for extension negotiation and strict key exchange, stay either way.
pub fn preferred_algorithms(key_exchange: KeyExchangePolicy) -> russh::Preferred {
    let is_marker = |name: &russh::kex::Name| {
        let name = name.as_ref();
        name.starts_with("ext-info-") || name.starts_with("kex-strict-")
    };
    let others = russh::Preferred::DEFAULT
        .kex
        .iter()
        .filter(|name| !POST_QUANTUM_KEX.contains(name))
        .filter(|name| match key_exchange {
            KeyExchangePolicy::PostQuantumFirst => true,
            KeyExchangePolicy::PostQuantumOnly => is_marker(name),
        })
        .copied();
    let kex: Vec<russh::kex::Name> = POST_QUANTUM_KEX.into_iter().chain(others).collect();
    russh::Preferred {
        kex: kex.into(),
        ..russh::Preferred::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    /// The key exchanges offered for `key_exchange`, by name.
    fn offered(key_exchange: super::KeyExchangePolicy) -> Vec<String> {
        super::preferred_algorithms(key_exchange)
            .kex
            .iter()
            .map(|name| AsRef::<str>::as_ref(name).to_owned())
            .collect()
    }

    #[test]
    fn post_quantum_first() {
        let kex = offered(super::KeyExchangePolicy::PostQuantumFirst);
        let at = |name: &str| kex.iter().position(|offered| offered == name);
        assert_eq!(at("mlkem768x25519-sha256"), Some(0));
        let classical = at("curve25519-sha256").unwrap();
        assert!(at("sntrup761x25519-sha512").unwrap() < classical);
        assert!(at("mlkem1024nistp384-sha384").unwrap() < classical);
        assert!(at("kex-strict-s-v00@openssh.com").is_some());
    }

    #[test]
    fn post_quantum_only() {
        let kex = offered(super::KeyExchangePolicy::PostQuantumOnly);
        let has = |name: &str| kex.iter().any(|offered| offered == name);
        assert_eq!(kex[0], "mlkem768x25519-sha256");
        for classical in [
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group14-sha256",
        ] {
            assert!(!has(classical), "{classical}");
        }
        // Strict key exchange, against prefix truncation, stays on.
        assert!(has("kex-strict-c-v00@openssh.com"));
        assert!(has("kex-strict-s-v00@openssh.com"));
    }
}
