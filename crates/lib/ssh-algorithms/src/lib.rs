//! The SSH algorithms the reflector prefers, on both its sides, in the SSH library's terms.

/// The post-quantum hybrid key exchanges, most preferred first: ML-KEM-1024 with P-384, the
/// pair the CNSA 2.0 suite has, and then those that lean on a 256-bit curve for their classical
/// half, which are what an OpenSSH peer has.
const POST_QUANTUM_KEX: [russh::kex::Name; 5] = [
    russh::kex::MLKEM1024NISTP384_SHA384,
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::SNTRUP761X25519_SHA512,
    russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
    russh::kex::MLKEM768NISTP256_SHA256,
];

/// The classical key exchanges over the curves the CNSA suites have, P-384 and P-521, which
/// come before the others for a peer without a post-quantum hybrid.
const LARGE_CURVE_KEX: [russh::kex::Name; 2] = [
    russh::kex::ECDH_SHA2_NISTP384,
    russh::kex::ECDH_SHA2_NISTP521,
];

/// The ciphers, most preferred first: those with 256-bit keys only, AES before ChaCha20.
const CIPHERS: [russh::cipher::Name; 3] = [
    russh::cipher::AES_256_GCM,
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_CTR,
];

/// The preferred algorithms for `key_exchange`: russh's defaults, with every post-quantum hybrid
/// key exchange first, and the classical ones after them, those over the larger curves
/// first, or not at all, and with the ciphers that have 256-bit keys. The markers russh lists among the key exchanges, for extension
/// negotiation and strict key exchange, stay either way.
pub fn preferred(key_exchange: gr_ssh_core::KeyExchangePolicy) -> russh::Preferred {
    let is_marker = |name: &russh::kex::Name| {
        let name = name.as_ref();
        name.starts_with("ext-info-") || name.starts_with("kex-strict-")
    };
    let listed = |name: &&russh::kex::Name| {
        POST_QUANTUM_KEX.contains(name) || LARGE_CURVE_KEX.contains(name)
    };
    let others = LARGE_CURVE_KEX
        .iter()
        .chain(
            russh::Preferred::DEFAULT
                .kex
                .iter()
                .filter(|name| !listed(name)),
        )
        .filter(|name| match key_exchange {
            gr_ssh_core::KeyExchangePolicy::PostQuantumFirst => true,
            gr_ssh_core::KeyExchangePolicy::PostQuantumOnly => is_marker(name),
        })
        .copied();
    let kex: Vec<russh::kex::Name> = POST_QUANTUM_KEX.into_iter().chain(others).collect();
    russh::Preferred {
        kex: kex.into(),
        cipher: std::borrow::Cow::Borrowed(&CIPHERS),
        ..russh::Preferred::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    /// The key exchanges offered for `key_exchange`, by name.
    fn offered(key_exchange: gr_ssh_core::KeyExchangePolicy) -> Vec<String> {
        super::preferred(key_exchange)
            .kex
            .iter()
            .map(|name| AsRef::<str>::as_ref(name).to_owned())
            .collect()
    }

    #[test]
    fn post_quantum_first() {
        let kex = offered(gr_ssh_core::KeyExchangePolicy::PostQuantumFirst);
        let at = |name: &str| kex.iter().position(|offered| offered == name);
        // The pair the CNSA 2.0 suite has comes first, and then what OpenSSH has.
        assert_eq!(at("mlkem1024nistp384-sha384"), Some(0));
        assert_eq!(at("mlkem768x25519-sha256"), Some(1));
        let classical = at("curve25519-sha256").unwrap();
        assert!(at("sntrup761x25519-sha512").unwrap() < classical);
        // Of the classical ones, those over the larger curves come first.
        assert!(at("ecdh-sha2-nistp384").unwrap() < classical);
        assert!(at("ecdh-sha2-nistp521").unwrap() < classical);
        assert_eq!(at("ecdh-sha2-nistp256"), None);
        // No Diffie-Hellman over a finite field is offered, of any group.
        assert!(!kex.iter().any(|name| name.starts_with("diffie-hellman")));
        assert!(at("kex-strict-s-v00@openssh.com").is_some());
    }

    #[test]
    fn post_quantum_only() {
        let kex = offered(gr_ssh_core::KeyExchangePolicy::PostQuantumOnly);
        let has = |name: &str| kex.iter().any(|offered| offered == name);
        assert_eq!(kex[0], "mlkem1024nistp384-sha384");
        for classical in [
            "curve25519-sha256",
            "ecdh-sha2-nistp384",
            "diffie-hellman-group14-sha256",
        ] {
            assert!(!has(classical), "{classical}");
        }
        // Strict key exchange, against prefix truncation, stays on.
        assert!(has("kex-strict-c-v00@openssh.com"));
        assert!(has("kex-strict-s-v00@openssh.com"));
    }

    #[test]
    fn ciphers_have_256_bit_keys() {
        let preferred = super::preferred(gr_ssh_core::KeyExchangePolicy::PostQuantumFirst);
        let ciphers: Vec<&str> = preferred.cipher.iter().map(AsRef::as_ref).collect();
        assert_eq!(
            ciphers,
            [
                "aes256-gcm@openssh.com",
                "chacha20-poly1305@openssh.com",
                "aes256-ctr"
            ]
        );
    }
}
