//! Keys for tests.

/// A new Ed25519 key.
pub fn generate() -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
        .expect("generating an Ed25519 key")
}

/// A new key of ML-DSA-44 with Ed25519.
pub fn generate_post_quantum() -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::MlDsa44Ed25519)
        .expect("generating an ML-DSA-44 key")
}

/// `key` as configuration files and `known_hosts` spell it: `<algorithm> <base64>`.
pub fn line(key: &ssh_key::PublicKey) -> String {
    let text = key.to_openssh().expect("encoding a public key");
    text.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}
