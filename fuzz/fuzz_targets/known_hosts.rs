//! `known_hosts` parsing and matching on any text: nothing panics.

#![no_main]

/// A host key to look up.
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

libfuzzer_sys::fuzz_target!(|text: &str| {
    let (known_hosts, _) = gr_upstream::KnownHosts::parse(text);
    let key = ssh_key::PublicKey::from_openssh(KEY).unwrap();
    for (host, port) in [("h.example", 22), ("h.example", 2222), ("::1", 22)] {
        let _ = known_hosts.standing(host, std::num::NonZeroU16::new(port).unwrap(), &key);
    }
});
