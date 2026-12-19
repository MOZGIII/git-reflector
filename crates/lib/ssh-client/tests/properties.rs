//! Properties of `known_hosts` matching, over generated inputs.

/// A host key.
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// A glob matcher that is slow but plainly right, ignoring ASCII case as OpenSSH does.
fn reference(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|at| reference(rest, &text[at..])),
        Some((b'?', rest)) => !text.is_empty() && reference(rest, &text[1..]),
        Some((c, rest)) => {
            text.first().is_some_and(|t| t.eq_ignore_ascii_case(c)) && reference(rest, &text[1..])
        }
    }
}

proptest::proptest! {
    #[test]
    fn host_patterns_match_as_openssh_matches_them(
        patterns in proptest::collection::vec(("!?", "[a-zA-Z.*?]{1,8}"), 1..4),
        host in "[a-z.]{1,10}",
    ) {
        let list: Vec<String> = patterns
            .iter()
            .map(|(negate, pattern)| format!("{negate}{pattern}"))
            .collect();
        // OpenSSH: some pattern matches, and no negated one does.
        let expected = patterns
            .iter()
            .any(|(negate, p)| negate.is_empty() && reference(p.as_bytes(), host.as_bytes()))
            && !patterns
                .iter()
                .any(|(negate, p)| !negate.is_empty() && reference(p.as_bytes(), host.as_bytes()));
        let text = format!("{} {KEY}\n", list.join(","));
        let (known_hosts, skipped) = gr_ssh_client::KnownHosts::parse(&text);
        proptest::prop_assume!(skipped.is_empty());
        let key = ssh_key::PublicKey::from_openssh(KEY).unwrap();
        let standing = known_hosts.standing(&host, std::num::NonZeroU16::new(22).unwrap(), &key);
        proptest::prop_assert_eq!(standing == gr_ssh_client::known_hosts::KeyStanding::Known, expected);
    }

    #[test]
    fn any_known_hosts_text_is_safe(text in "\\PC{0,200}") {
        let (known_hosts, _) = gr_ssh_client::KnownHosts::parse(&text);
        let key = ssh_key::PublicKey::from_openssh(KEY).unwrap();
        let _ = known_hosts.standing("h.example", std::num::NonZeroU16::new(2222).unwrap(), &key);
    }
}
