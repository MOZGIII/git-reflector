//! Tests of the unknown keys in the state.

use gr_ssh_server::UnknownKeys as _;

/// A store and its unknown keys.
fn unknown_keys() -> (std::sync::Arc<gr_control_store::Store>, super::UnknownKeys) {
    let store = std::sync::Arc::new(gr_control_store::Store::new(gr_control_state::InstanceId(
        "test".to_owned(),
    )));
    let unknown_keys = super::UnknownKeys::new(std::sync::Arc::clone(&store));
    (store, unknown_keys)
}

/// The Ed25519 public key whose bytes are all `byte`.
fn key(byte: u8) -> ssh_key::PublicKey {
    let key = ssh_key::public::Ed25519PublicKey([byte; 32]);
    ssh_key::PublicKey::new(ssh_key::public::KeyData::Ed25519(key), "")
}

/// An offer of `key` by `user`.
fn attempt<'a>(
    key: &'a ssh_key::PublicKey,
    user: &'a str,
) -> gr_ssh_server::unknown_keys::Attempt<'a> {
    gr_ssh_server::unknown_keys::Attempt {
        key,
        peer: std::net::SocketAddr::from(([192, 0, 2, 9], 40000)),
        user,
    }
}

#[test]
fn a_key_is_kept_with_what_adding_it_takes() {
    let (store, unknown_keys) = unknown_keys();
    let stranger = key(7);
    unknown_keys.seen(&attempt(&stranger, "git"));
    let state = store.snapshot().state;
    let (id, kept) = state.unknown_keys.iter().next().unwrap();
    assert_eq!(*id, gr_control_state::UnknownKeyId(1));
    // The line is the key itself, as an identity's entry in the configuration takes it.
    assert_eq!(
        ssh_key::PublicKey::from_openssh(&kept.key).unwrap(),
        stranger
    );
    assert_eq!(
        kept.fingerprint,
        stranger.fingerprint(ssh_key::HashAlg::Sha256).to_string()
    );
    assert!(kept.fingerprint.starts_with("SHA256:"));
    assert_eq!(kept.attempts, 1);
    assert_eq!(kept.last_user, "git");
    assert_eq!(kept.first_seen, kept.last_seen);
    assert!(kept.first_seen > 1_700_000_000);
}

#[test]
fn a_key_offered_again_is_one_key_and_seldom_a_change() {
    let (store, unknown_keys) = unknown_keys();
    let stranger = key(7);
    for _ in 0..500 {
        unknown_keys.seen(&attempt(&stranger, "git"));
    }
    // Five hundred offers at once are the first change and no more.
    assert_eq!(store.snapshot().revision, gr_control_state::Revision(1));
    assert_eq!(store.snapshot().state.unknown_keys.len(), 1);
    std::thread::sleep(super::SEEN_AGAIN_INTERVAL.get());
    unknown_keys.seen(&attempt(&stranger, "deploy"));
    let state = store.snapshot().state;
    let kept = state.unknown_keys.values().next().unwrap();
    assert_eq!(kept.attempts, 501);
    assert_eq!(kept.last_user, "deploy");
}

#[test]
fn only_so_many_are_kept_and_the_oldest_goes() {
    let (store, unknown_keys) = unknown_keys();
    let count = u8::try_from(super::KEPT_LIMIT.get()).unwrap();
    for byte in 0..count {
        unknown_keys.seen(&attempt(&key(byte), "git"));
    }
    assert_eq!(
        store.snapshot().state.unknown_keys.len(),
        super::KEPT_LIMIT.get()
    );
    unknown_keys.seen(&attempt(&key(200), "git"));
    let state = store.snapshot().state;
    assert_eq!(state.unknown_keys.len(), super::KEPT_LIMIT.get());
    // The first one made room for the last.
    assert!(
        !state
            .unknown_keys
            .contains_key(&gr_control_state::UnknownKeyId(1))
    );
    let newest = &state.unknown_keys[&gr_control_state::UnknownKeyId(u64::from(count) + 1)];
    assert_eq!(
        ssh_key::PublicKey::from_openssh(&newest.key).unwrap(),
        key(200)
    );
}

#[test]
fn a_key_is_forgotten_by_name_or_once_it_is_known() {
    let (store, unknown_keys) = unknown_keys();
    let (first, second, third) = (key(1), key(2), key(3));
    for key in [&first, &second, &third] {
        unknown_keys.seen(&attempt(key, "git"));
    }
    unknown_keys
        .forget(gr_control_state::UnknownKeyId(2))
        .unwrap();
    assert_eq!(
        unknown_keys.forget(gr_control_state::UnknownKeyId(2)),
        Err(super::ForgetError(gr_control_state::UnknownKeyId(2)))
    );
    // The third key was added to an identity; a key nobody offered is there too.
    let known = [&third, &key(9)]
        .map(|key| key.fingerprint(ssh_key::HashAlg::Sha256))
        .into();
    unknown_keys.forget_known(&known);
    let state = store.snapshot().state;
    assert_eq!(
        state.unknown_keys.keys().copied().collect::<Vec<_>>(),
        [gr_control_state::UnknownKeyId(1)]
    );
    // Offered again after it was forgotten, a key is a new one.
    unknown_keys.seen(&attempt(&second, "git"));
    assert!(
        store
            .snapshot()
            .state
            .unknown_keys
            .contains_key(&gr_control_state::UnknownKeyId(4))
    );
}

#[test]
fn what_a_stranger_sends_is_kept_only_so_long() {
    let (store, unknown_keys) = unknown_keys();
    let long_name = "x".repeat(100_000);
    unknown_keys.seen(&attempt(&key(7), &long_name));
    let state = store.snapshot().state;
    let kept = state.unknown_keys.values().next().unwrap();
    assert_eq!(kept.last_user, "x".repeat(super::USER_NAME_LIMIT.get()));
    // Offered again, the name is cut the same.
    std::thread::sleep(super::SEEN_AGAIN_INTERVAL.get());
    unknown_keys.seen(&attempt(&key(7), &long_name));
    let state = store.snapshot().state;
    assert_eq!(
        state.unknown_keys.values().next().unwrap().last_user.len(),
        super::USER_NAME_LIMIT.get()
    );

    // A key whose line is longer than any key in use is not kept at all.
    let huge = ssh_key::PublicKey::new(
        ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey([9; 32])),
        "c".repeat(super::KEY_LINE_LIMIT.get()),
    );
    unknown_keys.seen(&attempt(&huge, "git"));
    assert_eq!(store.snapshot().state.unknown_keys.len(), 1);
}
