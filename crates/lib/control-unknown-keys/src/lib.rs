//! Puts the keys the server doesn't know in the reflector's state: the
//! [`gr_ssh_server::UnknownKeys`] that the control API shows, for someone to decide whether a
//! key should belong to an identity.

#[cfg(test)]
mod tests;

/// How many unknown keys are kept. Anyone who reaches the server can offer keys without end,
/// and each one kept is in the state every follower holds.
pub const KEPT_LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(32).unwrap();

/// How long a key's line may be for the key to be kept. The longest keys in use, RSA ones of
/// 16384 bits, take under three thousand characters; what a stranger sends is otherwise only
/// as short as an SSH packet makes it.
const KEY_LINE_LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(8 * 1024).unwrap();

/// How much of the user name a key was offered with is kept. The server doesn't go by the
/// name, and a stranger picks its length.
const USER_NAME_LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(64).unwrap();

/// How often at most a key that is offered again becomes a change to the state. A client that
/// keeps trying offers its key many times a second.
const SEEN_AGAIN_INTERVAL: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(1).unwrap();

/// The unknown keys offered of late, in a store's state.
#[derive(Debug)]
pub struct UnknownKeys {
    /// The store whose state has the keys.
    store: std::sync::Arc<gr_control_store::Store>,

    /// The keys kept, and what names the next.
    kept: std::sync::Mutex<Kept>,
}

/// The keys an [`UnknownKeys`] keeps.
#[derive(Debug, Default)]
struct Kept {
    /// The keys, by fingerprint.
    keys: std::collections::HashMap<ssh_key::Fingerprint, Entry>,

    /// The name the next key gets.
    next_id: u64,
}

/// A key that is kept.
#[derive(Debug)]
struct Entry {
    /// The key's name in the state.
    id: gr_control_state::UnknownKeyId,

    /// What is known of the key, attempts the state hasn't been told of included.
    unknown_key: gr_control_state::UnknownKey,

    /// When the state was last told of the key.
    told_at: std::time::Instant,
}

/// There is no unknown key of that name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("there is no unknown key {0}")]
pub struct ForgetError(pub gr_control_state::UnknownKeyId);

impl UnknownKeys {
    /// The unknown keys of `store`'s state, with none kept.
    pub fn new(store: std::sync::Arc<gr_control_store::Store>) -> Self {
        Self {
            store,
            kept: std::sync::Mutex::new(Kept {
                keys: std::collections::HashMap::new(),
                next_id: 1,
            }),
        }
    }

    /// The keys kept. A panic while they were held can't have left them half changed.
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes `change`, which is of a key this value keeps and so fits the state.
    fn apply(&self, change: gr_control_state::Change) {
        if let Err(error) = self.store.apply(change) {
            tracing::error!("an unknown key's change didn't fit the state: {error}");
        }
    }

    /// Stops keeping the key `id`: someone looked at it and wants it gone.
    pub fn forget(&self, id: gr_control_state::UnknownKeyId) -> Result<(), ForgetError> {
        let mut kept = self.kept();
        let fingerprint = kept
            .keys
            .iter()
            .find_map(|(fingerprint, entry)| (entry.id == id).then_some(*fingerprint))
            .ok_or(ForgetError(id))?;
        kept.keys.remove(&fingerprint);
        self.apply(gr_control_state::Change::UnknownKeyForgotten { id });
        Ok(())
    }

    /// Stops keeping the keys whose fingerprints `known` holds: they belong to identities now.
    pub fn forget_known(&self, known: &std::collections::HashSet<ssh_key::Fingerprint>) {
        let mut kept = self.kept();
        let ids: Vec<_> = kept
            .keys
            .iter()
            .filter(|(fingerprint, _)| known.contains(*fingerprint))
            .map(|(fingerprint, entry)| (*fingerprint, entry.id))
            .collect();
        for (fingerprint, id) in ids {
            kept.keys.remove(&fingerprint);
            self.apply(gr_control_state::Change::UnknownKeyForgotten { id });
        }
    }
}

impl gr_ssh_server::UnknownKeys for UnknownKeys {
    fn seen(&self, attempt: &gr_ssh_server::unknown_keys::Attempt<'_>) {
        let Ok(line) = attempt.key.to_openssh() else {
            // A key that came in over SSH can be written the way SSH keys are; one that
            // can't is none anyone could add.
            return;
        };
        if line.len() > KEY_LINE_LIMIT.get() {
            return;
        }
        let user: String = attempt.user.chars().take(USER_NAME_LIMIT.get()).collect();
        let fingerprint = attempt.key.fingerprint(ssh_key::HashAlg::Sha256);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut kept = self.kept();
        if let Some(entry) = kept.keys.get_mut(&fingerprint) {
            entry.unknown_key.attempts = entry.unknown_key.attempts.saturating_add(1);
            entry.unknown_key.last_seen = now;
            entry.unknown_key.last_peer = attempt.peer;
            entry.unknown_key.last_user = user;
            if entry.told_at.elapsed() >= SEEN_AGAIN_INTERVAL.get() {
                entry.told_at = std::time::Instant::now();
                let change = gr_control_state::Change::UnknownKeySeen {
                    id: entry.id,
                    unknown_key: entry.unknown_key.clone(),
                };
                self.apply(change);
            }
            return;
        }
        // The one not seen for the longest makes room; among those seen in the same second,
        // the one that came first.
        if kept.keys.len() >= KEPT_LIMIT.get() {
            let oldest = kept
                .keys
                .iter()
                .min_by_key(|(_, entry)| (entry.unknown_key.last_seen, entry.id))
                .map(|(fingerprint, entry)| (*fingerprint, entry.id));
            if let Some((oldest, id)) = oldest {
                kept.keys.remove(&oldest);
                self.apply(gr_control_state::Change::UnknownKeyForgotten { id });
            }
        }
        let id = gr_control_state::UnknownKeyId(kept.next_id);
        kept.next_id = kept.next_id.saturating_add(1);
        let unknown_key = gr_control_state::UnknownKey {
            key: line,
            fingerprint: fingerprint.to_string(),
            attempts: 1,
            first_seen: now,
            last_seen: now,
            last_peer: attempt.peer,
            last_user: user,
        };
        kept.keys.insert(
            fingerprint,
            Entry {
                id,
                unknown_key: unknown_key.clone(),
                told_at: std::time::Instant::now(),
            },
        );
        self.apply(gr_control_state::Change::UnknownKeySeen { id, unknown_key });
    }
}
