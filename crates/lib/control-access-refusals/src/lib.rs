//! Puts the requests the access rules refused in the reflector's state: the
//! [`gr_ssh_server::AccessRefusals`] that the control API shows, for someone to decide
//! whether a rule should allow what an identity asked of a repository.

#[cfg(test)]
mod tests;

/// How many access refusals are kept. A client that logged in can ask for repositories
/// without end, and each refusal kept is in the state every follower holds.
pub const KEPT_LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(32).unwrap();

/// How long a repository's spelling may be for its refusal to be kept. The client picks the
/// path, which is otherwise only as short as an SSH packet makes it.
const REPOSITORY_LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(1024).unwrap();

/// How often at most a request that is refused again becomes a change to the state. A client
/// that keeps trying asks many times a second.
const SEEN_AGAIN_INTERVAL: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(1).unwrap();

/// The access refusals of late, in a store's state.
#[derive(Debug)]
pub struct AccessRefusals {
    /// The store whose state has the refusals.
    store: std::sync::Arc<gr_control_store::Store>,

    /// The refusals kept, and what names the next.
    kept: std::sync::Mutex<Kept>,
}

/// The refusals an [`AccessRefusals`] keeps.
#[derive(Debug, Default)]
struct Kept {
    /// The refusals, by who asked for what.
    refusals: std::collections::HashMap<(gr_policy::IdentityName, gr_repo_url::Url), Entry>,

    /// The name the next refusal gets.
    next_id: u64,
}

/// A refusal that is kept.
#[derive(Debug)]
struct Entry {
    /// The refusal's name in the state.
    id: gr_control_state::AccessRefusalId,

    /// What is known of the refusal, attempts the state hasn't been told of included.
    access_refusal: gr_control_state::AccessRefusal,

    /// When the state was last told of the refusal.
    told_at: std::time::Instant,
}

/// There is no access refusal of that name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("there is no access refusal {0}")]
pub struct ForgetError(pub gr_control_state::AccessRefusalId);

/// The reason as the state has it.
fn reason(reason: gr_ssh_server::access_refusals::Reason) -> gr_control_state::AccessRefusalReason {
    match reason {
        gr_ssh_server::access_refusals::Reason::UnknownRepository => {
            gr_control_state::AccessRefusalReason::UnknownRepository
        }
        gr_ssh_server::access_refusals::Reason::NotAllowed => {
            gr_control_state::AccessRefusalReason::NotAllowed
        }
    }
}

impl AccessRefusals {
    /// The access refusals of `store`'s state, with none kept.
    pub fn new(store: std::sync::Arc<gr_control_store::Store>) -> Self {
        Self {
            store,
            kept: std::sync::Mutex::new(Kept {
                refusals: std::collections::HashMap::new(),
                next_id: 1,
            }),
        }
    }

    /// The refusals kept. A panic while they were held can't have left them half changed.
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes `change`, which is of a refusal this value keeps and so fits the state.
    fn apply(&self, change: gr_control_state::Change) {
        if let Err(error) = self.store.apply(change) {
            tracing::error!("an access refusal's change didn't fit the state: {error}");
        }
    }

    /// Stops keeping the refusal `id`: someone looked at it and wants it gone.
    pub fn forget(&self, id: gr_control_state::AccessRefusalId) -> Result<(), ForgetError> {
        let mut kept = self.kept();
        let before = kept.refusals.len();
        kept.refusals.retain(|_, entry| entry.id != id);
        if kept.refusals.len() == before {
            return Err(ForgetError(id));
        }
        self.apply(gr_control_state::Change::AccessRefusalForgotten { id });
        Ok(())
    }

    /// Goes over the refusals kept by `policy`, the one in use now: what it allows is no
    /// longer refused, and a refusal with nothing left of it is no longer kept. What it still
    /// refuses is kept with the reason it has for that.
    pub fn recheck<Credential>(&self, policy: &gr_policy::Policy<Credential>) {
        let mut kept = self.kept();
        let mut changes = Vec::new();
        kept.refusals.retain(|(identity, repository), entry| {
            let refusal = &mut entry.access_refusal;
            let read = refusal
                .read
                .then(|| policy.authorize_read(identity, repository).err())
                .flatten()
                .map(|error| reason((&error).into()));
            let write = refusal
                .write
                .then(|| policy.authorize_write(identity, repository).err())
                .flatten()
                .map(|error| reason((&error).into()));
            // One rule decides both ways, so where both are refused it is for one reason.
            let Some(still) = read.or(write) else {
                changes.push(gr_control_state::Change::AccessRefusalForgotten { id: entry.id });
                return false;
            };
            let now = (still, read.is_some(), write.is_some());
            if now != (refusal.reason, refusal.read, refusal.write) {
                (refusal.reason, refusal.read, refusal.write) = now;
                entry.told_at = std::time::Instant::now();
                changes.push(gr_control_state::Change::AccessRefusalSeen {
                    id: entry.id,
                    access_refusal: refusal.clone(),
                });
            }
            true
        });
        for change in changes {
            self.apply(change);
        }
    }
}

impl gr_ssh_server::AccessRefusals for AccessRefusals {
    fn seen(&self, attempt: &gr_ssh_server::access_refusals::Attempt<'_>) {
        let repository = attempt.repository.exact_spelling();
        if repository.len() > REPOSITORY_LIMIT.get() {
            return;
        }
        let reason = reason(attempt.reason);
        let (read, write) = match attempt.access {
            gr_ssh_server::access_refusals::Access::Read => (true, false),
            gr_ssh_server::access_refusals::Access::Write => (false, true),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut kept = self.kept();
        let key = (attempt.identity.clone(), attempt.repository.clone());
        if let Some(entry) = kept.refusals.get_mut(&key) {
            let refusal = &mut entry.access_refusal;
            let before = (refusal.reason, refusal.read, refusal.write);
            if refusal.reason == reason {
                refusal.read |= read;
                refusal.write |= write;
            } else {
                // The rules changed since, and what they refused before says nothing now.
                (refusal.reason, refusal.read, refusal.write) = (reason, read, write);
            }
            refusal.attempts = refusal.attempts.saturating_add(1);
            refusal.last_seen = now;
            refusal.last_peer = attempt.peer;
            // What was refused, and why, is told at once; that it was refused again can wait.
            let differs = before != (refusal.reason, refusal.read, refusal.write);
            if differs || entry.told_at.elapsed() >= SEEN_AGAIN_INTERVAL.get() {
                entry.told_at = std::time::Instant::now();
                let change = gr_control_state::Change::AccessRefusalSeen {
                    id: entry.id,
                    access_refusal: entry.access_refusal.clone(),
                };
                self.apply(change);
            }
            return;
        }
        // The one not seen for the longest makes room; among those seen in the same second,
        // the one that came first.
        if kept.refusals.len() >= KEPT_LIMIT.get() {
            let oldest = kept
                .refusals
                .iter()
                .min_by_key(|(_, entry)| (entry.access_refusal.last_seen, entry.id))
                .map(|(key, entry)| (key.clone(), entry.id));
            if let Some((oldest, id)) = oldest {
                kept.refusals.remove(&oldest);
                self.apply(gr_control_state::Change::AccessRefusalForgotten { id });
            }
        }
        let id = gr_control_state::AccessRefusalId(kept.next_id);
        kept.next_id = kept.next_id.saturating_add(1);
        let access_refusal = gr_control_state::AccessRefusal {
            identity: attempt.identity.to_string(),
            repository,
            reason,
            read,
            write,
            attempts: 1,
            first_seen: now,
            last_seen: now,
            last_peer: attempt.peer,
        };
        kept.refusals.insert(
            key,
            Entry {
                id,
                access_refusal: access_refusal.clone(),
                told_at: std::time::Instant::now(),
            },
        );
        self.apply(gr_control_state::Change::AccessRefusalSeen { id, access_refusal });
    }
}
