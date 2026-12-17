//! Counting connections per identity.

/// How many connections each identity has open, against a limit per identity.
#[derive(Debug, Clone)]
pub struct IdentitySlots {
    /// The open connections of each identity that has any.
    counts: std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<git_reflector_policy::IdentityName, usize>>,
    >,

    /// How many connections one identity may have open.
    limit: std::num::NonZeroUsize,
}

/// One connection's place in its identity's count, given back when dropped.
#[derive(Debug)]
pub struct IdentitySlot {
    /// The counts the slot is in.
    slots: IdentitySlots,

    /// The identity the slot belongs to.
    identity: git_reflector_policy::IdentityName,
}

impl IdentitySlots {
    /// No connections yet, and at most `limit` per identity.
    pub fn new(limit: std::num::NonZeroUsize) -> Self {
        Self {
            counts: std::sync::Arc::default(),
            limit,
        }
    }

    /// A slot for one more connection of `identity`, unless it has as many as it may.
    pub fn take(&self, identity: &git_reflector_policy::IdentityName) -> Option<IdentitySlot> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = counts.entry(identity.clone()).or_default();
        if *count >= self.limit.get() {
            return None;
        }
        *count += 1;
        Some(IdentitySlot {
            slots: self.clone(),
            identity: identity.clone(),
        })
    }
}

impl Drop for IdentitySlot {
    fn drop(&mut self) {
        let mut counts = self
            .slots
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.identity) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.identity);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn counts_per_identity() {
        let slots = super::IdentitySlots::new(std::num::NonZeroUsize::new(2).unwrap());
        let alice = "alice".parse().unwrap();
        let bob = "bob".parse().unwrap();
        let first = slots.take(&alice).unwrap();
        let second = slots.take(&alice).unwrap();
        assert!(slots.take(&alice).is_none());
        assert!(slots.take(&bob).is_some(), "bob has slots of his own");
        drop(first);
        let third = slots.take(&alice);
        assert!(third.is_some(), "a dropped slot is free again");
        drop((second, third));
        assert!(slots.counts.lock().unwrap().is_empty());
    }
}
