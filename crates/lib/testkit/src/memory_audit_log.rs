//! An audit log kept in memory.

/// An audit log that keeps its entries in memory, for a test to look into.
#[derive(Debug, Clone, Default)]
pub struct MemoryAuditLog {
    /// The entries, in the order they came.
    entries: std::sync::Arc<std::sync::Mutex<Vec<gr_audit_log::Entry>>>,

    /// Told of each new entry.
    added: std::sync::Arc<tokio::sync::Notify>,
}

impl gr_audit_log::Log for MemoryAuditLog {
    async fn append(&self, entry: gr_audit_log::Entry) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(entry);
        self.added.notify_waiters();
    }
}

impl MemoryAuditLog {
    /// The entries so far.
    pub fn entries(&self) -> Vec<gr_audit_log::Entry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The entry at `index`, counted from zero, waiting for it up to [`crate::WAIT_TIMEOUT`].
    ///
    /// # Panics
    ///
    /// If it doesn't come in time.
    pub async fn wait_for(&self, index: usize) -> gr_audit_log::Entry {
        self.wait_for_within(index, crate::WAIT_TIMEOUT.get())
            .await
            .unwrap_or_else(|| panic!("no audit entry {index} in time: {:?}", self.entries()))
    }

    /// The entry at `index`, counted from zero, if it comes within `wait`.
    pub async fn wait_for_within(
        &self,
        index: usize,
        wait: std::time::Duration,
    ) -> Option<gr_audit_log::Entry> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let added = self.added.notified();
            if let Some(entry) = self.entries().get(index) {
                return Some(entry.clone());
            }
            tokio::time::timeout_at(deadline, added).await.ok()?;
        }
    }
}
