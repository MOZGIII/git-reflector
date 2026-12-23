//! Puts the server's transfers in the reflector's state, and ends one when asked: the
//! [`gr_ssh_server::Activity`] that the control API shows and acts on.

#[cfg(test)]
mod tests;

/// How often at most a transfer's progress becomes a change to the state. A transfer moves
/// data many times a second, and each change goes to every follower.
const PROGRESS_INTERVAL: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_millis(250).unwrap();

/// The transfers in progress, in a store's state, each with the means to end it.
#[derive(Debug, Clone)]
pub struct Transfers {
    /// What the copies of this value share.
    shared: std::sync::Arc<Shared>,
}

/// What every copy of a [`Transfers`] and each of its running transfers share.
#[derive(Debug)]
struct Shared {
    /// The store whose state has the transfers.
    store: std::sync::Arc<gr_control_store::Store>,

    /// The name the next transfer gets.
    next_id: std::sync::atomic::AtomicU64,

    /// What cuts each transfer in progress off.
    terminate: std::sync::Mutex<
        std::collections::HashMap<
            gr_control_state::TransferId,
            tokio_util::sync::CancellationToken,
        >,
    >,
}

/// There is no transfer of that name in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("there is no transfer {0} in progress")]
pub struct TerminateError(pub gr_control_state::TransferId);

impl Transfers {
    /// The transfers of `store`'s state, with none in progress.
    pub fn new(store: std::sync::Arc<gr_control_store::Store>) -> Self {
        Self {
            shared: std::sync::Arc::new(Shared {
                store,
                next_id: std::sync::atomic::AtomicU64::new(1),
                terminate: std::sync::Mutex::default(),
            }),
        }
    }

    /// Cuts the transfer `id` off. The state loses the transfer once the server has ended it,
    /// which this doesn't wait for.
    pub fn terminate(&self, id: gr_control_state::TransferId) -> Result<(), TerminateError> {
        let terminate = self.shared.terminate();
        terminate.get(&id).ok_or(TerminateError(id))?.cancel();
        Ok(())
    }
}

impl Shared {
    /// What cuts each transfer off. A panic while it was held can't have left it half changed.
    fn terminate(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<
            gr_control_state::TransferId,
            tokio_util::sync::CancellationToken,
        >,
    > {
        self.terminate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes `change`, which is of a transfer this value started and so fits the state.
    fn apply(&self, change: gr_control_state::Change) {
        if let Err(error) = self.store.apply(change) {
            tracing::error!("a transfer's change didn't fit the state: {error}");
        }
    }
}

/// `service` as the state shows one.
fn shown_service(service: gr_ssh_server::command::GitService) -> gr_control_state::GitService {
    match service {
        gr_ssh_server::command::GitService::UploadPack => gr_control_state::GitService::UploadPack,
        gr_ssh_server::command::GitService::UploadArchive => {
            gr_control_state::GitService::UploadArchive
        }
        gr_ssh_server::command::GitService::ReceivePack => {
            gr_control_state::GitService::ReceivePack
        }
    }
}

impl gr_ssh_server::Activity for Transfers {
    fn transfer_started(
        &self,
        transfer: &gr_ssh_server::activity::Transfer<'_>,
        terminate: tokio_util::sync::CancellationToken,
    ) -> Box<dyn gr_ssh_server::activity::RunningTransfer> {
        let shared = std::sync::Arc::clone(&self.shared);
        let id = gr_control_state::TransferId(
            shared
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        shared.terminate().insert(id, terminate);
        let started_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        shared.apply(gr_control_state::Change::TransferStarted {
            id,
            transfer: gr_control_state::Transfer {
                identity: transfer.identity.to_owned(),
                peer: transfer.peer,
                service: shown_service(transfer.service),
                repository: transfer.repository.to_owned(),
                started_at,
                relayed: gr_control_state::RelayedBytes::default(),
            },
        });
        Box::new(Running {
            shared,
            id,
            progress: std::sync::Mutex::new(Progress::Running {
                relayed: gr_control_state::RelayedBytes::default(),
                told_at: std::time::Instant::now(),
            }),
        })
    }
}

/// A transfer in progress, as the server reports on it.
#[derive(Debug)]
struct Running {
    /// What the transfer shares with the others.
    shared: std::sync::Arc<Shared>,

    /// The transfer's name.
    id: gr_control_state::TransferId,

    /// How far the transfer is.
    progress: std::sync::Mutex<Progress>,
}

/// How far a transfer is, and how much of that the state has.
#[derive(Debug)]
enum Progress {
    /// The transfer goes on.
    Running {
        /// What has gone either way.
        relayed: gr_control_state::RelayedBytes,

        /// When the state last got `relayed`.
        told_at: std::time::Instant,
    },

    /// The transfer has ended, and the state lost it.
    Ended,
}

impl Running {
    /// How far the transfer is. A panic while it was held can't have left it half changed.
    fn progress(&self) -> std::sync::MutexGuard<'_, Progress> {
        self.progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ends the transfer as `ending` says, unless it has ended already.
    fn end(&self, ending: gr_control_state::Ending) {
        let mut progress = self.progress();
        let Progress::Running { relayed, .. } = std::mem::replace(&mut *progress, Progress::Ended)
        else {
            return;
        };
        self.shared.terminate().remove(&self.id);
        self.shared.apply(gr_control_state::Change::TransferEnded {
            id: self.id,
            relayed,
            ending,
        });
    }
}

impl gr_ssh_server::activity::RunningTransfer for Running {
    fn relayed(&self, direction: gr_ssh_server::metrics::Direction, bytes: u64) {
        let mut progress = self.progress();
        let Progress::Running { relayed, told_at } = &mut *progress else {
            return;
        };
        let count = match direction {
            gr_ssh_server::metrics::Direction::ToUpstream => &mut relayed.bytes_to_upstream,
            gr_ssh_server::metrics::Direction::ToClient => &mut relayed.bytes_to_client,
        };
        *count = count.saturating_add(bytes);
        if told_at.elapsed() >= PROGRESS_INTERVAL.get() {
            *told_at = std::time::Instant::now();
            self.shared
                .apply(gr_control_state::Change::TransferProgressed {
                    id: self.id,
                    relayed: *relayed,
                });
        }
    }

    fn ended(&self, ending: &gr_ssh_server::activity::Ending) {
        self.end(match ending {
            gr_ssh_server::activity::Ending::Finished(exit_status) => {
                gr_control_state::Ending::Finished {
                    exit_status: *exit_status,
                }
            }
            gr_ssh_server::activity::Ending::Denied(reason) => gr_control_state::Ending::Denied {
                reason: reason.clone(),
            },
            gr_ssh_server::activity::Ending::Failed(reason) => gr_control_state::Ending::Failed {
                reason: reason.clone(),
            },
            gr_ssh_server::activity::Ending::Terminated => gr_control_state::Ending::Terminated,
        });
    }
}

impl Drop for Running {
    /// A transfer the server let go of without ending it, as when its task panicked, leaves the
    /// state all the same.
    fn drop(&mut self) {
        self.end(gr_control_state::Ending::Failed {
            reason: "the transfer ended without an outcome".to_owned(),
        });
    }
}
