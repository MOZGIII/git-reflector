//! Puts the requests that wait to be confirmed in the reflector's state, and gives each its
//! answer: the [`gr_ssh_server::Confirmations`] that clients of the control API answer.

#[cfg(test)]
mod tests;

/// How long a prompt waits for a client that answers prompts to say it has it. A client that
/// is there takes this long at most; one that doesn't is taken for stalled, and the request
/// is refused as with nobody to ask, without waiting out the time an answer gets.
pub const SEEN_WITHIN: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(5).unwrap();

/// The prompts that wait for an answer, in a store's state.
#[derive(Debug, Clone)]
pub struct Prompts {
    /// What the copies of this value share.
    shared: std::sync::Arc<Shared>,
}

/// What every copy of a [`Prompts`] shares.
#[derive(Debug)]
struct Shared {
    /// The store whose state has the prompts.
    store: std::sync::Arc<gr_control_store::Store>,

    /// How long a prompt waits for its answer.
    timeout: gr_nonzero_duration::NonZeroDuration,

    /// The name the next prompt gets.
    next_id: std::sync::atomic::AtomicU64,

    /// How many clients there are that answer prompts.
    answerers: std::sync::atomic::AtomicUsize,

    /// What each waiting prompt hears from the clients through.
    waiting: std::sync::Mutex<std::collections::HashMap<gr_control_state::PromptId, Waiting>>,
}

/// What a waiting prompt hears from the clients through.
#[derive(Debug)]
struct Waiting {
    /// Where its answer goes.
    answer: tokio::sync::oneshot::Sender<bool>,

    /// Where the word that a client has it goes, until one said so.
    seen: Option<tokio::sync::oneshot::Sender<()>>,
}

/// There is no prompt of that name waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("there is no prompt {0} waiting")]
pub struct AnswerError(pub gr_control_state::PromptId);

/// A client that answers prompts, for as long as this value lives.
#[derive(Debug)]
pub struct Answerer {
    /// What it is counted in.
    shared: std::sync::Arc<Shared>,
}

impl Drop for Answerer {
    /// With the last answerer gone, the prompts that wait have nobody to answer them, and
    /// stop waiting: letting go of where their answers go ends each as unanswered.
    fn drop(&mut self) {
        let left = self
            .shared
            .answerers
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        if left == 1 {
            self.shared.waiting().clear();
        }
    }
}

impl Prompts {
    /// The prompts of `store`'s state, with none waiting, each of which waits `timeout` for
    /// its answer.
    pub fn new(
        store: std::sync::Arc<gr_control_store::Store>,
        timeout: gr_nonzero_duration::NonZeroDuration,
    ) -> Self {
        Self {
            shared: std::sync::Arc::new(Shared {
                store,
                timeout,
                next_id: std::sync::atomic::AtomicU64::new(1),
                answerers: std::sync::atomic::AtomicUsize::new(0),
                waiting: std::sync::Mutex::default(),
            }),
        }
    }

    /// Counts a client that answers prompts, until what this returns is dropped. With none,
    /// a request that is to be confirmed is refused at once: it would wait for nobody.
    #[must_use]
    pub fn answerer(&self) -> Answerer {
        self.shared
            .answerers
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Answerer {
            shared: std::sync::Arc::clone(&self.shared),
        }
    }

    /// Answers the prompt `id`: its request goes ahead if `allow`, and is refused otherwise.
    /// The first answer to a prompt is its answer.
    pub fn answer(&self, id: gr_control_state::PromptId, allow: bool) -> Result<(), AnswerError> {
        let waiting = self.shared.waiting().remove(&id).ok_or(AnswerError(id))?;
        // A request that stopped waiting in this very moment has closed its prompt itself.
        waiting.answer.send(allow).map_err(|_| AnswerError(id))
    }

    /// Takes a client's word that it has the prompt `id`, which then waits for its answer as
    /// long as an answer gets. Saying so again changes nothing.
    pub fn seen(&self, id: gr_control_state::PromptId) -> Result<(), AnswerError> {
        let mut waiting = self.shared.waiting();
        let prompt = waiting.get_mut(&id).ok_or(AnswerError(id))?;
        if let Some(seen) = prompt.seen.take() {
            // Changed under the lock, so that the prompt can't close before it is seen.
            self.shared
                .apply(gr_control_state::Change::PromptSeen { id });
            // A request that stopped waiting in this very moment closes its prompt itself.
            let _ = seen.send(());
        }
        Ok(())
    }
}

impl Shared {
    /// What each waiting prompt hears from the clients through. A panic while it was held
    /// can't have left it half changed.
    fn waiting(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<gr_control_state::PromptId, Waiting>>
    {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes `change`, which is of a prompt this value opened and so fits the state.
    fn apply(&self, change: gr_control_state::Change) {
        if let Err(error) = self.store.apply(change) {
            tracing::error!("a prompt's change didn't fit the state: {error}");
        }
    }
}

/// What a prompt's wait came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waited {
    /// A client allowed the request.
    Allowed,

    /// A client denied the request.
    Denied,

    /// No answer came in time, or nobody was left to give one.
    Unanswered,

    /// No client said it has the prompt.
    Unseen,
}

impl Waited {
    /// What an answer comes to: `allow` if one came, and none if where it was to come from
    /// went first.
    fn of(allow: Option<bool>) -> Self {
        match allow {
            Some(true) => Self::Allowed,
            Some(false) => Self::Denied,
            None => Self::Unanswered,
        }
    }
}

/// A prompt that is open, which closes when this value goes.
struct Open<'a> {
    /// What the prompt shares with the others.
    shared: &'a Shared,

    /// The prompt's name.
    id: gr_control_state::PromptId,

    /// What became of the prompt: withdrawn, until something else did.
    outcome: gr_control_state::PromptOutcome,
}

impl Drop for Open<'_> {
    /// Closes the prompt with what became of it; one let go of before anything did was
    /// withdrawn, as when the reflector stops.
    fn drop(&mut self) {
        self.shared.waiting().remove(&self.id);
        self.shared.apply(gr_control_state::Change::PromptClosed {
            id: self.id,
            outcome: self.outcome,
        });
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

impl gr_ssh_server::Confirmations for Prompts {
    fn confirm<'a>(
        &'a self,
        transfer: &'a gr_ssh_server::activity::Transfer<'a>,
    ) -> gr_ssh_server::confirmations::ConfirmFuture<'a> {
        Box::pin(async move {
            let shared = self.shared.as_ref();
            if shared.answerers.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                return gr_ssh_server::confirmations::Answer::NobodyToAsk;
            }
            let id = gr_control_state::PromptId(
                shared
                    .next_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            );
            let (answer, answered) = tokio::sync::oneshot::channel();
            let (seen, was_seen) = tokio::sync::oneshot::channel();
            let waiting = Waiting {
                answer,
                seen: Some(seen),
            };
            shared.waiting().insert(id, waiting);
            let asked_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            shared.apply(gr_control_state::Change::PromptOpened {
                id,
                prompt: gr_control_state::Prompt {
                    identity: transfer.identity.to_owned(),
                    peer: transfer.peer,
                    service: shown_service(transfer.service),
                    repository: transfer.repository.to_owned(),
                    asked_at,
                    expires_at: asked_at.saturating_add(shared.timeout.get().as_secs()),
                    seen: false,
                },
            });
            let mut open = Open {
                shared,
                id,
                outcome: gr_control_state::PromptOutcome::Withdrawn,
            };
            let mut answered = answered;
            let mut was_seen = was_seen;
            let timeout = std::pin::pin!(tokio::time::sleep(shared.timeout.get()));
            let mut timeout = timeout;
            let unseen = std::pin::pin!(tokio::time::sleep(SEEN_WITHIN.get()));
            let mut unseen = unseen;
            // Where an answer gets no longer than a client gets to say it has the prompt,
            // the answer's time is the one that runs out.
            let mut seen = shared.timeout <= SEEN_WITHIN;
            // Whoever takes the prompt out of the waiting ones decides it. A time that runs
            // out and finds it gone has lost to an answer, which is on the way.
            let waited = loop {
                tokio::select! {
                    answer = &mut answered => break Waited::of(answer.ok()),
                    // With the clients gone and not a word, the answer above ends the wait.
                    _ = &mut was_seen, if !seen => seen = true,
                    () = &mut unseen, if !seen => {
                        if shared.waiting().remove(&id).is_some() {
                            break Waited::Unseen;
                        }
                        break Waited::of(answered.await.ok());
                    }
                    () = &mut timeout => {
                        if shared.waiting().remove(&id).is_some() {
                            break Waited::Unanswered;
                        }
                        break Waited::of(answered.await.ok());
                    }
                }
            };
            let (outcome, answer) = match waited {
                Waited::Allowed => (
                    gr_control_state::PromptOutcome::Allowed,
                    gr_ssh_server::confirmations::Answer::Allowed,
                ),
                Waited::Denied => (
                    gr_control_state::PromptOutcome::Denied,
                    gr_ssh_server::confirmations::Answer::Denied,
                ),
                // No answer in time, or nobody left to give one.
                Waited::Unanswered => (
                    gr_control_state::PromptOutcome::Unanswered,
                    gr_ssh_server::confirmations::Answer::Unanswered,
                ),
                // The clients that were to answer take nothing in: as good as none.
                Waited::Unseen => (
                    gr_control_state::PromptOutcome::Unseen,
                    gr_ssh_server::confirmations::Answer::NobodyToAsk,
                ),
            };
            open.outcome = outcome;
            answer
        })
    }
}
