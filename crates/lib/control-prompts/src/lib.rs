//! Puts the requests that wait to be confirmed in the reflector's state, and gives each its
//! answer: the [`gr_ssh_server::Confirmations`] that clients of the control API answer.

#[cfg(test)]
mod tests;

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

    /// Where each waiting prompt's answer goes.
    waiting: std::sync::Mutex<
        std::collections::HashMap<gr_control_state::PromptId, tokio::sync::oneshot::Sender<bool>>,
    >,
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
        let answer = self.shared.waiting().remove(&id).ok_or(AnswerError(id))?;
        // A request that stopped waiting in this very moment has closed its prompt itself.
        answer.send(allow).map_err(|_| AnswerError(id))
    }
}

impl Shared {
    /// Where each waiting prompt's answer goes. A panic while it was held can't have left it
    /// half changed.
    fn waiting(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<gr_control_state::PromptId, tokio::sync::oneshot::Sender<bool>>,
    > {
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

/// A prompt that is open, which closes when this value goes.
struct Open<'a> {
    /// What the prompt shares with the others.
    shared: &'a Shared,

    /// The prompt's name.
    id: gr_control_state::PromptId,

    /// What became of the prompt, once something did.
    outcome: Option<gr_control_state::PromptOutcome>,
}

impl Drop for Open<'_> {
    /// Closes the prompt with what became of it; one let go of before anything did was
    /// withdrawn, as when the reflector stops.
    fn drop(&mut self) {
        self.shared.waiting().remove(&self.id);
        self.shared.apply(gr_control_state::Change::PromptClosed {
            id: self.id,
            outcome: self
                .outcome
                .unwrap_or(gr_control_state::PromptOutcome::Withdrawn),
        });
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
            shared.waiting().insert(id, answer);
            let asked_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            shared.apply(gr_control_state::Change::PromptOpened {
                id,
                prompt: gr_control_state::Prompt {
                    identity: transfer.identity.to_owned(),
                    peer: transfer.peer,
                    service: transfer.service.to_string(),
                    repository: transfer.repository.to_owned(),
                    asked_at,
                    expires_at: asked_at.saturating_add(shared.timeout.get().as_secs()),
                },
            });
            let mut open = Open {
                shared,
                id,
                outcome: None,
            };
            let mut answered = answered;
            let allowed = tokio::select! {
                answer = &mut answered => answer.ok(),
                () = tokio::time::sleep(shared.timeout.get()) => {
                    // Whoever takes the prompt out of the waiting ones decides it. Taken out
                    // here, it timed out; gone already, its answer is on the way.
                    if shared.waiting().remove(&id).is_some() {
                        None
                    } else {
                        answered.await.ok()
                    }
                }
            };
            let (outcome, answer) = match allowed {
                Some(true) => (
                    gr_control_state::PromptOutcome::Allowed,
                    gr_ssh_server::confirmations::Answer::Allowed,
                ),
                Some(false) => (
                    gr_control_state::PromptOutcome::Denied,
                    gr_ssh_server::confirmations::Answer::Denied,
                ),
                // No answer in time, or nobody left to give one.
                None => (
                    gr_control_state::PromptOutcome::Unanswered,
                    gr_ssh_server::confirmations::Answer::Unanswered,
                ),
            };
            open.outcome = Some(outcome);
            answer
        })
    }
}
