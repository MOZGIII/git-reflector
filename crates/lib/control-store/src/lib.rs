//! Keeps the reflector's [`gr_control_state::State`]: the one place it changes, where every
//! change gets its revision and goes on to whoever follows the state.

#[cfg(test)]
mod tests;

/// How many changes a follower may have waiting. One that falls further behind is dropped, and
/// starts over from a new snapshot when it comes back.
pub const FOLLOWER_QUEUE: std::num::NonZeroUsize = std::num::NonZeroUsize::new(1024).unwrap();

/// The reflector's state, and those who follow it.
#[derive(Debug)]
pub struct Store {
    /// The run of the reflector the state is of.
    instance: gr_control_state::InstanceId,

    /// What changes together: the state, its revision and its followers.
    inner: std::sync::Mutex<Inner>,
}

/// What a [`Store`] changes under its lock.
#[derive(Debug, Default)]
struct Inner {
    /// The state as the changes so far left it.
    state: gr_control_state::State,

    /// How many changes the state has had: the revision of the last one.
    revision: gr_control_state::Revision,

    /// Where each follower's changes go.
    followers: Vec<tokio::sync::mpsc::Sender<std::sync::Arc<gr_control_state::RevisedChange>>>,
}

/// The state as it was when a follower joined, and the changes since.
#[derive(Debug)]
pub struct Following {
    /// The state when the follower joined.
    pub snapshot: gr_control_state::Snapshot,

    /// Every change after the snapshot, in order, with no revision left out. It ends when the
    /// store is gone, or when the follower fell [`FOLLOWER_QUEUE`] changes behind.
    pub changes: tokio::sync::mpsc::Receiver<std::sync::Arc<gr_control_state::RevisedChange>>,
}

impl Inner {
    /// Gives `change`, which the state has, its revision, and tells the followers of it.
    fn made(&mut self, change: gr_control_state::Change) -> gr_control_state::Revision {
        let revision = self.revision.next();
        self.revision = revision;
        let revised = std::sync::Arc::new(gr_control_state::RevisedChange { revision, change });
        // A follower that is gone, or too far behind to take one more, is let go: with a change
        // left out, nothing after it would be of use to it.
        self.followers
            .retain(|follower| follower.try_send(std::sync::Arc::clone(&revised)).is_ok());
        revision
    }
}

impl Store {
    /// A store with an empty state at revision 0, for the run `instance` of the reflector.
    pub fn new(instance: gr_control_state::InstanceId) -> Self {
        Self {
            instance,
            inner: std::sync::Mutex::default(),
        }
    }

    /// The state and its followers. A panic while they were held leaves them as they were at a
    /// revision, since nothing here panics halfway through a change.
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The state as it is now.
    pub fn snapshot(&self) -> gr_control_state::Snapshot {
        let inner = self.inner();
        gr_control_state::Snapshot {
            instance: self.instance.clone(),
            revision: inner.revision,
            state: inner.state.clone(),
        }
    }

    /// Makes `change` to the state and tells the followers. Returns the state's new revision,
    /// or why the change doesn't fit the state, which then stays as it was.
    pub fn apply(
        &self,
        change: gr_control_state::Change,
    ) -> Result<gr_control_state::Revision, gr_control_state::ApplyError> {
        let mut inner = self.inner();
        inner.state.apply(&change)?;
        Ok(inner.made(change))
    }

    /// Makes `settings` the state's settings and tells the followers. Returns the state's new
    /// revision. Settings fit any state, so this is a change that can't fail.
    pub fn set_settings(&self, settings: gr_control_state::Settings) -> gr_control_state::Revision {
        let mut inner = self.inner();
        inner.state.settings = settings.clone();
        inner.made(gr_control_state::Change::SettingsChanged { settings })
    }

    /// Joins the followers: the state as it is now, and every change from here on.
    pub fn follow(&self) -> Following {
        let (follower, changes) = tokio::sync::mpsc::channel(FOLLOWER_QUEUE.get());
        let mut inner = self.inner();
        inner.followers.push(follower);
        Following {
            snapshot: gr_control_state::Snapshot {
                instance: self.instance.clone(),
                revision: inner.revision,
                state: inner.state.clone(),
            },
            changes,
        }
    }
}
