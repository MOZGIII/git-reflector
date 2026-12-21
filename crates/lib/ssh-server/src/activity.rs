//! What the server is doing: the transfers it runs, for something to show them as they go and
//! to end one on its own.

/// Takes the transfers the server starts.
pub trait Activity: std::fmt::Debug + Send + Sync {
    /// The server started `transfer`. Cancelling `terminate` cuts the transfer off, and the
    /// server reports the rest of the transfer's life to what this returns.
    fn transfer_started(
        &self,
        transfer: &Transfer<'_>,
        terminate: tokio_util::sync::CancellationToken,
    ) -> Box<dyn RunningTransfer>;
}

/// Takes what becomes of one transfer.
pub trait RunningTransfer: std::fmt::Debug + Send + Sync {
    /// `bytes` more of the transfer's data went on in `direction`.
    fn relayed(&self, direction: crate::metrics::Direction, bytes: u64);

    /// The transfer ended, as `ending` says. Nothing is reported of it after this.
    fn ended(&self, ending: &Ending);
}

/// Keeps nothing of the transfers the server starts, and ends none.
impl Activity for () {
    fn transfer_started(
        &self,
        _transfer: &Transfer<'_>,
        _terminate: tokio_util::sync::CancellationToken,
    ) -> Box<dyn RunningTransfer> {
        Box::new(())
    }
}

/// Keeps nothing of a transfer.
impl RunningTransfer for () {
    fn relayed(&self, _direction: crate::metrics::Direction, _bytes: u64) {}

    fn ended(&self, _ending: &Ending) {}
}

/// A request the policy allowed, as the server starts on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer<'a> {
    /// The identity that asked.
    pub identity: &'a str,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The git service asked for.
    pub service: crate::command::GitService,

    /// The upstream repository, as the policy spells it.
    pub repository: &'a str,
}

/// How a transfer ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ending {
    /// The upstream ran it to the end, with this exit status.
    Finished(u32),

    /// The server stopped it: a push the rule's limits don't allow.
    Denied(String),

    /// It failed on the way.
    Failed(String),

    /// It was cut off through its `terminate`.
    Terminated,
}
