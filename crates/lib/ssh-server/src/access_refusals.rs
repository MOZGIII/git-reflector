//! The requests the access rules refused, for something to show them to whoever decides what
//! the rules allow.

/// Takes the requests the access rules refuse.
pub trait AccessRefusals: std::fmt::Debug + Send + Sync {
    /// An identity asked for a repository, and the access rules refused it.
    fn seen(&self, attempt: &Attempt<'_>);
}

/// Keeps nothing of the requests the access rules refuse.
impl AccessRefusals for () {
    fn seen(&self, _attempt: &Attempt<'_>) {}
}

/// A request the access rules refused.
#[derive(Debug, Clone, Copy)]
pub struct Attempt<'a> {
    /// The identity that asked.
    pub identity: &'a gr_policy::IdentityName,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The upstream repository asked for.
    pub repository: &'a gr_repo_url::Url,

    /// What was asked of the repository.
    pub access: Access,

    /// Why the access rules refused.
    pub reason: Reason,
}

/// What a request asks of a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// To fetch from it.
    Read,

    /// To push to it.
    Write,
}

/// Why the access rules refuse a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No access rule names the identity for the repository.
    UnknownRepository,

    /// The rule that decides doesn't allow what was asked: a push where it allows fetching
    /// only, or a fetch where it allows pushing only.
    NotAllowed,
}

impl From<&gr_policy::AuthorizeReadError> for Reason {
    fn from(error: &gr_policy::AuthorizeReadError) -> Self {
        match error {
            gr_policy::AuthorizeReadError::NoRule(_) => Self::UnknownRepository,
            gr_policy::AuthorizeReadError::WriteOnly { .. } => Self::NotAllowed,
        }
    }
}

impl From<&gr_policy::AuthorizeWriteError> for Reason {
    fn from(error: &gr_policy::AuthorizeWriteError) -> Self {
        match error {
            gr_policy::AuthorizeWriteError::NoRule(_) => Self::UnknownRepository,
            gr_policy::AuthorizeWriteError::ReadOnly { .. } => Self::NotAllowed,
        }
    }
}
