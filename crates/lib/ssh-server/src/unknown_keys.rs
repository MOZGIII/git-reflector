//! The keys the server turned away for belonging to no identity, for something to show them
//! to whoever decides which keys do.

/// Takes the keys the server doesn't know.
pub trait UnknownKeys: std::fmt::Debug + Send + Sync {
    /// A client offered a key that belongs to no identity, and was turned away.
    fn seen(&self, attempt: &Attempt<'_>);
}

/// Keeps nothing of the keys the server doesn't know.
impl UnknownKeys for () {
    fn seen(&self, _attempt: &Attempt<'_>) {}
}

/// A login with a key that belongs to no identity.
#[derive(Debug, Clone, Copy)]
pub struct Attempt<'a> {
    /// The key.
    pub key: &'a ssh_key::PublicKey,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The user name the client logged in as, which the server doesn't go by.
    pub user: &'a str,
}
