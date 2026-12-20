//! What the reflector's SSH server and its SSH client share, as plain data: which key exchanges
//! they take, and how they keep connections alive.

/// How often a peer that sends nothing is asked whether it is still there.
pub const KEEPALIVE_INTERVAL: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(30).unwrap();

/// How many keepalives in a row may go unanswered before the connection is dropped.
pub const KEEPALIVE_MAX: usize = 4;

/// Which SSH key exchanges the reflector takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchangePolicy {
    /// Post-quantum hybrids first, then classical ones for peers without them.
    #[default]
    PostQuantumFirst,

    /// Post-quantum hybrids only: a peer without one can't connect.
    PostQuantumOnly,
}
