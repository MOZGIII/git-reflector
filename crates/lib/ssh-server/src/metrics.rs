//! What the server counts: the events it reports, for a recorder to make metrics of.

/// Takes the events the server reports.
pub trait Metrics: std::fmt::Debug + Send + Sync {
    /// The server took a connection.
    fn connection_opened(&self);

    /// A connection the server took has ended.
    fn connection_closed(&self);

    /// The server turned a connection away: it has as many open as it may.
    fn connection_refused(&self);

    /// A client's login ended as `result` says. A client that offers several keys is counted
    /// for each one the server checked.
    fn login_finished(&self, result: LoginResult);

    /// A request ended.
    fn request_finished(&self, request: &Request<'_>);

    /// The server connected and logged in to an upstream, which took `took`.
    fn upstream_connected(&self, took: std::time::Duration);

    /// An upstream failed a request, as `failure` says.
    fn upstream_failed(&self, failure: UpstreamFailure);

    /// `bytes` of a request's data went on in `direction`.
    fn bytes_relayed(&self, direction: Direction, bytes: u64);
}

/// Keeps nothing of what the server reports.
impl Metrics for () {
    fn connection_opened(&self) {}

    fn connection_closed(&self) {}

    fn connection_refused(&self) {}

    fn login_finished(&self, _result: LoginResult) {}

    fn request_finished(&self, _request: &Request<'_>) {}

    fn upstream_connected(&self, _took: std::time::Duration) {}

    fn upstream_failed(&self, _failure: UpstreamFailure) {}

    fn bytes_relayed(&self, _direction: Direction, _bytes: u64) {}
}

/// A request that has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// The git service it asked for, if its command named one.
    pub service: Option<crate::command::GitService>,

    /// How it was decided.
    pub decision: Decision,

    /// The identity that made it.
    pub identity: &'a str,

    /// How long it took, from its command to its end.
    pub took: std::time::Duration,
}

/// How a request was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub enum Decision {
    /// It was allowed, and the upstream ran it.
    Allow,

    /// It was refused.
    Deny,

    /// It was allowed, and then failed.
    Error,
}

/// How a login ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub enum LoginResult {
    /// The client is logged in.
    Accepted,

    /// The key belongs to no identity.
    UnknownKey,

    /// The key's identity has as many connections open as it may.
    IdentityOverLimit,

    /// The client didn't log in in time.
    TimedOut,
}

/// How an upstream failed a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub enum UpstreamFailure {
    /// It didn't answer in time.
    TimedOut,

    /// It couldn't be connected to.
    Unreached,

    /// Its host key isn't one the reflector trusts.
    HostKey,

    /// It took none of the reflector's credentials.
    Login,

    /// It didn't start the command.
    NotStarted,

    /// It went away while the command ran.
    Vanished,
}

/// Which way a request's data went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, strum::IntoStaticStr, strum::VariantArray)]
#[strum(serialize_all = "snake_case")]
pub enum Direction {
    /// From the client to the upstream.
    ToUpstream,

    /// From the upstream to the client.
    ToClient,
}
