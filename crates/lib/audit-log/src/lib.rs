//! The audit log: one JSON object per line for each request a client makes.

/// Where audit entries are kept.
///
/// Implementations may make the caller wait while they can't take more.
pub trait Log: Clone + Send + Sync + 'static {
    /// Keeps `entry`.
    fn append(&self, entry: Entry) -> impl Future<Output = ()> + Send;
}

/// What happened to one request, once it is over.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Entry {
    /// When the request came in, in seconds since the Unix epoch: see [`unix_seconds`].
    pub ts: u64,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The identity the client authenticated as.
    pub identity: String,

    /// The command the client asked to run, as it sent it.
    pub command: String,

    /// The git service the command names, if it names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,

    /// The URL of the upstream repository the request path maps to, if it maps to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// The outcome, with the access rule that decided and, for a request that didn't go
    /// through, why.
    #[serde(flatten)]
    pub outcome: Outcome,

    /// The refs a push updated, or tried to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,

    /// The exit status the client got.
    pub exit_status: u32,
}

/// The access rule that decided a request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AppliedRule {
    /// The rule's index among the configuration's `repositories`.
    pub repository_rule: usize,

    /// The name of the upstream credential chain the rule names.
    pub upstream_credential: String,
}

/// The outcome of a request, written as its `decision`, the rule that applied and, unless the
/// request went through, a `reason`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum Outcome {
    /// The policy allowed it, and it went upstream.
    Allow {
        /// The rule that allowed it.
        #[serde(flatten)]
        rule: AppliedRule,

        /// The index, in the rule's credential chain, of the credential that logged in
        /// upstream.
        upstream_credential_index: usize,
    },

    /// The policy refused it.
    Deny {
        /// The rule that applied, if the request got as far as one: a push can be refused for
        /// its refs under a rule that lets the identity push.
        #[serde(flatten)]
        rule: Option<AppliedRule>,

        /// The index, in the rule's credential chain, of the credential that logged in
        /// upstream, if one had.
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream_credential_index: Option<usize>,

        /// Why.
        reason: String,
    },

    /// The policy allowed it, but it failed on the way: the upstream was unreachable, refused
    /// the login, or similar.
    Error {
        /// The rule that allowed it.
        #[serde(flatten)]
        rule: AppliedRule,

        /// The index, in the rule's credential chain, of the credential that logged in
        /// upstream, if one had by then.
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream_credential_index: Option<usize>,

        /// What failed.
        reason: String,
    },
}

/// `at` in seconds since the Unix epoch, or 0 for a time before it.
pub fn unix_seconds(at: std::time::SystemTime) -> u64 {
    at.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl Entry {
    /// The entry as one line of JSON, without the line break.
    pub fn to_line(&self) -> String {
        serde_json::to_string(self).expect("every field serialises to plain JSON")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn line_format() {
        let entry = super::Entry {
            ts: 1,
            peer: "127.0.0.1:5000".parse().unwrap(),
            identity: "alice".to_owned(),
            command: "git-receive-pack '/github/a/b.git'".to_owned(),
            service: Some("git-receive-pack".to_owned()),
            url: Some("git@github.com:a/b".to_owned()),
            outcome: super::Outcome::Deny {
                rule: Some(super::AppliedRule {
                    repository_rule: 0,
                    upstream_credential: "me".to_owned(),
                }),
                upstream_credential_index: Some(1),
                reason: "pushing to refs/heads/main is not allowed".to_owned(),
            },
            refs: vec!["refs/heads/main".to_owned()],
            exit_status: 1,
        };
        assert_eq!(
            entry.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"git-receive-pack '/github/a/b.git'","service":"git-receive-pack","url":"git@github.com:a/b","decision":"deny","repository_rule":0,"upstream_credential":"me","upstream_credential_index":1,"reason":"pushing to refs/heads/main is not allowed","refs":["refs/heads/main"],"exit_status":1}"#
        );
    }

    #[test]
    fn leaves_out_what_a_request_never_reached() {
        let entry = super::Entry {
            ts: 1,
            peer: "127.0.0.1:5000".parse().unwrap(),
            identity: "alice".to_owned(),
            command: "ls".to_owned(),
            service: None,
            url: None,
            outcome: super::Outcome::Deny {
                rule: None,
                upstream_credential_index: None,
                reason: "only git".to_owned(),
            },
            refs: Vec::new(),
            exit_status: 1,
        };
        assert_eq!(
            entry.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"ls","decision":"deny","reason":"only git","exit_status":1}"#
        );
    }

    #[test]
    fn a_time_before_the_epoch_is_zero() {
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(5);
        assert_eq!(super::unix_seconds(before), 0);
        let after = std::time::UNIX_EPOCH + std::time::Duration::from_secs(5);
        assert_eq!(super::unix_seconds(after), 5);
    }
}
