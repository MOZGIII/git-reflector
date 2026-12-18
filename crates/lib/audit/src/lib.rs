//! The audit log: one JSON object per line for each request a client makes.

/// Where audit entries are kept.
///
/// Implementations may make the caller wait while they can't take more, so the requests that
/// make entries slow down with the log rather than pile up in memory.
pub trait Log: Clone + Send + Sync + 'static {
    /// Keeps `entry`.
    fn append(&self, entry: Entry) -> impl Future<Output = ()> + Send;
}

/// What happened to one request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Entry {
    /// When the request was decided, in seconds since the Unix epoch.
    pub ts: u64,

    /// The client's address.
    pub peer: String,

    /// The identity the client authenticated as.
    pub identity: String,

    /// The command the client asked to run, as it sent it.
    pub command: String,

    /// The git service the command names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,

    /// The URL of the upstream repository the request path maps to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// The access rule that decided, if one did.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub rule: Option<AppliedRule>,

    /// The outcome, and why for a request that didn't go through.
    #[serde(flatten)]
    pub outcome: Outcome,

    /// The refs a push updated, or tried to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,

    /// The exit status the client got.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<u32>,
}

/// The access rule that decided a request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AppliedRule {
    /// The rule's index among the configuration's `repositories`.
    pub repository_rule: usize,

    /// The name of the upstream credential chain the rule names.
    pub upstream_credential: String,

    /// The index, in that chain, of the credential that logged in upstream, once one has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_credential_index: Option<usize>,
}

/// The outcome of a request, written as its `decision` and, unless it went through, a
/// `reason`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum Outcome {
    /// Not decided yet. An entry recorded like this is for a request the reflector didn't
    /// finish handling.
    Pending,

    /// The policy allowed it, and it went upstream.
    Allow,

    /// The policy refused it.
    Deny {
        /// Why.
        reason: String,
    },

    /// The policy allowed it, but it failed on the way: the upstream was unreachable, refused
    /// the login, or similar.
    Error {
        /// What failed.
        reason: String,
    },
}

impl Entry {
    /// An entry for `command` from `identity`, stamped `at`, to fill in as the request goes on.
    pub fn new(at: std::time::SystemTime, peer: String, identity: String, command: String) -> Self {
        let ts = at
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self {
            ts,
            peer,
            identity,
            command,
            service: None,
            url: None,
            rule: None,
            outcome: Outcome::Pending,
            refs: Vec::new(),
            exit_status: None,
        }
    }

    /// The entry as one line of JSON, without the line break.
    pub fn to_line(&self) -> String {
        // Every field serialises to plain JSON, so this can't fail.
        serde_json::to_string(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn line_format() {
        let mut entry = super::Entry::new(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1),
            "127.0.0.1:5000".to_owned(),
            "alice".to_owned(),
            "git-receive-pack '/github/a/b.git'".to_owned(),
        );
        entry.service = Some("git-receive-pack".to_owned());
        entry.url = Some("git@github.com:a/b".to_owned());
        entry.rule = Some(super::AppliedRule {
            repository_rule: 0,
            upstream_credential: "me".to_owned(),
            upstream_credential_index: Some(1),
        });
        entry.outcome = super::Outcome::Deny {
            reason: "pushing to refs/heads/main is not allowed".to_owned(),
        };
        entry.refs = vec!["refs/heads/main".to_owned()];
        entry.exit_status = Some(1);
        assert_eq!(
            entry.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"git-receive-pack '/github/a/b.git'","service":"git-receive-pack","url":"git@github.com:a/b","repository_rule":0,"upstream_credential":"me","upstream_credential_index":1,"decision":"deny","reason":"pushing to refs/heads/main is not allowed","refs":["refs/heads/main"],"exit_status":1}"#
        );
    }

    #[test]
    fn leaves_out_empty_fields() {
        let entry = super::Entry::new(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1),
            "127.0.0.1:5000".to_owned(),
            "alice".to_owned(),
            "ls".to_owned(),
        );
        assert_eq!(
            entry.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"ls","decision":"pending"}"#
        );
    }
}
