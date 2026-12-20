//! The audit log: one JSON object per line for each request a client makes.

/// Where audit entries are kept.
///
/// Implementations may make the caller wait while they can't take more.
pub trait Log: Clone + Send + Sync + 'static {
    /// Keeps `entry`.
    fn append(&self, entry: Entry) -> impl Future<Output = ()> + Send;
}

/// What happened to one request, once it is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// When the request came in, in seconds since the Unix epoch, or 0 for a time before it.
    pub ts: u64,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The identity the client authenticated as.
    pub identity: String,

    /// The command the client asked to run, as it sent it.
    pub command: String,

    /// How the request ended, with what was known of it by then.
    pub outcome: Outcome,
}

/// What a request asks for, once its command and its path are understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The git service the command names.
    pub service: String,

    /// The URL of the upstream repository the request path maps to.
    pub url: String,
}

/// The access rule that allowed a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedRule {
    /// The rule's index among the configuration's `repositories`.
    pub repository_rule: usize,

    /// The name of the upstream credential chain the rule names.
    pub upstream_credential: String,
}

/// What relaying a request to its upstream involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relayed {
    /// The index, in the rule's credential chain, of the credential that logged in upstream.
    pub upstream_credential_index: usize,

    /// The refs a push updated, or tried to. A fetch has none.
    pub refs: Vec<String>,
}

/// How a request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The policy allowed it, and the upstream ran it to the end.
    Allow {
        /// What it asked for.
        asked: Asked,

        /// The rule that allowed it.
        rule: AppliedRule,

        /// What relaying it involved.
        relayed: Relayed,

        /// The exit status the upstream gave, which the client got.
        exit_status: u32,
    },

    /// The policy refused it. The client got exit status 1.
    Deny {
        /// How far the request had got.
        reached: Reached,

        /// Why it was refused.
        reason: String,
    },

    /// The policy allowed it, but it failed on the way: the upstream was unreachable, refused
    /// the login, or similar. The client got exit status 1.
    Error {
        /// What it asked for.
        asked: Asked,

        /// The rule that allowed it.
        rule: AppliedRule,

        /// What relaying it involved, if it got as far as a login upstream.
        relayed: Option<Relayed>,

        /// What failed.
        reason: String,
    },
}

/// How far a refused request had got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reached {
    /// No further than its command.
    Command,

    /// A git service, named by the command, with a path that maps to no repository.
    Service(String),

    /// A repository, which no rule lets the identity use as asked.
    Repository(Asked),

    /// The upstream, under a rule: a push whose ref updates the rule doesn't allow.
    Upstream {
        /// What it asked for.
        asked: Asked,

        /// The rule that allowed it as far as the upstream.
        rule: AppliedRule,

        /// What relaying it involved.
        relayed: Relayed,
    },
}

impl Asked {
    /// What a request for `service` on the repository at `url` asks for.
    pub fn new(service: impl AsRef<str>, url: impl Into<String>) -> Self {
        Self {
            service: service.as_ref().to_owned(),
            url: url.into(),
        }
    }
}

impl AppliedRule {
    /// The rule at `repository_rule` among the configuration's `repositories`, which names the
    /// credential chain `upstream_credential`.
    pub fn new(repository_rule: usize, upstream_credential: impl AsRef<str>) -> Self {
        Self {
            repository_rule,
            upstream_credential: upstream_credential.as_ref().to_owned(),
        }
    }
}

impl Relayed {
    /// A relay with the credential at `upstream_credential_index` of the rule's chain, which
    /// updated or tried to update `refs`.
    pub fn new(
        upstream_credential_index: usize,
        refs: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        Self {
            upstream_credential_index,
            refs: refs
                .into_iter()
                .map(|name| name.as_ref().to_owned())
                .collect(),
        }
    }
}

impl Reached {
    /// As far as `service`, with a path that maps to no repository.
    pub fn service(service: impl AsRef<str>) -> Self {
        Self::Service(service.as_ref().to_owned())
    }
}

/// `at` in seconds since the Unix epoch, or 0 for a time before it.
fn unix_seconds(at: std::time::SystemTime) -> u64 {
    at.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// An entry as its line is written: every field a line can have, in the line's order.
#[derive(serde::Serialize)]
struct Line<'a> {
    /// [`Entry::ts`].
    ts: u64,

    /// [`Entry::peer`].
    peer: std::net::SocketAddr,

    /// [`Entry::identity`].
    identity: &'a str,

    /// [`Entry::command`].
    command: &'a str,

    /// [`Asked::service`], or the service alone of a request that got no further.
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,

    /// [`Asked::url`].
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,

    /// [`AppliedRule::repository_rule`].
    #[serde(skip_serializing_if = "Option::is_none")]
    repository_rule: Option<usize>,

    /// [`AppliedRule::upstream_credential`].
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_credential: Option<&'a str>,

    /// [`Relayed::upstream_credential_index`].
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_credential_index: Option<usize>,

    /// The outcome's name: `allow`, `deny` or `error`.
    decision: &'static str,

    /// Why a request that didn't go through didn't.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,

    /// [`Relayed::refs`].
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    refs: &'a [String],

    /// [`Entry::exit_status`].
    exit_status: u32,
}

impl Entry {
    /// The entry for a request that came in at `at` from `peer`, logged in as `identity`, asked
    /// to run `command` and ended with `outcome`.
    pub fn new(
        at: std::time::SystemTime,
        peer: std::net::SocketAddr,
        identity: impl AsRef<str>,
        command: impl Into<String>,
        outcome: Outcome,
    ) -> Self {
        Self {
            ts: unix_seconds(at),
            peer,
            identity: identity.as_ref().to_owned(),
            command: command.into(),
            outcome,
        }
    }

    /// What the request asked for, if it got as far as a repository.
    pub fn asked(&self) -> Option<&Asked> {
        match &self.outcome {
            Outcome::Allow { asked, .. } | Outcome::Error { asked, .. } => Some(asked),
            Outcome::Deny { reached, .. } => match reached {
                Reached::Command | Reached::Service(_) => None,
                Reached::Repository(asked) | Reached::Upstream { asked, .. } => Some(asked),
            },
        }
    }

    /// The rule that allowed the request, if one did.
    pub fn rule(&self) -> Option<&AppliedRule> {
        match &self.outcome {
            Outcome::Allow { rule, .. } | Outcome::Error { rule, .. } => Some(rule),
            Outcome::Deny { reached, .. } => match reached {
                Reached::Upstream { rule, .. } => Some(rule),
                Reached::Command | Reached::Service(_) | Reached::Repository(_) => None,
            },
        }
    }

    /// What relaying the request involved, if it was relayed.
    pub fn relayed(&self) -> Option<&Relayed> {
        match &self.outcome {
            Outcome::Allow { relayed, .. } => Some(relayed),
            Outcome::Error { relayed, .. } => relayed.as_ref(),
            Outcome::Deny { reached, .. } => match reached {
                Reached::Upstream { relayed, .. } => Some(relayed),
                Reached::Command | Reached::Service(_) | Reached::Repository(_) => None,
            },
        }
    }

    /// The exit status the client got: the upstream's for a request that went through, and 1
    /// for the rest.
    pub fn exit_status(&self) -> u32 {
        match &self.outcome {
            Outcome::Allow { exit_status, .. } => *exit_status,
            Outcome::Deny { .. } | Outcome::Error { .. } => 1,
        }
    }

    /// The entry as one line of JSON, without the line break.
    pub fn to_line(&self) -> String {
        let asked = self.asked();
        let rule = self.rule();
        let relayed = self.relayed();
        let service = match &self.outcome {
            Outcome::Deny {
                reached: Reached::Service(service),
                ..
            } => Some(service.as_str()),
            _ => asked.map(|asked| asked.service.as_str()),
        };
        let (decision, reason) = match &self.outcome {
            Outcome::Allow { .. } => ("allow", None),
            Outcome::Deny { reason, .. } => ("deny", Some(reason.as_str())),
            Outcome::Error { reason, .. } => ("error", Some(reason.as_str())),
        };
        let line = Line {
            ts: self.ts,
            peer: self.peer,
            identity: &self.identity,
            command: &self.command,
            service,
            url: asked.map(|asked| asked.url.as_str()),
            repository_rule: rule.map(|rule| rule.repository_rule),
            upstream_credential: rule.map(|rule| rule.upstream_credential.as_str()),
            upstream_credential_index: relayed.map(|relayed| relayed.upstream_credential_index),
            decision,
            reason,
            refs: relayed.map_or(&[], |relayed| relayed.refs.as_slice()),
            exit_status: self.exit_status(),
        };
        serde_json::to_string(&line).expect("every field serialises to plain JSON")
    }
}

#[cfg(test)]
mod tests {
    /// An entry from alice, with `command` and `outcome`.
    fn entry(command: &str, outcome: super::Outcome) -> super::Entry {
        super::Entry::new(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1),
            "127.0.0.1:5000".parse().unwrap(),
            "alice",
            command,
            outcome,
        )
    }

    /// A push to `a/b`.
    fn asked() -> super::Asked {
        super::Asked::new("git-receive-pack", "git@github.com:a/b")
    }

    /// The first rule, with the credential chain `me`.
    fn rule() -> super::AppliedRule {
        super::AppliedRule::new(0, "me")
    }

    /// A relay with the chain's second credential, which updated `refs/heads/main`.
    fn relayed() -> super::Relayed {
        super::Relayed::new(1, ["refs/heads/main"])
    }

    #[test]
    fn line_format() {
        let denied = entry(
            "git-receive-pack '/github/a/b.git'",
            super::Outcome::Deny {
                reached: super::Reached::Upstream {
                    asked: asked(),
                    rule: rule(),
                    relayed: relayed(),
                },
                reason: "pushing to refs/heads/main is not allowed".to_owned(),
            },
        );
        assert_eq!(
            denied.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"git-receive-pack '/github/a/b.git'","service":"git-receive-pack","url":"git@github.com:a/b","repository_rule":0,"upstream_credential":"me","upstream_credential_index":1,"decision":"deny","reason":"pushing to refs/heads/main is not allowed","refs":["refs/heads/main"],"exit_status":1}"#
        );
    }

    #[test]
    fn an_allowed_request_has_no_reason_and_the_upstreams_status() {
        let allowed = entry(
            "git-receive-pack 'a/b'",
            super::Outcome::Allow {
                asked: asked(),
                rule: rule(),
                relayed: relayed(),
                exit_status: 3,
            },
        );
        assert_eq!(
            allowed.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"git-receive-pack 'a/b'","service":"git-receive-pack","url":"git@github.com:a/b","repository_rule":0,"upstream_credential":"me","upstream_credential_index":1,"decision":"allow","refs":["refs/heads/main"],"exit_status":3}"#
        );
    }

    #[test]
    fn leaves_out_what_a_request_never_reached() {
        let reason = || "refused".to_owned();
        let at_command = entry(
            "ls",
            super::Outcome::Deny {
                reached: super::Reached::Command,
                reason: reason(),
            },
        );
        assert_eq!(
            at_command.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"ls","decision":"deny","reason":"refused","exit_status":1}"#
        );
        let at_service = entry(
            "git-upload-pack 'nowhere'",
            super::Outcome::Deny {
                reached: super::Reached::service("git-upload-pack"),
                reason: reason(),
            },
        );
        assert_eq!(
            at_service.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"git-upload-pack 'nowhere'","service":"git-upload-pack","decision":"deny","reason":"refused","exit_status":1}"#
        );
        let before_login = entry(
            "git-receive-pack 'a/b'",
            super::Outcome::Error {
                asked: asked(),
                rule: rule(),
                relayed: None,
                reason: reason(),
            },
        );
        assert_eq!(
            before_login.to_line(),
            r#"{"ts":1,"peer":"127.0.0.1:5000","identity":"alice","command":"git-receive-pack 'a/b'","service":"git-receive-pack","url":"git@github.com:a/b","repository_rule":0,"upstream_credential":"me","decision":"error","reason":"refused","exit_status":1}"#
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
