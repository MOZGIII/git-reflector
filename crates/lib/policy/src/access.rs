//! Access rules and the limits they put on pushes.

use mitsein::prelude::*;

/// Who may use which repositories, how, and with which upstream credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule<Credential> {
    /// The identities the rule is for.
    pub identities: Vec1<crate::IdentityName>,

    /// A pattern over the URLs of the repositories the rule is for.
    pub url: gr_repo_url::Pattern,

    /// What the identities may do there.
    pub permission: Permission,

    /// The credential to reach the upstream with.
    pub upstream_credential: Credential,

    /// Whether someone is asked before a request the rule allows goes ahead.
    pub confirm: bool,
}

/// What an access rule allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permission {
    /// Fetching only.
    Read,

    /// Fetching, and pushing within the limits.
    Write(PushRules),
}

/// The limits on what a push may change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRules {
    /// The refs a push may change.
    pub refs: RefFilter,

    /// Whether a push may delete refs.
    pub allow_delete: bool,
}

/// Which refs a push may change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefFilter {
    /// Any ref.
    Any,

    /// Refs that match one of these globs, such as `refs/heads/agent/*`.
    Matching(Vec1<crate::RefGlob>),
}

/// What a push does to a ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChange {
    /// Creates or moves the ref.
    Set,

    /// Deletes the ref.
    Delete,
}

/// Why a push may not change a ref.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RefUpdateError {
    /// The push deletes a ref, and the rule doesn't allow deletes.
    #[error("deleting {0} is not allowed")]
    Delete(crate::RefName),

    /// The ref matches none of the rule's globs.
    #[error("pushing to {0} is not allowed")]
    Ref(crate::RefName),
}

impl PushRules {
    /// Whether a push may make `change` to `refname`.
    pub fn check(&self, refname: &crate::RefName, change: RefChange) -> Result<(), RefUpdateError> {
        if change == RefChange::Delete && !self.allow_delete {
            return Err(RefUpdateError::Delete(refname.clone()));
        }
        match &self.refs {
            RefFilter::Any => Ok(()),
            RefFilter::Matching(globs) => {
                if globs.iter().any(|glob| glob.matches(refname)) {
                    Ok(())
                } else {
                    Err(RefUpdateError::Ref(refname.clone()))
                }
            }
        }
    }
}

/// An access rule that allows reading, and where it stands in
/// [`Policy::access`](crate::Policy::access).
#[derive(Debug)]
pub struct ReadGrant<'a, Credential> {
    /// The rule's index.
    pub index: usize,

    /// The first rule that names the identity for the repository.
    pub rule: &'a Rule<Credential>,
}

/// An access rule that allows pushing, where it stands in
/// [`Policy::access`](crate::Policy::access), and its limits.
#[derive(Debug)]
pub struct WriteGrant<'a, Credential> {
    /// The rule's index.
    pub index: usize,

    /// The first rule that names the identity for the repository.
    pub rule: &'a Rule<Credential>,

    /// The rule's limits on pushes.
    pub push: &'a PushRules,
}

#[cfg(test)]
mod tests {
    use mitsein::prelude::*;

    /// The ref `name`.
    fn r(name: &str) -> crate::RefName {
        name.parse().unwrap()
    }

    /// Rules that allow pushing to agent branches, without deletes.
    fn agent_branches() -> crate::access::PushRules {
        crate::access::PushRules {
            refs: crate::access::RefFilter::Matching(Vec1::from_one(
                "refs/heads/agent/*".parse().unwrap(),
            )),
            allow_delete: false,
        }
    }

    #[test]
    fn ref_globs() {
        let rules = agent_branches();
        assert!(
            rules
                .check(&r("refs/heads/agent/x"), crate::access::RefChange::Set)
                .is_ok()
        );
        assert!(
            rules
                .check(&r("refs/heads/agent/a/b"), crate::access::RefChange::Set)
                .is_ok()
        );
        assert_eq!(
            rules.check(&r("refs/heads/main"), crate::access::RefChange::Set),
            Err(crate::access::RefUpdateError::Ref(r("refs/heads/main")))
        );
        assert!(
            rules
                .check(&r("refs/heads/Agent/x"), crate::access::RefChange::Set)
                .is_err()
        );
    }

    #[test]
    fn deletes() {
        let rules = agent_branches();
        assert_eq!(
            rules.check(&r("refs/heads/agent/x"), crate::access::RefChange::Delete),
            Err(crate::access::RefUpdateError::Delete(r(
                "refs/heads/agent/x"
            )))
        );
        let rules = crate::access::PushRules {
            allow_delete: true,
            ..agent_branches()
        };
        assert!(
            rules
                .check(&r("refs/heads/agent/x"), crate::access::RefChange::Delete)
                .is_ok()
        );
        assert!(
            rules
                .check(&r("refs/heads/main"), crate::access::RefChange::Delete)
                .is_err()
        );
    }
}
