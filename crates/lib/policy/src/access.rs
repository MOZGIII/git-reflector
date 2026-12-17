//! Access rules and the limits they put on pushes.

/// Who may use which repositories, how, and with which upstream credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRule<C> {
    /// The identities the rule is for.
    pub identities: mitsein::vec1::Vec1<crate::IdentityName>,

    /// A pattern over the URLs of the repositories the rule is for.
    pub url: git_reflector_repo::Pattern,

    /// What the identities may do there.
    pub permission: Permission,

    /// The credential to reach the upstream with.
    pub upstream_credential: C,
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
    Matching(mitsein::vec1::Vec1<String>),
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
    Delete(String),

    /// The ref matches none of the rule's globs.
    #[error("pushing to {0} is not allowed")]
    Ref(String),
}

impl PushRules {
    /// Whether a push may make `change` to `refname`.
    pub fn check(&self, refname: &str, change: RefChange) -> Result<(), RefUpdateError> {
        if change == RefChange::Delete && !self.allow_delete {
            return Err(RefUpdateError::Delete(refname.to_owned()));
        }
        match &self.refs {
            RefFilter::Any => Ok(()),
            RefFilter::Matching(globs) => {
                let case = git_reflector_repo::glob::Case::Sensitive;
                if globs
                    .iter()
                    .any(|glob| git_reflector_repo::glob::matches(glob, refname, case))
                {
                    Ok(())
                } else {
                    Err(RefUpdateError::Ref(refname.to_owned()))
                }
            }
        }
    }

    /// Whether every push needs its ref updates checked, or any push passes.
    pub fn restricts(&self) -> bool {
        !self.allow_delete || self.refs != RefFilter::Any
    }
}

/// An access rule that allows pushing, where it stands in
/// [`Policy::access`](crate::Policy::access), and its limits.
#[derive(Debug)]
pub struct WriteGrant<'a, C> {
    /// The rule's index.
    pub index: usize,

    /// The rule.
    pub rule: &'a AccessRule<C>,

    /// The rule's limits on pushes.
    pub push: &'a PushRules,
}

#[cfg(test)]
mod tests {
    /// Rules that allow pushing to agent branches, without deletes.
    fn agent_branches() -> crate::PushRules {
        crate::PushRules {
            refs: crate::RefFilter::Matching(mitsein::vec1::Vec1::from_one(
                "refs/heads/agent/*".to_owned(),
            )),
            allow_delete: false,
        }
    }

    #[test]
    fn ref_globs() {
        let rules = agent_branches();
        assert!(
            rules
                .check("refs/heads/agent/x", crate::RefChange::Set)
                .is_ok()
        );
        assert!(
            rules
                .check("refs/heads/agent/a/b", crate::RefChange::Set)
                .is_ok()
        );
        assert_eq!(
            rules.check("refs/heads/main", crate::RefChange::Set),
            Err(crate::RefUpdateError::Ref("refs/heads/main".to_owned()))
        );
        assert!(
            rules
                .check("refs/heads/Agent/x", crate::RefChange::Set)
                .is_err()
        );
    }

    #[test]
    fn deletes() {
        let rules = agent_branches();
        assert_eq!(
            rules.check("refs/heads/agent/x", crate::RefChange::Delete),
            Err(crate::RefUpdateError::Delete(
                "refs/heads/agent/x".to_owned()
            ))
        );
        let rules = crate::PushRules {
            allow_delete: true,
            ..agent_branches()
        };
        assert!(
            rules
                .check("refs/heads/agent/x", crate::RefChange::Delete)
                .is_ok()
        );
        assert!(
            rules
                .check("refs/heads/main", crate::RefChange::Delete)
                .is_err()
        );
    }

    #[test]
    fn restricts() {
        assert!(agent_branches().restricts());
        let open = crate::PushRules {
            refs: crate::RefFilter::Any,
            allow_delete: true,
        };
        assert!(!open.restricts());
        let no_delete = crate::PushRules {
            allow_delete: false,
            ..open
        };
        assert!(no_delete.restricts());
    }
}
