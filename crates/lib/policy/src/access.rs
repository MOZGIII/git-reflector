//! Access rules and the limits they put on pushes.

use mitsein::prelude::*;

/// Who may use which repositories, how, and with which upstream credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule<Credential> {
    /// The identities the rule is for.
    pub identities: Vec1<crate::IdentityName>,

    /// Patterns over the URLs of the repositories the rule is for: it is for a repository that
    /// any of them matches.
    pub urls: Vec1<gr_repo_url::Pattern>,

    /// What the identities may do with them.
    pub allows: Allows,

    /// The credential to reach the upstream with.
    pub upstream_credential: Credential,

    /// Whether someone is asked before a request the rule allows goes ahead.
    pub confirm: bool,
}

/// What a rule lets its identities do with a repository. A rule that allows nothing can't be
/// said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allows {
    /// Fetching, and no pushing.
    Fetch,

    /// Pushing what the rules let through, and no fetching.
    Push(PushRules),

    /// Fetching, and pushing what the rules let through.
    FetchAndPush(PushRules),
}

impl Allows {
    /// Whether fetching is allowed.
    pub fn fetch(&self) -> bool {
        match self {
            Self::Fetch | Self::FetchAndPush(_) => true,
            Self::Push(_) => false,
        }
    }

    /// Whether pushing is allowed, and what a push may change if it is.
    pub fn push(&self) -> Pushing<'_> {
        match self {
            Self::Fetch => Pushing::NotAllowed,
            Self::Push(rules) | Self::FetchAndPush(rules) => Pushing::Allowed(rules),
        }
    }
}

/// Whether a rule lets its identities push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushing<'a> {
    /// It lets them push nothing.
    NotAllowed,

    /// It lets them push what these rules let through.
    Allowed(&'a PushRules),
}

/// What a push may change: for each ref, the first of these that is for it says what may be
/// done to it, and a ref that none is for may not be pushed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRules(pub Vec1<PushRule>);

/// What a push may do to some refs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRule {
    /// The refs it is for.
    pub refs: RefFilter,

    /// What a push may do to one of them, if anything.
    pub pushes: Pushes,
}

impl PushRule {
    /// A rule that lets a push do anything to `refs`.
    pub fn anything(refs: RefFilter) -> Self {
        Self {
            refs,
            pushes: Pushes::Allowed(Changes::ALL),
        }
    }

    /// A rule that lets no push touch `refs`: one that takes them out of what a rule after
    /// it is for.
    pub fn refusing(refs: RefFilter) -> Self {
        Self {
            refs,
            pushes: Pushes::Refused,
        }
    }
}

/// What a push rule says of its refs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pushes {
    /// A push may not touch them. Since the first rule that is for a ref decides, this keeps
    /// them from a rule after it that would take them too: `refs/heads/main` from one for
    /// `refs/heads/*`.
    Refused,

    /// A push may do these things to them.
    Allowed(Changes),
}

impl Pushes {
    /// Whether a push may make `change`.
    pub fn allows(self, change: RefChange) -> bool {
        match self {
            Self::Refused => false,
            Self::Allowed(changes) => changes.allows(change),
        }
    }
}

/// What a push may do to a ref: at least one of creating it, moving it and deleting it. A
/// rule that lets a push do none of them can't be said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changes {
    /// Whether a push may create the ref.
    create: bool,

    /// Whether a push may move the ref.
    update: bool,

    /// Whether a push may delete the ref.
    delete: bool,
}

impl Changes {
    /// All three.
    pub const ALL: Self = Self {
        create: true,
        update: true,
        delete: true,
    };

    /// These of the three, if they are any.
    pub fn new(create: bool, update: bool, delete: bool) -> Option<Self> {
        (create || update || delete).then_some(Self {
            create,
            update,
            delete,
        })
    }

    /// Whether `change` is one of them.
    pub fn allows(self, change: RefChange) -> bool {
        match change {
            RefChange::Create => self.create,
            RefChange::Update => self.update,
            RefChange::Delete => self.delete,
        }
    }
}

/// Which refs a push rule is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefFilter {
    /// Any ref.
    Any,

    /// Refs that match one of these globs, such as `refs/heads/agent/*`.
    Matching(Vec1<crate::RefGlob>),
}

impl RefFilter {
    /// Whether `refname` is one of the refs.
    fn takes(&self, refname: &crate::RefName) -> bool {
        match self {
            Self::Any => true,
            Self::Matching(globs) => globs.iter().any(|glob| glob.matches(refname)),
        }
    }
}

/// What a push does to a ref, as the push says it. The upstream holds the push to that: it
/// takes a creation only of a ref that isn't there, and a move or a deletion only of one that
/// is where the push says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChange {
    /// Creates the ref.
    Create,

    /// Moves the ref.
    Update,

    /// Deletes the ref.
    Delete,
}

/// Why a push may not change a ref.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RefUpdateError {
    /// The push creates a ref that the rule for it doesn't let a push create.
    #[error("creating {0} is not allowed")]
    Create(crate::RefName),

    /// The push moves a ref that the rule for it doesn't let a push move.
    #[error("updating {0} is not allowed")]
    Update(crate::RefName),

    /// The push deletes a ref that the rule for it doesn't let a push delete.
    #[error("deleting {0} is not allowed")]
    Delete(crate::RefName),

    /// No push rule is for the ref.
    #[error("pushing to {0} is not allowed")]
    Ref(crate::RefName),
}

impl PushRules {
    /// Rules that let a push do anything to any ref.
    pub fn anything() -> Self {
        Self(Vec1::from_one(PushRule::anything(RefFilter::Any)))
    }

    /// Whether a push may make `change` to `refname`.
    pub fn check(&self, refname: &crate::RefName, change: RefChange) -> Result<(), RefUpdateError> {
        let rule = self.0.iter().find(|rule| rule.refs.takes(refname));
        let rule = rule.ok_or_else(|| RefUpdateError::Ref(refname.clone()))?;
        if rule.pushes.allows(change) {
            return Ok(());
        }
        if rule.pushes == Pushes::Refused {
            return Err(RefUpdateError::Ref(refname.clone()));
        }
        Err(match change {
            RefChange::Create => RefUpdateError::Create(refname.clone()),
            RefChange::Update => RefUpdateError::Update(refname.clone()),
            RefChange::Delete => RefUpdateError::Delete(refname.clone()),
        })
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

    /// The refs that match `glob`.
    fn matching(glob: &str) -> crate::access::RefFilter {
        crate::access::RefFilter::Matching(Vec1::from_one(glob.parse().unwrap()))
    }

    #[test]
    fn changes_are_at_least_one() {
        assert_eq!(crate::access::Changes::new(false, false, false), None);
        assert_eq!(
            crate::access::Changes::new(true, true, true),
            Some(crate::access::Changes::ALL)
        );
        let only_delete = crate::access::Changes::new(false, false, true).unwrap();
        assert!(only_delete.allows(crate::access::RefChange::Delete));
        assert!(!only_delete.allows(crate::access::RefChange::Create));
        assert!(!only_delete.allows(crate::access::RefChange::Update));
    }

    /// Rules that let a push do anything to agent branches, only move `main`, and only delete
    /// the other branches.
    fn rules() -> crate::access::PushRules {
        let agent = crate::access::PushRule::anything(matching("refs/heads/agent/*"));
        let main = crate::access::PushRule {
            refs: matching("refs/heads/main"),
            pushes: crate::access::Pushes::Allowed(
                crate::access::Changes::new(false, true, false).unwrap(),
            ),
        };
        let rest = crate::access::PushRule {
            refs: matching("refs/heads/*"),
            pushes: crate::access::Pushes::Allowed(
                crate::access::Changes::new(false, false, true).unwrap(),
            ),
        };
        crate::access::PushRules(Vec1::from_head_and_tail(agent, [main, rest]))
    }

    #[test]
    fn the_first_rule_for_a_ref_says_what_a_push_may_do_to_it() {
        let rules = rules();
        let check = |name: &str, change| rules.check(&r(name), change);
        for change in [
            crate::access::RefChange::Create,
            crate::access::RefChange::Update,
            crate::access::RefChange::Delete,
        ] {
            assert!(check("refs/heads/agent/x", change).is_ok(), "{change:?}");
            assert!(check("refs/heads/agent/a/b", change).is_ok(), "{change:?}");
            // A ref that no rule is for.
            assert_eq!(
                check("refs/tags/v1", change),
                Err(crate::access::RefUpdateError::Ref(r("refs/tags/v1")))
            );
            // Globs go by case.
            assert!(check("refs/tags/Agent", change).is_err());
        }
        // `main` is the second rule's, though the third is for it too.
        assert!(check("refs/heads/main", crate::access::RefChange::Update).is_ok());
        assert_eq!(
            check("refs/heads/main", crate::access::RefChange::Create),
            Err(crate::access::RefUpdateError::Create(r("refs/heads/main")))
        );
        assert_eq!(
            check("refs/heads/main", crate::access::RefChange::Delete),
            Err(crate::access::RefUpdateError::Delete(r("refs/heads/main")))
        );
        assert!(check("refs/heads/old", crate::access::RefChange::Delete).is_ok());
        assert_eq!(
            check("refs/heads/old", crate::access::RefChange::Update),
            Err(crate::access::RefUpdateError::Update(r("refs/heads/old")))
        );
    }

    #[test]
    fn a_rule_that_refuses_its_refs_keeps_them_from_a_rule_after_it() {
        // Everything under `refs/heads`, except `main` and the releases.
        let kept = crate::access::RefFilter::Matching(Vec1::from_head_and_tail(
            "refs/heads/main".parse().unwrap(),
            ["refs/heads/release/*".parse().unwrap()],
        ));
        let rules = crate::access::PushRules(Vec1::from_head_and_tail(
            crate::access::PushRule::refusing(kept),
            [crate::access::PushRule::anything(matching("refs/heads/*"))],
        ));
        for change in [
            crate::access::RefChange::Create,
            crate::access::RefChange::Update,
            crate::access::RefChange::Delete,
        ] {
            assert!(rules.check(&r("refs/heads/feature"), change).is_ok());
            for refused in ["refs/heads/main", "refs/heads/release/1.0"] {
                assert_eq!(
                    rules.check(&r(refused), change),
                    Err(crate::access::RefUpdateError::Ref(r(refused)))
                );
            }
        }
    }

    #[test]
    fn anything_is_anything() {
        let rules = crate::access::PushRules::anything();
        for change in [
            crate::access::RefChange::Create,
            crate::access::RefChange::Update,
            crate::access::RefChange::Delete,
        ] {
            assert!(rules.check(&r("refs/notes/x"), change).is_ok());
        }
    }
}
