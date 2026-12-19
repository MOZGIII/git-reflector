//! Who may reach which upstream repository, and how: identities, rewrites and access rules.

mod access;
mod identity;
mod ref_glob;
mod ref_name;
mod rewrite;

pub use self::access::{
    AccessRule, Permission, PushRules, RefChange, RefFilter, RefUpdateError, WriteGrant,
};
pub use self::identity::{IdentityName, ParseIdentityNameError};
pub use self::ref_glob::{ParseRefGlobError, RefGlob};
pub use self::ref_name::{ParseRefNameError, RefName};
pub use self::rewrite::{ResolveError, Rewrite};

/// The whole policy, generic over what an access rule names as its upstream credential.
#[derive(Debug, Clone)]
pub struct Policy<C> {
    /// The identity each client key belongs to.
    pub identities: std::collections::HashMap<ssh_key::public::KeyData, IdentityName>,

    /// How each upstream host, or port of one, treats repository paths. Hosts not listed get
    /// the defaults.
    pub hosts: std::collections::HashMap<gr_repo::HostSelector, gr_repo::url_pattern::MatchOptions>,

    /// The rewrites, in order: the first that fits a request path maps it.
    pub rewrites: Vec<Rewrite>,

    /// The access rules, in order: the first that names the identity and matches the
    /// repository decides.
    pub access: Vec<AccessRule<C>>,
}

/// An access rule that allows reading, and where it stands in [`Policy::access`].
#[derive(Debug)]
pub struct ReadGrant<'a, C> {
    /// The rule's index.
    pub index: usize,

    /// The first rule that names the identity for the repository.
    pub rule: &'a AccessRule<C>,
}

/// No access rule names the identity for the repository.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no access rule allows {identity} to use {}", repo.exact_spelling())]
pub struct NoRuleError {
    /// The identity that asked.
    pub identity: IdentityName,

    /// The repository it asked for.
    pub repo: gr_repo::Url,
}

/// Why an identity may not push to a repository.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizeWriteError {
    /// No access rule names the identity for the repository.
    #[error(transparent)]
    NoRule(#[from] NoRuleError),

    /// The deciding rule allows reading only.
    #[error("{identity} has read-only access to {}", repo.exact_spelling())]
    ReadOnly {
        /// The identity that asked.
        identity: IdentityName,

        /// The repository it asked for.
        repo: gr_repo::Url,
    },
}

impl<C> Policy<C> {
    /// The identity `key` belongs to.
    pub fn identify(&self, key: &ssh_key::public::KeyData) -> Option<&IdentityName> {
        self.identities.get(key)
    }

    /// How the host at `address` treats repository paths.
    pub fn match_options(&self, address: &gr_repo::Address) -> gr_repo::url_pattern::MatchOptions {
        gr_repo::HostSelector::lookup(&self.hosts, address)
            .copied()
            .unwrap_or_default()
    }

    /// Maps a path a client asked for to the upstream repository it names.
    pub fn resolve(&self, request: &str) -> Result<gr_repo::Url, ResolveError> {
        crate::rewrite::resolve(&self.rewrites, request)
    }

    /// The rule that decides access for `identity` to `repo`, and its index.
    fn find(
        &self,
        identity: &IdentityName,
        repo: &gr_repo::Url,
    ) -> Result<(usize, &AccessRule<C>), NoRuleError> {
        let options = self.match_options(&repo.address);
        self.access
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.identities.contains(identity) && rule.url.matches(repo, options))
            .ok_or_else(|| NoRuleError {
                identity: identity.clone(),
                repo: repo.clone(),
            })
    }

    /// The rule that lets `identity` fetch from `repo`.
    pub fn authorize_read(
        &self,
        identity: &IdentityName,
        repo: &gr_repo::Url,
    ) -> Result<ReadGrant<'_, C>, NoRuleError> {
        let (index, rule) = self.find(identity, repo)?;
        Ok(ReadGrant { index, rule })
    }

    /// The rule that lets `identity` push to `repo`, with the limits it puts on the push.
    pub fn authorize_write(
        &self,
        identity: &IdentityName,
        repo: &gr_repo::Url,
    ) -> Result<WriteGrant<'_, C>, AuthorizeWriteError> {
        let (index, rule) = self.find(identity, repo)?;
        match &rule.permission {
            Permission::Read => Err(AuthorizeWriteError::ReadOnly {
                identity: identity.clone(),
                repo: repo.clone(),
            }),
            Permission::Write(push) => Ok(WriteGrant { index, rule, push }),
        }
    }
}

#[cfg(test)]
mod tests {
    use mitsein::prelude::*;

    /// A client key.
    const K1: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// Another client key.
    const K2: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf";

    /// The key data of an OpenSSH public key line.
    fn key(s: &str) -> ssh_key::public::KeyData {
        ssh_key::PublicKey::from_openssh(s)
            .unwrap()
            .key_data()
            .clone()
    }

    /// Parses `s`, which the test expects to be valid.
    fn id(s: &str) -> crate::IdentityName {
        s.parse().unwrap()
    }

    /// Parses `s`, which the test expects to be valid.
    fn url(s: &str) -> gr_repo::Url {
        s.parse().unwrap()
    }

    /// A policy in which `alice` may push agent branches to one repository and read the rest of
    /// its organisation, and `bob` may only read. Credentials are names.
    fn policy() -> crate::Policy<&'static str> {
        crate::Policy {
            identities: [(key(K1), id("alice")), (key(K2), id("bob"))].into(),
            hosts: [(
                "github.com".parse().unwrap(),
                gr_repo::url_pattern::MatchOptions {
                    case: gr_repo::glob::Case::Insensitive,
                    leading_slash: gr_repo::url_pattern::LeadingSlash::Ignored,
                    git_suffix: gr_repo::url_pattern::GitSuffix::Ignored,
                },
            )]
            .into(),
            rewrites: vec![
                crate::Rewrite::Prefix {
                    path: Some("github".parse().unwrap()),
                    url: "git@github.com:*".parse().unwrap(),
                },
                crate::Rewrite::Exact {
                    path: "backend".parse().unwrap(),
                    url: url("git@github.com:myorg/backend.git"),
                },
            ],
            access: vec![
                crate::AccessRule {
                    identities: Vec1::from_one(id("alice")),
                    url: "git@github.com:myorg/backend".parse().unwrap(),
                    permission: crate::Permission::Write(crate::PushRules {
                        refs: crate::RefFilter::Matching(Vec1::from_one(
                            "refs/heads/agent/*".parse().unwrap(),
                        )),
                        allow_delete: false,
                    }),
                    upstream_credential: "me",
                },
                crate::AccessRule {
                    identities: vec![id("alice"), id("bob")].try_into().unwrap(),
                    url: "git@github.com:myorg/*".parse().unwrap(),
                    permission: crate::Permission::Read,
                    upstream_credential: "deploy",
                },
            ],
        }
    }

    #[test]
    fn identifies_keys() {
        let p = policy();
        assert_eq!(p.identify(&key(K1)), Some(&id("alice")));
        assert_eq!(p.identify(&key(K2)), Some(&id("bob")));
        let unknown =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO";
        assert_eq!(p.identify(&key(unknown)), None);
    }

    #[test]
    fn first_matching_rule_decides() {
        let p = policy();
        let backend = p.resolve("/github/myorg/backend.git").unwrap();
        let docs = p.resolve("/github/myorg/docs").unwrap();

        let grant = p.authorize_write(&id("alice"), &backend).unwrap();
        assert_eq!((grant.index, grant.rule.upstream_credential), (0, "me"));

        let err = p.authorize_write(&id("bob"), &backend).unwrap_err();
        assert!(matches!(err, crate::AuthorizeWriteError::ReadOnly { .. }));
        let grant = p.authorize_read(&id("bob"), &backend).unwrap();
        assert_eq!((grant.index, grant.rule.upstream_credential), (1, "deploy"));

        assert!(matches!(
            p.authorize_write(&id("alice"), &docs),
            Err(crate::AuthorizeWriteError::ReadOnly { .. })
        ));
        assert!(p.authorize_read(&id("carol"), &docs).is_err());
    }

    #[test]
    fn host_options_apply() {
        let p = policy();
        // Spelled differently, the backend still hits the rule written for it, not the broader
        // read-only one.
        let backend = p.resolve("/github/MyOrg/Backend").unwrap();
        assert_eq!(p.authorize_write(&id("alice"), &backend).unwrap().index, 0);
        let absolute = url("ssh://git@github.com/myorg/backend");
        assert_eq!(p.authorize_write(&id("alice"), &absolute).unwrap().index, 0);

        let mut strict = policy();
        strict.hosts.clear();
        let backend = strict.resolve("/github/MyOrg/backend").unwrap();
        assert!(strict.authorize_read(&id("alice"), &backend).is_err());
    }
}
