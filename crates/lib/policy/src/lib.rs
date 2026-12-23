//! Who may reach which upstream repository, and how: identities, rewrites and access rules.

pub mod access;
pub mod identity_name;
pub mod ref_glob;
pub mod ref_name;
pub mod request_path;
pub mod rewrite;

pub use self::identity_name::IdentityName;
pub use self::ref_glob::RefGlob;
pub use self::ref_name::RefName;
pub use self::request_path::RequestPath;
pub use self::rewrite::Rewrite;

/// How an upstream treats the paths of some of its repositories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamPaths {
    /// The repositories it is said of.
    pub url: gr_repo_url::Pattern,

    /// How their paths are matched.
    pub options: gr_repo_url::pattern::MatchOptions,
}

/// The whole policy, generic over what an access rule names as its upstream credential.
#[derive(Debug, Clone)]
pub struct Policy<Credential> {
    /// The identity each client key belongs to.
    pub identities: std::collections::HashMap<ssh_key::public::KeyData, IdentityName>,

    /// How upstreams treat repository paths, in order: the first whose URLs a repository is
    /// among says how its path is matched. A repository among none gets the defaults.
    pub upstream_paths: Vec<UpstreamPaths>,

    /// The rewrites, in order: the first that fits a request path maps it.
    pub rewrites: Vec<Rewrite>,

    /// The access rules, in order: the first that names the identity and matches the
    /// repository decides.
    pub access: Vec<access::Rule<Credential>>,
}

/// No access rule names the identity for the repository.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no access rule allows {identity} to use {}", repo.exact_spelling())]
pub struct NoRuleError {
    /// The identity that asked.
    pub identity: IdentityName,

    /// The repository it asked for.
    pub repo: gr_repo_url::Url,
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
        repo: gr_repo_url::Url,
    },
}

impl AuthorizeWriteError {
    /// The repository the identity asked for.
    pub fn repo(&self) -> &gr_repo_url::Url {
        match self {
            Self::NoRule(error) => &error.repo,
            Self::ReadOnly { repo, .. } => repo,
        }
    }
}

/// Why an identity may not fetch from a repository.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizeReadError {
    /// No access rule names the identity for the repository.
    #[error(transparent)]
    NoRule(#[from] NoRuleError),

    /// The deciding rule allows pushing only.
    #[error("{identity} has write-only access to {}", repo.exact_spelling())]
    WriteOnly {
        /// The identity that asked.
        identity: IdentityName,

        /// The repository it asked for.
        repo: gr_repo_url::Url,
    },
}

impl AuthorizeReadError {
    /// The repository the identity asked for.
    pub fn repo(&self) -> &gr_repo_url::Url {
        match self {
            Self::NoRule(error) => &error.repo,
            Self::WriteOnly { repo, .. } => repo,
        }
    }
}

/// Why the policy refuses a fetch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecideReadError {
    /// The request path names no repository.
    #[error(transparent)]
    Resolve(#[from] rewrite::ResolveError),

    /// The identity may not fetch from the repository.
    #[error(transparent)]
    Authorize(#[from] AuthorizeReadError),
}

impl DecideReadError {
    /// The repository the request path names, if it names one.
    pub fn repo(&self) -> Option<&gr_repo_url::Url> {
        match self {
            Self::Resolve(_) => None,
            Self::Authorize(error) => Some(error.repo()),
        }
    }
}

/// Why the policy refuses a push.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecideWriteError {
    /// The request path names no repository.
    #[error(transparent)]
    Resolve(#[from] rewrite::ResolveError),

    /// No rule lets the identity push to the repository.
    #[error(transparent)]
    Authorize(#[from] AuthorizeWriteError),
}

impl DecideWriteError {
    /// The repository the request path names, if it names one.
    pub fn repo(&self) -> Option<&gr_repo_url::Url> {
        match self {
            Self::Resolve(_) => None,
            Self::Authorize(error) => Some(error.repo()),
        }
    }
}

impl<Credential> Policy<Credential> {
    /// Decides a fetch by `identity` from the repository the request path `request` names: the
    /// repository, and the rule that allows it.
    pub fn decide_read(
        &self,
        identity: &IdentityName,
        request: &RequestPath,
    ) -> Result<(gr_repo_url::Url, access::ReadGrant<'_, Credential>), DecideReadError> {
        let repo = self.resolve(request)?;
        let grant = self.authorize_read(identity, &repo)?;
        Ok((repo, grant))
    }

    /// Decides a push by `identity` to the repository the request path `request` names: the
    /// repository, and the rule that allows it with its limits on the push.
    pub fn decide_write(
        &self,
        identity: &IdentityName,
        request: &RequestPath,
    ) -> Result<(gr_repo_url::Url, access::WriteGrant<'_, Credential>), DecideWriteError> {
        let repo = self.resolve(request)?;
        let grant = self.authorize_write(identity, &repo)?;
        Ok((repo, grant))
    }

    /// This policy with each access rule's credential replaced by what `map` makes of it.
    pub fn map_credentials<Mapped>(
        &self,
        mut map: impl FnMut(&Credential) -> Mapped,
    ) -> Policy<Mapped> {
        Policy {
            identities: self.identities.clone(),
            upstream_paths: self.upstream_paths.clone(),
            rewrites: self.rewrites.clone(),
            access: self
                .access
                .iter()
                .map(|rule| access::Rule {
                    identities: rule.identities.clone(),
                    urls: rule.urls.clone(),
                    allows: rule.allows.clone(),
                    upstream_credential: map(&rule.upstream_credential),
                    confirm: rule.confirm,
                })
                .collect(),
        }
    }

    /// The identity `key` belongs to.
    pub fn identify(&self, key: &ssh_key::public::KeyData) -> Option<&IdentityName> {
        self.identities.get(key)
    }

    /// How the upstream of `repo` treats its path, if an entry says what kind of upstream
    /// that is.
    pub fn match_options(
        &self,
        repo: &gr_repo_url::Url,
    ) -> Option<gr_repo_url::pattern::MatchOptions> {
        // Which entry a repository is under is itself decided the loosest way, so that no
        // spelling of it gets past the entry that says how its spellings count.
        let loose = gr_repo_url::pattern::MatchOptions {
            case: gr_repo_url::glob::Case::Insensitive,
            leading_slash: gr_repo_url::pattern::LeadingSlash::Ignored,
            git_suffix: gr_repo_url::pattern::GitSuffix::Ignored,
        };
        let mut entries = self.upstream_paths.iter();
        entries
            .find(|paths| paths.url.matches(repo, loose))
            .map(|paths| paths.options)
    }

    /// Maps a path a client asked for to the upstream repository it names.
    pub fn resolve(
        &self,
        request: &RequestPath,
    ) -> Result<gr_repo_url::Url, rewrite::ResolveError> {
        let repo = crate::rewrite::resolve(&self.rewrites, request)
            .ok_or_else(|| rewrite::ResolveError::NoRewrite(request.as_str().to_owned()))?;
        // A repository on an upstream of no known kind is none the rules can be held to.
        if self.match_options(&repo).is_none() {
            return Err(rewrite::ResolveError::UnknownUpstream(repo));
        }
        Ok(repo)
    }

    /// The rule that decides access for `identity` to `repo`, and its index.
    fn find(
        &self,
        identity: &IdentityName,
        repo: &gr_repo_url::Url,
    ) -> Result<(usize, &access::Rule<Credential>), NoRuleError> {
        let no_rule = || NoRuleError {
            identity: identity.clone(),
            repo: repo.clone(),
        };
        // Without knowing how its upstream treats paths, no rule can be said to cover it.
        let options = self.match_options(repo).ok_or_else(no_rule)?;
        self.access
            .iter()
            .enumerate()
            .find(|(_, rule)| {
                rule.identities.contains(identity)
                    && rule.urls.iter().any(|url| url.matches(repo, options))
            })
            .ok_or_else(no_rule)
    }

    /// The rule that lets `identity` fetch from `repo`.
    pub fn authorize_read(
        &self,
        identity: &IdentityName,
        repo: &gr_repo_url::Url,
    ) -> Result<access::ReadGrant<'_, Credential>, AuthorizeReadError> {
        let (index, rule) = self.find(identity, repo)?;
        if !rule.allows.fetch() {
            return Err(AuthorizeReadError::WriteOnly {
                identity: identity.clone(),
                repo: repo.clone(),
            });
        }
        Ok(access::ReadGrant { index, rule })
    }

    /// The rule that lets `identity` push to `repo`, with the limits it puts on the push.
    pub fn authorize_write(
        &self,
        identity: &IdentityName,
        repo: &gr_repo_url::Url,
    ) -> Result<access::WriteGrant<'_, Credential>, AuthorizeWriteError> {
        let (index, rule) = self.find(identity, repo)?;
        match rule.allows.push() {
            access::Pushing::NotAllowed => Err(AuthorizeWriteError::ReadOnly {
                identity: identity.clone(),
                repo: repo.clone(),
            }),
            access::Pushing::Allowed(push) => Ok(access::WriteGrant { index, rule, push }),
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
    fn url(s: &str) -> gr_repo_url::Url {
        s.parse().unwrap()
    }

    /// The options of an upstream where case, a leading slash and a `.git` suffix all count.
    fn strict_options() -> gr_repo_url::pattern::MatchOptions {
        gr_repo_url::pattern::MatchOptions {
            case: gr_repo_url::glob::Case::Sensitive,
            leading_slash: gr_repo_url::pattern::LeadingSlash::Significant,
            git_suffix: gr_repo_url::pattern::GitSuffix::Significant,
        }
    }

    /// A policy in which `alice` may push agent branches to one repository and read the rest of
    /// its organisation, and `bob` may only read. Credentials are names.
    fn policy() -> crate::Policy<&'static str> {
        crate::Policy {
            identities: [(key(K1), id("alice")), (key(K2), id("bob"))].into(),
            // Everywhere but on GitHub, each of the three counts.
            upstream_paths: vec![
                crate::UpstreamPaths {
                    url: "git@github.com:**".parse().unwrap(),
                    options: gr_repo_url::pattern::MatchOptions {
                        leading_slash: gr_repo_url::pattern::LeadingSlash::Ignored,
                        ..Default::default()
                    },
                },
                crate::UpstreamPaths {
                    url: "git@git.example:**".parse().unwrap(),
                    options: strict_options(),
                },
            ],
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
                crate::access::Rule {
                    identities: Vec1::from_one(id("alice")),
                    urls: Vec1::from_one("git@github.com:myorg/backend".parse().unwrap()),
                    allows: crate::access::Allows::FetchAndPush(crate::access::PushRules(
                        Vec1::from_one(crate::access::PushRule {
                            refs: crate::access::RefFilter::Matching(Vec1::from_one(
                                "refs/heads/agent/*".parse().unwrap(),
                            )),
                            pushes: crate::access::Pushes::Allowed(
                                crate::access::Changes::new(true, true, false).unwrap(),
                            ),
                        }),
                    )),
                    upstream_credential: "me",
                    confirm: false,
                },
                crate::access::Rule {
                    identities: vec![id("alice"), id("bob")].try_into().unwrap(),
                    urls: Vec1::from_one("git@github.com:myorg/*".parse().unwrap()),
                    allows: crate::access::Allows::Fetch,
                    upstream_credential: "deploy",
                    confirm: false,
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
    fn a_decision_resolves_the_path_and_finds_the_rule() {
        let p = policy();
        let (repo, grant) = p
            .decide_write(&id("alice"), &"/github/myorg/backend.git".parse().unwrap())
            .unwrap();
        assert_eq!(
            repo,
            p.resolve(&"/github/myorg/backend.git".parse().unwrap())
                .unwrap()
        );
        assert_eq!(grant.index, 0);
        let (_, grant) = p
            .decide_read(&id("bob"), &"/github/myorg/backend".parse().unwrap())
            .unwrap();
        assert_eq!(grant.rule.upstream_credential, "deploy");

        // A refusal says whether the path named a repository.
        let nowhere = p
            .decide_read(&id("alice"), &"/nowhere/x".parse().unwrap())
            .unwrap_err();
        assert_eq!(nowhere.repo(), None);
        assert!(matches!(nowhere, crate::DecideReadError::Resolve(_)));
        let read_only = p
            .decide_write(&id("bob"), &"/github/myorg/backend".parse().unwrap())
            .unwrap_err();
        assert_eq!(
            read_only.repo(),
            Some(
                &p.resolve(&"/github/myorg/backend".parse().unwrap())
                    .unwrap()
            )
        );
        assert!(matches!(read_only, crate::DecideWriteError::Authorize(_)));
    }

    #[test]
    fn first_matching_rule_decides() {
        let p = policy();
        let backend = p
            .resolve(&"/github/myorg/backend.git".parse().unwrap())
            .unwrap();
        let docs = p.resolve(&"/github/myorg/docs".parse().unwrap()).unwrap();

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
        let backend = p
            .resolve(&"/github/MyOrg/Backend".parse().unwrap())
            .unwrap();
        assert_eq!(p.authorize_write(&id("alice"), &backend).unwrap().index, 0);
        let absolute = url("ssh://git@github.com/myorg/backend");
        assert_eq!(p.authorize_write(&id("alice"), &absolute).unwrap().index, 0);

        // Where the upstream is said to tell the spellings apart, they are told apart.
        let mut strict = policy();
        strict.upstream_paths = vec![crate::UpstreamPaths {
            url: "git@github.com:**".parse().unwrap(),
            options: strict_options(),
        }];
        let backend = strict
            .resolve(&"/github/MyOrg/backend".parse().unwrap())
            .unwrap();
        assert!(strict.authorize_read(&id("alice"), &backend).is_err());
    }
}
