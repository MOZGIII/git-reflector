//! Bringup for the policy: what the server decides by, made of the configuration. What a rule
//! names, its identities, its credential list and its push presets, is looked up here, so a
//! policy is one in which every name names something.

use mitsein::prelude::*;

/// Why a configuration makes no policy.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A rewrite leads to an upstream that no entry of `upstream_paths` covers.
    #[error(
        "rewrites[{index}]: no [[upstream_paths]] entry covers {url}: add one that says whether \
         its upstream is a forge or a git server over a file system, with `mode = \"forge\"` \
         or `mode = \"filesystem\"`"
    )]
    UnknownUpstream {
        /// The rewrite's place in the list, counted from 0.
        index: usize,

        /// A repository the rewrite leads to.
        url: gr_repo_url::Url,
    },

    /// An access rule, of the file or of one it includes, names what isn't there.
    #[error(transparent)]
    Access(#[from] gr_config::Sourced<AccessError>),
}

/// What an access rule names that the configuration doesn't have, or what comes of it.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// The rule names an identity the configuration doesn't define.
    #[error("unknown identity {:?}", .0.as_str())]
    UnknownIdentity(gr_policy::IdentityName),

    /// The rule names a credential list there is none of.
    #[error("unknown upstream_credential {:?}: define it under [upstream_credentials]", .0.as_str())]
    UnknownCredential(gr_config::credential::Name),

    /// `push` names a preset the configuration doesn't have.
    #[error("push: there is no push preset {0:?}")]
    UnknownPreset(String),

    /// An entry of `push` names a preset the configuration doesn't have.
    #[error("push[{index}]: there is no push preset {name:?}")]
    UnknownPresetAt {
        /// The entry's place in the list, counted from 0.
        index: usize,

        /// The name of the preset that isn't there.
        name: String,
    },

    /// Every entry of `push` refuses its refs, so no push could change anything.
    #[error("every entry of push is read-only; leave push out to allow no push")]
    PushRefusesAll,
}

/// Who may reach what, and with which credential, as `config` says: its identities, upstream
/// paths, rewrites and access rules, in the shape the server asks of. A rule's credential is
/// what `credential` has for the list the rule names, and a rule that names a list it has
/// none for is refused.
pub fn policy<Credential>(
    config: &gr_config::Config,
    mut credential: impl FnMut(&gr_config::credential::Name) -> Option<Credential>,
) -> Result<gr_policy::Policy<Credential>, Error> {
    let access = config
        .repositories
        .iter()
        .map(|rule| {
            access(&rule.value, config, &mut credential).map_err(|value| gr_config::Sourced {
                origin: rule.origin.clone(),
                value,
            })
        })
        .collect::<Result<_, _>>()?;
    let identities = config.identities.iter().flat_map(|(identity, keys)| {
        let owned = |key: &ssh_key::PublicKey| (key.key_data().clone(), identity.clone());
        keys.iter().map(owned)
    });
    let policy = gr_policy::Policy {
        identities: identities.collect(),
        upstream_paths: config.upstream_paths.iter().map(upstream_paths).collect(),
        rewrites: config.rewrites.to_vec(),
        access,
    };
    // Every repository a rewrite leads to is on an upstream whose kind is said: how its
    // paths are treated is what the rules for it are matched by.
    let probe: gr_repo_url::url::Path = "probe".parse().expect("a valid segment");
    for (index, rewrite) in policy.rewrites.iter().enumerate() {
        let url = match rewrite {
            gr_policy::Rewrite::Exact { url, .. } => url.clone(),
            gr_policy::Rewrite::Prefix { url, .. } => url.join(&probe, false),
        };
        if policy.match_options(&url).is_none() {
            return Err(Error::UnknownUpstream { index, url });
        }
    }
    Ok(policy)
}

/// What gives a rule the name of its credential list for its credential, where `config` has a
/// list of that name: for a policy of which only who may reach what is asked.
pub fn by_name(
    config: &gr_config::Config,
) -> impl FnMut(&gr_config::credential::Name) -> Option<gr_config::credential::Name> {
    |name| {
        let known = config.upstream_credentials.contains_key(name);
        known.then(|| name.clone())
    }
}

/// The access rule `rule` says, with what it names looked up in `config`.
fn access<Credential>(
    rule: &gr_config::repositories::Rule,
    config: &gr_config::Config,
    credential: &mut impl FnMut(&gr_config::credential::Name) -> Option<Credential>,
) -> Result<gr_policy::access::Rule<Credential>, AccessError> {
    let unknown = |name: &&gr_policy::IdentityName| !config.identities.contains_key(*name);
    if let Some(unknown) = rule.identities.iter().find(unknown) {
        return Err(AccessError::UnknownIdentity(unknown.clone()));
    }
    let Some(upstream_credential) = credential(&rule.upstream_credential) else {
        let name = rule.upstream_credential.clone();
        return Err(AccessError::UnknownCredential(name));
    };
    let preset = |name: &String| config.push_presets.get(name).cloned();
    let pushes = |pushes: &gr_config::repositories::Pushes| {
        let parts = match pushes {
            gr_config::repositories::Pushes::Preset(name) => {
                return preset(name).ok_or_else(|| AccessError::UnknownPreset(name.clone()));
            }
            gr_config::repositories::Pushes::Parts(parts) => parts,
        };
        // A preset's entries go where the part that names it is.
        let expanded = |(index, part): (usize, &gr_config::repositories::PushPart)| match part {
            gr_config::repositories::PushPart::Rule(rule) => Ok(Vec1::from_one(rule.clone())),
            gr_config::repositories::PushPart::Preset(name) => {
                preset(name).ok_or_else(|| AccessError::UnknownPresetAt {
                    index,
                    name: name.clone(),
                })
            }
        };
        let (first, later) = parts.split_first();
        let mut rules = expanded((0, first))?;
        for (index, part) in later.iter().enumerate() {
            rules.extend(expanded((index + 1, part))?);
        }
        Ok(rules)
    };
    let pushes = |written| {
        let rules: Vec1<gr_policy::access::PushRule> = pushes(written)?;
        let refuses =
            |rule: &gr_policy::access::PushRule| rule.pushes == gr_policy::access::Pushes::Refused;
        if rules.iter().all(refuses) {
            return Err(AccessError::PushRefusesAll);
        }
        Ok(gr_policy::access::PushRules(rules))
    };
    let allows = match &rule.allows {
        gr_config::repositories::Allows::Fetch => gr_policy::access::Allows::Fetch,
        gr_config::repositories::Allows::Push(push) => {
            gr_policy::access::Allows::Push(pushes(push)?)
        }
        gr_config::repositories::Allows::FetchAndPush(push) => {
            gr_policy::access::Allows::FetchAndPush(pushes(push)?)
        }
    };
    Ok(gr_policy::access::Rule {
        identities: rule.identities.clone(),
        urls: rule.urls.clone(),
        allows,
        upstream_credential,
        confirm: rule.confirm,
    })
}

/// The upstream paths an entry of `upstream_paths` says, in the shape the policy asks of.
pub fn upstream_paths(raw: &gr_config::UpstreamPaths) -> gr_policy::UpstreamPaths {
    gr_policy::UpstreamPaths {
        url: raw.url.clone(),
        options: gr_repo_url::pattern::MatchOptions {
            case: match raw.case {
                gr_config::Case::Sensitive => gr_repo_url::glob::Case::Sensitive,
                gr_config::Case::Insensitive => gr_repo_url::glob::Case::Insensitive,
            },
            leading_slash: match raw.mode {
                gr_config::UpstreamMode::Forge => gr_repo_url::pattern::LeadingSlash::Ignored,
                gr_config::UpstreamMode::Filesystem => {
                    gr_repo_url::pattern::LeadingSlash::Significant
                }
            },
            git_suffix: match raw.git_suffix {
                gr_config::GitSuffix::Significant => gr_repo_url::pattern::GitSuffix::Significant,
                gr_config::GitSuffix::Ignored => gr_repo_url::pattern::GitSuffix::Ignored,
            },
        },
    }
}
