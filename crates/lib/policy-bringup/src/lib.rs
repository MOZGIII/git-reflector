//! Bringup for the policy: what the server decides by, made of the configuration. What the
//! configuration says key by key is made into rules here, and what a rule names, its
//! identities, its credential list and its push presets, is looked up, so a policy is one in
//! which every name names something.

use mitsein::prelude::*;

/// Why a configuration makes no policy.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// One key is listed for two identities.
    #[error("identities: the same key is listed for {first} and {second}")]
    DuplicateKey {
        /// The identity the key was listed for first.
        first: gr_policy::IdentityName,

        /// The identity it is listed for again.
        second: gr_policy::IdentityName,
    },

    /// A rewrite is invalid.
    #[error("rewrites[{index}]: {error}")]
    Rewrite {
        /// The rewrite's place in the list, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: RewriteError,
    },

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

    /// An entry of a push preset is invalid.
    #[error("push_presets.{name}[{index}]: {error}")]
    PushPreset {
        /// The preset's name.
        name: String,

        /// The entry's place in the preset, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: PushError,
    },

    /// A push preset has no entries.
    #[error("push_presets.{name} is empty")]
    EmptyPushPreset {
        /// The preset's name.
        name: String,
    },

    /// An access rule, of the file or of one it includes, is invalid.
    #[error(transparent)]
    Access(#[from] gr_config::Sourced<AccessError>),
}

/// What is wrong with a rewrite.
#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    /// The request path is invalid.
    #[error("path: {0}")]
    Path(gr_repo_url::url::ParsePathError),

    /// The path is a wildcard, and the URL isn't.
    #[error("path ends in `*`, so url must too, as in `git@github.com:*`")]
    UrlNotWildcard,

    /// The URL is a wildcard, and the path isn't.
    #[error("url ends in `*`, so path must too, as in `/github/*`")]
    PathNotWildcard,

    /// The URL is invalid.
    #[error("url: {0}")]
    Url(gr_repo_url::url::ParseError),

    /// The address part of the URL prefix is invalid.
    #[error("url: {0}")]
    PrefixAddress(gr_repo_url::address::ParseError),

    /// The path part of the URL prefix is invalid.
    #[error("url: {0}")]
    PrefixPath(gr_repo_url::url::ParsePathError),
}

/// What is wrong with an access rule.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// The rule names no identities.
    #[error("identities is empty")]
    NoIdentities,

    /// The rule names no repository.
    #[error("the rule names no repository: set `url`, or `urls` for several")]
    NoUrl,

    /// The rule names its repositories in both keys.
    #[error("`url` is for one pattern and `urls` for several: set one of them")]
    UrlAndUrls,

    /// `urls` lists nothing.
    #[error("urls is empty")]
    NoUrls,

    /// The rule says what it allows in a key that no longer says it.
    #[error(
        "`{key}` is no longer a key of a rule. A rule lets its identities fetch unless it says \
         `fetch = false`, and lets them push what `push` says: `push = true` for any ref, or a \
         list such as `push = [\"refs/heads/agent/*\"]`. To keep a push from deleting, an \
         entry of the list says so: `{{ refs = [\"refs/heads/agent/*\"], delete = false }}`"
    )]
    Moved {
        /// The key.
        key: &'static str,
    },

    /// The rule allows neither fetching nor any push.
    #[error("the rule allows nothing: it has `fetch = false` and no `push`")]
    AllowsNothing,

    /// `push` lists nothing, so no push could change anything.
    #[error("push is empty; leave it out to allow no push, or say `push = true` for any ref")]
    EmptyPush,

    /// The rule names an identity the configuration doesn't define.
    #[error("unknown identity {:?}", .0.as_str())]
    UnknownIdentity(gr_policy::IdentityName),

    /// The rule names a credential the configuration doesn't define.
    #[error("unknown upstream_credential {0:?}: define it under [upstream_credentials]")]
    UnknownCredential(String),

    /// `push` names a preset the configuration doesn't have.
    #[error("push: there is no push preset {0:?}")]
    UnknownPreset(String),

    /// Every entry of `push` refuses its refs, so no push could change anything.
    #[error("every entry of push is read-only; leave push out to allow no push")]
    PushRefusesAll,

    /// An entry of `push` is invalid.
    #[error("push[{index}]: {error}")]
    Push {
        /// The entry's place in the list, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: PushError,
    },
}

/// What is wrong with an entry of a rule's `push`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The entry is for no refs.
    #[error("refs is empty")]
    NoRefs,

    /// `write` is set next to one of the two it stands for.
    #[error("`write` says both `create` and `update`: set it, or them")]
    WriteAndItsParts,

    /// The entry names a preset the configuration doesn't have.
    #[error("there is no push preset {0:?}")]
    UnknownPreset(String),

    /// The entry of a preset names a preset.
    #[error("a preset's entries name no other preset")]
    PresetInPreset,

    /// `readonly` is on next to a key that says what a push may do.
    #[error(
        "`readonly = true` says a push may do nothing to these refs: leave out `create`, \
         `update`, `write` and `delete`"
    )]
    ReadonlyAndChanges,

    /// The entry lets a push do nothing to its refs, one thing at a time.
    #[error(
        "the entry allows nothing; say `readonly = true` to keep pushes from these refs, which \
         also keeps them from an entry after this one"
    )]
    AllowsNothing,
}

/// The push presets of a configuration, by their names, as rules.
type Presets = std::collections::BTreeMap<String, Vec1<gr_policy::access::PushRule>>;

/// Who may reach what, and with which credential, as `config` says: its identities, upstream
/// paths, rewrites and access rules, in the shape the server asks of. A rule's credential is
/// what `credential` has for the list the rule names, and a rule that names a list it has
/// none for is refused.
pub fn policy<Credential>(
    config: &gr_config::Config,
    mut credential: impl FnMut(&gr_config::credential::Name) -> Option<Credential>,
) -> Result<gr_policy::Policy<Credential>, Error> {
    let mut identities = std::collections::HashMap::new();
    for (gr_config::Parsed(identity), keys) in &config.identities {
        for key in keys {
            if let Some(first) = identities.insert(key.0.key_data().clone(), identity.clone()) {
                return Err(Error::DuplicateKey {
                    first,
                    second: identity.clone(),
                });
            }
        }
    }
    let rewrites = config
        .rewrites
        .iter()
        .enumerate()
        .map(|(index, raw)| rewrite(raw).map_err(|error| Error::Rewrite { index, error }))
        .collect::<Result<Vec<_>, _>>()?;
    let mut presets = Presets::new();
    for (name, entries) in &config.push_presets {
        let mut rules = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            rules.push(push_rule(entry).map_err(|error| Error::PushPreset {
                name: name.clone(),
                index,
                error,
            })?);
        }
        let Ok(rules) = Vec1::try_from(rules) else {
            return Err(Error::EmptyPushPreset { name: name.clone() });
        };
        presets.insert(name.clone(), rules);
    }
    let access = config
        .repositories
        .iter()
        .map(|rule| {
            access(&rule.value, config, &presets, &mut credential).map_err(|value| {
                gr_config::Sourced {
                    origin: rule.origin.clone(),
                    value,
                }
            })
        })
        .collect::<Result<_, _>>()?;
    let policy = gr_policy::Policy {
        identities,
        upstream_paths: config.upstream_paths.iter().map(upstream_paths).collect(),
        rewrites,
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

/// The access rule an entry says, with what it names looked up in `config` and `presets`.
fn access<Credential>(
    rule: &gr_config::repositories::Repository,
    config: &gr_config::Config,
    presets: &Presets,
    credential: &mut impl FnMut(&gr_config::credential::Name) -> Option<Credential>,
) -> Result<gr_policy::access::Rule<Credential>, AccessError> {
    let identities: Vec<_> = rule.identities.iter().map(|name| name.0.clone()).collect();
    let identities: Vec1<_> = identities
        .try_into()
        .map_err(|_| AccessError::NoIdentities)?;
    if let Some(unknown) = identities
        .iter()
        .find(|name| !config.identities.contains_key(*name))
    {
        return Err(AccessError::UnknownIdentity(unknown.clone()));
    }
    let name = &rule.upstream_credential.0;
    let Some(upstream_credential) = credential(name) else {
        return Err(AccessError::UnknownCredential(name.to_string()));
    };
    // The repositories are said in one of two keys: one pattern, or a list of them.
    let urls = match (&rule.url, &rule.urls) {
        (Some(gr_config::Parsed(url)), None) => Vec1::from_one(url.clone()),
        (None, Some(urls)) => {
            let urls: Vec<_> = urls.iter().map(|url| url.0.clone()).collect();
            urls.try_into().map_err(|_| AccessError::NoUrls)?
        }
        (Some(_), Some(_)) => return Err(AccessError::UrlAndUrls),
        (None, None) => return Err(AccessError::NoUrl),
    };
    // What a rule allows was said in other keys once. A file that still has one of them is
    // told what says it now, and isn't read as if it had said nothing.
    let moved = [
        ("allow", rule.allow.is_some()),
        ("push_refs", rule.push_refs.is_some()),
        ("allow_delete", rule.allow_delete.is_some()),
    ];
    if let Some((key, _)) = moved.into_iter().find(|(_, set)| *set) {
        return Err(AccessError::Moved { key });
    }
    let preset = |name: &String| presets.get(name).ok_or_else(|| name.clone());
    let push = match &rule.push {
        None | Some(gr_config::repositories::Push::Any(false)) => None,
        Some(gr_config::repositories::Push::Any(true)) => {
            Some(gr_policy::access::PushRules::anything())
        }
        Some(gr_config::repositories::Push::Preset(named)) => {
            let rules = preset(&named.preset).map_err(AccessError::UnknownPreset)?;
            Some(gr_policy::access::PushRules(rules.clone()))
        }
        Some(gr_config::repositories::Push::Rules(entries)) => {
            let mut rules = Vec::new();
            for (index, entry) in entries.iter().enumerate() {
                let failed = |error| AccessError::Push { index, error };
                match entry {
                    // The preset's entries go where the entry that names it is.
                    gr_config::repositories::PushEntry::Preset(named) => {
                        let named = preset(&named.preset)
                            .map_err(|name| failed(PushError::UnknownPreset(name)))?;
                        rules.extend(named.iter().cloned());
                    }
                    entry => rules.push(push_rule(entry).map_err(failed)?),
                }
            }
            let rules = Vec1::try_from(rules).map_err(|_| AccessError::EmptyPush)?;
            Some(gr_policy::access::PushRules(rules))
        }
    };
    let refuses =
        |rule: &gr_policy::access::PushRule| rule.pushes == gr_policy::access::Pushes::Refused;
    if push.as_ref().is_some_and(|push| push.0.iter().all(refuses)) {
        return Err(AccessError::PushRefusesAll);
    }
    let allows = match (rule.fetch.unwrap_or(true), push) {
        (true, None) => gr_policy::access::Allows::Fetch,
        (true, Some(push)) => gr_policy::access::Allows::FetchAndPush(push),
        (false, Some(push)) => gr_policy::access::Allows::Push(push),
        (false, None) => return Err(AccessError::AllowsNothing),
    };
    Ok(gr_policy::access::Rule {
        identities,
        urls,
        allows,
        upstream_credential,
        confirm: rule.confirm.unwrap_or(false),
    })
}

/// What an entry of `push` says of the refs it is for, if it says it itself: an entry that
/// names a preset says what the preset does.
fn push_rule(
    entry: &gr_config::repositories::PushEntry,
) -> Result<gr_policy::access::PushRule, PushError> {
    let matching = |globs: &[gr_config::Parsed<gr_policy::RefGlob>]| {
        let globs: Vec<_> = globs.iter().map(|glob| glob.0.clone()).collect();
        let globs = globs.try_into().map_err(|_| PushError::NoRefs)?;
        Ok::<_, PushError>(gr_policy::access::RefFilter::Matching(globs))
    };
    let raw = match entry {
        gr_config::repositories::PushEntry::Refs(glob) => {
            return Ok(gr_policy::access::PushRule::anything(matching(
                std::slice::from_ref(glob),
            )?));
        }
        // A preset is made of entries of its own, and names no other.
        gr_config::repositories::PushEntry::Preset(_) => return Err(PushError::PresetInPreset),
        gr_config::repositories::PushEntry::Rule(raw) => raw,
    };
    let refs = matching(&raw.refs)?;
    // Read-only is said in place of what a push may do, not beside it.
    if raw.readonly == Some(true) {
        let parts = [raw.create, raw.update, raw.write, raw.delete];
        if parts.iter().any(Option::is_some) {
            return Err(PushError::ReadonlyAndChanges);
        }
        return Ok(gr_policy::access::PushRule::refusing(refs));
    }
    let (create, update) = match (raw.write, raw.create, raw.update) {
        (Some(write), None, None) => (write, write),
        (None, create, update) => (create.unwrap_or(true), update.unwrap_or(true)),
        (Some(_), _, _) => return Err(PushError::WriteAndItsParts),
    };
    let delete = raw.delete.unwrap_or(true);
    let changes =
        gr_policy::access::Changes::new(create, update, delete).ok_or(PushError::AllowsNothing)?;
    Ok(gr_policy::access::PushRule {
        refs,
        pushes: gr_policy::access::Pushes::Allowed(changes),
    })
}

/// The rewrite an entry of `rewrites` says.
fn rewrite(raw: &gr_config::Rewrite) -> Result<gr_policy::Rewrite, RewriteError> {
    let path = raw.path.strip_prefix('/').unwrap_or(&raw.path);
    let wildcard = if path == "*" {
        Some(None)
    } else {
        path.strip_suffix("/*")
            .map(|prefix| prefix.parse().map(Some).map_err(RewriteError::Path))
            .transpose()?
    };
    match wildcard {
        Some(path) => {
            let url = raw.url.parse().map_err(|error| match error {
                gr_repo_url::prefix::ParseError::NoWildcard => RewriteError::UrlNotWildcard,
                gr_repo_url::prefix::ParseError::Address(error) => {
                    RewriteError::PrefixAddress(error)
                }
                gr_repo_url::prefix::ParseError::Path(error) => RewriteError::PrefixPath(error),
            })?;
            Ok(gr_policy::Rewrite::Prefix { path, url })
        }
        None => {
            if raw.url.ends_with('*') {
                return Err(RewriteError::PathNotWildcard);
            }
            let (path, _) =
                gr_repo_url::url::Path::parse_with_git_suffix(path).map_err(RewriteError::Path)?;
            let url = raw.url.parse().map_err(RewriteError::Url)?;
            Ok(gr_policy::Rewrite::Exact { path, url })
        }
    }
}

/// What an entry of `upstream_paths` says, with what it leaves out.
pub fn upstream_paths(raw: &gr_config::UpstreamPaths) -> gr_policy::UpstreamPaths {
    let options = gr_repo_url::pattern::MatchOptions {
        // What a client can vary makes no difference unless the entry says it does.
        case: match raw.case {
            Some(gr_config::Case::Sensitive) => gr_repo_url::glob::Case::Sensitive,
            Some(gr_config::Case::Insensitive) | None => gr_repo_url::glob::Case::Insensitive,
        },
        leading_slash: match raw.mode {
            gr_config::UpstreamMode::Forge => gr_repo_url::pattern::LeadingSlash::Ignored,
            gr_config::UpstreamMode::Filesystem => gr_repo_url::pattern::LeadingSlash::Significant,
        },
        // On a forge `x` and `x.git` are one repository, and a git server over a file system
        // serves `x.git` when asked for an `x` that isn't there. An entry that says they are
        // two is taken at its word: there are upstreams that keep both.
        git_suffix: match raw.git_suffix {
            Some(gr_config::GitSuffix::Significant) => gr_repo_url::pattern::GitSuffix::Significant,
            Some(gr_config::GitSuffix::Ignored) | None => gr_repo_url::pattern::GitSuffix::Ignored,
        },
    };
    gr_policy::UpstreamPaths {
        url: raw.url.0.clone(),
        options,
    }
}
