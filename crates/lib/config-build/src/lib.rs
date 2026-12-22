//! Building the reflector's configuration: making the configuration the reflector runs by,
//! `gr-config`'s, of what its configuration file holds as it is written, `gr-config-file`'s,
//! and of what the files that one includes hold.
//!
//! This crate reads no files. A [`Build`] is given the configuration file as it is read, says
//! which other files it wants, and is handed them; once it has them all it gives the
//! configuration, with every name in it looked up and every path made whole.

pub mod credential;
mod include_repositories;

use mitsein::prelude::*;

pub use include_repositories::{Chain, Error as IncludeError, MAX_DEPTH, Read, Ticket, Wanted};

/// The building of a configuration from its file and the files that one includes.
///
/// It says which files it wants, all that it knows of at once, and takes them in whatever
/// order they come. A file that is handed over may want others, so it is asked until it wants
/// none, and then finished.
#[derive(Debug)]
pub struct Build {
    /// The putting together of the files.
    files: include_repositories::Walk,
}

/// What a build makes.
#[derive(Debug)]
pub struct Built {
    /// The configuration the reflector runs by.
    pub config: gr_config::Config,

    /// The files that were included, by their whole paths.
    pub included_files: Vec<std::path::PathBuf>,
}

/// Why a build gives no configuration.
#[derive(Debug, thiserror::Error)]
pub enum FinishError {
    /// The files are not all there, or not to be put together.
    #[error(transparent)]
    Include(#[from] IncludeError),

    /// What the files say is wrong.
    #[error(transparent)]
    Invalid(#[from] CheckError),
}

impl Build {
    /// Starts on `file`, the configuration file at `path` as it is read, which `identity`
    /// tells from other files.
    pub fn start(
        file: gr_config::written::Config,
        path: std::path::PathBuf,
        identity: std::path::PathBuf,
    ) -> Self {
        Self {
            files: include_repositories::Walk::start(file, path, identity),
        }
    }

    /// The files that are wanted and weren't said to be yet: each is said once. A file that is
    /// handed over may want others, so this is asked again until it has none.
    pub fn wanted(&mut self) -> Vec<Wanted> {
        self.files.wanted()
    }

    /// Whether the file at `path`, which `identity` tells from others, may be the one `ticket`
    /// is for: a file that wouldn't be taken needn't be read.
    pub fn admits(
        &mut self,
        ticket: &Ticket,
        path: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<(), IncludeError> {
        self.files.admits(ticket, path, identity)
    }

    /// Hands over the file `ticket` is for.
    pub fn supply(&mut self, ticket: Ticket, read: Read) -> Result<(), IncludeError> {
        self.files.supply(ticket, read)
    }

    /// The configuration, once every file wanted is handed over, with its paths resolved by
    /// `bases`.
    pub fn finish(self, bases: PathBases<'_>) -> Result<Built, FinishError> {
        let file = self.files.finish()?;
        let (config, included_files) = check(file, bases)?;
        Ok(Built {
            config,
            included_files,
        })
    }
}

/// What is wrong with a configuration.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// A key that takes a path has an empty one.
    #[error("{key}: the path is empty")]
    EmptyPath {
        /// The key.
        key: &'static str,
    },

    /// A credential has an invalid name.
    #[error("upstream_credentials: {0}")]
    CredentialName(#[from] gr_config::credential::ParseNameError),

    /// A credential chain is empty.
    #[error("upstream_credentials.{0} is empty")]
    EmptyCredentials(gr_config::credential::Name),

    /// A credential is invalid.
    #[error("upstream_credentials.{name}[{index}]: {error}")]
    Credential {
        /// The chain the credential is in.
        name: gr_config::credential::Name,

        /// The credential's index in the chain.
        index: usize,

        /// What is wrong with it.
        error: credential::ParseError,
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

    /// An access rule, of the file or of one it includes, is invalid.
    #[error(transparent)]
    Access(#[from] gr_config::Sourced<AccessError>),
}

/// What is wrong with an access rule.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// The rule names no identities.
    #[error("identities is empty")]
    NoIdentities,

    /// The rule names an identity the configuration doesn't define.
    #[error("unknown identity {:?}", .0.as_str())]
    UnknownIdentity(gr_policy::IdentityName),

    /// The rule names a credential the configuration doesn't define.
    #[error("unknown upstream_credential {0:?}: define it under [upstream_credentials]")]
    UnknownCredential(String),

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
        error: gr_config::written::PushError,
    },
}

/// Where the paths in a configuration lead.
#[derive(Debug, Clone, Copy)]
pub struct PathBases<'a> {
    /// The directory relative paths are relative to.
    pub dir: &'a std::path::Path,

    /// The home directory a leading `~/` stands for, if there is one.
    pub home: Option<&'a std::path::Path>,
}

/// What turns an empty path under `key` into the error that names the key.
fn empty(key: &'static str) -> impl Fn(EmptyPathError) -> CheckError {
    move |EmptyPathError| CheckError::EmptyPath { key }
}

/// A path the configuration names is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the path is empty")]
pub struct EmptyPathError;

impl PathBases<'_> {
    /// Expands a leading `~/` to the home directory, and resolves a relative path against the
    /// directory.
    /// An empty path is none: joined to the directory it would be the directory itself.
    pub fn resolve(&self, path: &str) -> Result<std::path::PathBuf, EmptyPathError> {
        if path.is_empty() {
            return Err(EmptyPathError);
        }
        let expanded = match (path.strip_prefix("~/"), self.home) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => std::path::PathBuf::from(path),
        };
        Ok(self.dir.join(expanded))
    }
}

/// Checks a configuration as written, with what the files it includes hold, resolving its
/// paths with `bases`.
fn check(
    raw: gr_config::written::Config<gr_config::written::IncludedRepositories>,
    bases: PathBases<'_>,
) -> Result<(gr_config::Config, Vec<std::path::PathBuf>), CheckError> {
    let identities = raw.identities;

    let mut credentials = std::collections::BTreeMap::new();
    for (name, raw) in raw.upstream_credentials {
        let name: gr_config::credential::Name = name.parse()?;
        let chain = raw
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                credential::parse(raw, bases).map_err(|error| CheckError::Credential {
                    name: name.clone(),
                    index,
                    error,
                })
            })
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| CheckError::EmptyCredentials(name.clone()))?;
        let chain = std::sync::Arc::new(gr_config::credential::Chain {
            name: name.clone(),
            credentials: chain,
        });
        credentials.insert(name, chain);
    }

    let presets = raw.push_presets;

    // The rules of the file and of the files it includes, in the order they are looked at:
    // those of an included file are where the entry that names it is.
    let mut rules = Rules::default();
    let defined = Defined {
        identities: &identities,
        credentials: &credentials,
        presets: &presets,
    };
    rules.collect(raw.repositories, None, &defined)?;
    let Rules {
        rules,
        included_files,
    } = rules;

    let (first, later) = raw.host_keys.split_first();
    let resolved = |path: &String| bases.resolve(path).map_err(empty("host_keys"));
    let host_keys = Vec1::from_head_and_tail(
        resolved(first)?,
        later.iter().map(resolved).collect::<Result<Vec<_>, _>>()?,
    );

    let config = gr_config::Config {
        listen: raw.listen,
        limits: raw.limits,
        host_keys,
        audit_log: raw
            .audit_log
            .map(|path| bases.resolve(&path).map_err(empty("audit_log")))
            .transpose()?,
        metrics_listen: raw.metrics_listen,
        control_socket: match raw.control_socket {
            None => None,
            Some(gr_config::ControlSocket::Default) => Some(gr_config::ControlSocket::Default),
            Some(gr_config::ControlSocket::Path(path)) => {
                let path = bases.resolve(&path).map_err(empty("control_socket"))?;
                Some(gr_config::ControlSocket::Path(path))
            }
        },
        known_hosts: raw
            .known_hosts
            .map(|path| bases.resolve(&path).map_err(empty("known_hosts")))
            .transpose()?,
        agent: match raw.agent {
            None => None,
            Some(gr_config::Agent::Pageant) => Some(gr_config::Agent::Pageant),
            Some(gr_config::Agent::Path(path)) => {
                let path = bases.resolve(&path).map_err(empty("agent"))?;
                Some(gr_config::Agent::Path(path))
            }
        },
        key_exchange: raw.key_exchange,
        identities,
        upstream_credentials: credentials,
        hosts: raw.hosts,
        push_presets: presets,
        upstream_paths: raw.upstream_paths,
        rewrites: raw.rewrites,
        repositories: rules,
    };

    // Every repository a rewrite leads to is on an upstream whose kind is said: how its
    // paths are treated is what the rules for it are matched by.
    let policy = config.policy();
    let probe: gr_repo_url::url::Path = "probe".parse().expect("a valid segment");
    for (index, rewrite) in policy.rewrites.iter().enumerate() {
        let url = match rewrite {
            gr_policy::Rewrite::Exact { url, .. } => url.clone(),
            gr_policy::Rewrite::Prefix { url, .. } => url.join(&probe, false),
        };
        if policy.match_options(&url).is_none() {
            return Err(CheckError::UnknownUpstream { index, url });
        }
    }

    Ok((config, included_files))
}

/// What a configuration defines that its access rules refer to by name.
struct Defined<'a> {
    /// The identities, with their keys.
    identities: &'a gr_config::Identities,

    /// The upstream credential lists.
    credentials: &'a std::collections::BTreeMap<
        gr_config::credential::Name,
        std::sync::Arc<gr_config::credential::Chain>,
    >,

    /// The push presets.
    presets: &'a gr_config::PushPresets,
}

/// The access rules of a configuration file and of the files it includes, in the order they
/// are looked at.
#[derive(Default)]
struct Rules {
    /// The rules, each with where it was written.
    rules: Vec<
        gr_config::Sourced<gr_policy::access::Rule<std::sync::Arc<gr_config::credential::Chain>>>,
    >,

    /// The files that were included, by their whole paths.
    included_files: Vec<std::path::PathBuf>,
}

impl Rules {
    /// Adds the rules that `entries` hold, and those of the files they include. `included` is
    /// the file `entries` are from, with the place in the configuration file of the entry
    /// that led to it, or none for the entries of the configuration file itself.
    fn collect(
        &mut self,
        entries: Vec<gr_config::written::RepositoryEntry<gr_config::written::IncludedRepositories>>,
        included: Option<&gr_config::written::FromFile<usize>>,
        defined: &Defined<'_>,
    ) -> Result<(), CheckError> {
        for (place, entry) in entries.into_iter().enumerate() {
            let origin = match included {
                None => gr_config::Origin::Entry { index: place },
                Some(file) => gr_config::Origin::Included {
                    index: file.held,
                    file: file.path.clone(),
                    rule: place,
                },
            };
            let include = match entry {
                gr_config::written::RepositoryEntry::Rule(rule) => {
                    let parsed = parse_access(
                        *rule,
                        defined.identities,
                        defined.credentials,
                        defined.presets,
                    );
                    let value = match parsed {
                        Ok(rule) => rule,
                        Err(value) => return Err(gr_config::Sourced { origin, value }.into()),
                    };
                    self.rules.push(gr_config::Sourced { origin, value });
                    continue;
                }
                gr_config::written::RepositoryEntry::Include(included) => included,
            };
            // The place in the configuration file of the entry all of this comes from.
            let index = included.map_or(place, |file| file.held);
            for gr_config::written::FromFile { path, held } in include.0 {
                self.included_files.push(path.clone());
                let file = gr_config::written::FromFile { path, held: index };
                self.collect(held, Some(&file), defined)?;
            }
        }
        Ok(())
    }
}

/// Checks an access rule against the identities, the credentials and the push presets the
/// configuration defines.
fn parse_access(
    raw: gr_config::written::Repository,
    identities: &gr_config::Identities,
    credentials: &std::collections::BTreeMap<
        gr_config::credential::Name,
        std::sync::Arc<gr_config::credential::Chain>,
    >,
    presets: &gr_config::PushPresets,
) -> Result<gr_policy::access::Rule<std::sync::Arc<gr_config::credential::Chain>>, AccessError> {
    let rule_identities = raw
        .identities
        .iter()
        .map(|gr_config::Parsed(name)| {
            identities
                .contains_key(name)
                .then(|| name.clone())
                .ok_or_else(|| AccessError::UnknownIdentity(name.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| AccessError::NoIdentities)?;
    let credential = credentials
        .iter()
        .find(|(name, _)| name.as_str() == raw.upstream_credential)
        .map(|(_, credential)| std::sync::Arc::clone(credential))
        .ok_or_else(|| AccessError::UnknownCredential(raw.upstream_credential.clone()))?;
    // The repositories are said in one of two keys: one pattern, or a list of them.
    let urls = match (raw.url, raw.urls) {
        (Some(gr_config::Parsed(url)), None) => Vec1::from_one(url),
        (None, Some(urls)) => {
            let urls: Vec<_> = urls.into_iter().map(|url| url.0).collect();
            urls.try_into().map_err(|_| AccessError::NoUrls)?
        }
        (Some(_), Some(_)) => return Err(AccessError::UrlAndUrls),
        (None, None) => return Err(AccessError::NoUrl),
    };
    // What a rule allows was said in other keys once. A file that still has one of them is
    // told what says it now, and isn't read as if it had said nothing.
    let moved = [
        ("allow", raw.allow.is_some()),
        ("push_refs", raw.push_refs.is_some()),
        ("allow_delete", raw.allow_delete.is_some()),
    ];
    if let Some((key, _)) = moved.into_iter().find(|(_, set)| *set) {
        return Err(AccessError::Moved { key });
    }
    let fetch = raw.fetch.unwrap_or(true);
    let preset = |name: &str| presets.get(name).ok_or_else(|| name.to_owned());
    let push = match raw.push {
        None | Some(gr_config::written::Push::Any(false)) => None,
        Some(gr_config::written::Push::Any(true)) => Some(gr_policy::access::PushRules::anything()),
        Some(gr_config::written::Push::Preset(named)) => {
            let rules = preset(&named.preset).map_err(AccessError::UnknownPreset)?;
            Some(gr_policy::access::PushRules(rules.clone()))
        }
        Some(gr_config::written::Push::Rules(entries)) => {
            let mut rules = Vec::new();
            for (index, entry) in entries.into_iter().enumerate() {
                let failed = |error| AccessError::Push { index, error };
                match entry {
                    // The preset's entries go where the entry that names it is.
                    gr_config::written::PushEntry::Preset(named) => {
                        let named = preset(&named.preset).map_err(|name| {
                            failed(gr_config::written::PushError::UnknownPreset(name))
                        })?;
                        rules.extend(named.iter().cloned());
                    }
                    entry => rules.push(entry.rule().map_err(failed)?),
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
    let allows = match (fetch, push) {
        (true, None) => gr_policy::access::Allows::Fetch,
        (true, Some(push)) => gr_policy::access::Allows::FetchAndPush(push),
        (false, Some(push)) => gr_policy::access::Allows::Push(push),
        (false, None) => return Err(AccessError::AllowsNothing),
    };
    Ok(gr_policy::access::Rule {
        identities: rule_identities,
        urls,
        allows,
        upstream_credential: credential,
        confirm: raw.confirm.unwrap_or(false),
    })
}

#[cfg(test)]
mod tests;
