//! Building the reflector's configuration: making the configuration the reflector runs by,
//! `gr-config`'s, of what its configuration file holds as it is written, `gr-config-file`'s,
//! and of what the files that one includes hold.
//!
//! This crate reads no files. A [`Build`] is given the configuration file as it is read, says
//! which other files it wants, and is handed them; once it has them all it gives the
//! configuration, with every name in it looked up and every path made whole.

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

impl PathBases<'_> {
    /// Where `path` leads: a leading `~/` is the home directory, and a relative path is
    /// relative to the directory.
    pub fn resolve(&self, path: &gr_config::written::PathText) -> std::path::PathBuf {
        let path = path.as_str();
        let expanded = match (path.strip_prefix("~/"), self.home) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => std::path::PathBuf::from(path),
        };
        self.dir.join(expanded)
    }
}

/// Checks a configuration as written, with what the files it includes hold, resolving its
/// paths with `bases`.
fn check(
    raw: gr_config::written::Config<gr_config::written::IncludedRepositories>,
    bases: PathBases<'_>,
) -> Result<(gr_config::Config, Vec<std::path::PathBuf>), CheckError> {
    let identities = raw.identities;

    // A chain is the one its rules share, with the key files it names where they are.
    let credentials: gr_config::UpstreamCredentials = raw
        .upstream_credentials
        .into_iter()
        .map(|(name, chain)| {
            let resolved = |credential: &gr_ssh_client_core::Credential<_>| match credential {
                gr_ssh_client_core::Credential::Agent(key) => {
                    gr_ssh_client_core::Credential::Agent(key.clone())
                }
                gr_ssh_client_core::Credential::KeyFile(key_file) => {
                    gr_ssh_client_core::Credential::KeyFile(gr_ssh_client_core::KeyFile {
                        path: bases.resolve(&key_file.path),
                        passphrase_env: key_file.passphrase_env.clone(),
                    })
                }
            };
            let (first, later) = chain.credentials.split_first();
            let chain = gr_config::credential::Chain {
                name: chain.name.clone(),
                credentials: Vec1::from_head_and_tail(resolved(first), later.iter().map(resolved)),
            };
            (name, std::sync::Arc::new(chain))
        })
        .collect();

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
    let resolved = |path| bases.resolve(path);
    let host_keys = Vec1::from_head_and_tail(resolved(first), later.iter().map(resolved));

    let config = gr_config::Config {
        listen: raw.listen,
        limits: raw.limits,
        host_keys,
        audit_log: raw.audit_log.map(|path| bases.resolve(&path)),
        metrics_listen: raw.metrics_listen,
        control_socket: match raw.control_socket {
            None => None,
            Some(gr_config::ControlSocket::Default) => Some(gr_config::ControlSocket::Default),
            Some(gr_config::ControlSocket::Path(path)) => {
                Some(gr_config::ControlSocket::Path(bases.resolve(&path)))
            }
        },
        known_hosts: raw.known_hosts.map(|path| bases.resolve(&path)),
        agent: match raw.agent {
            None => None,
            Some(gr_config::Agent::Pageant) => Some(gr_config::Agent::Pageant),
            Some(gr_config::Agent::Path(path)) => {
                Some(gr_config::Agent::Path(bases.resolve(&path)))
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

/// Makes an access rule of what an entry says, with the identities, the credentials and the
/// push presets the configuration defines: what the entry names is looked up.
fn parse_access(
    raw: gr_config::written::Repository,
    identities: &gr_config::Identities,
    credentials: &gr_config::UpstreamCredentials,
    presets: &gr_config::PushPresets,
) -> Result<gr_policy::access::Rule<std::sync::Arc<gr_config::credential::Chain>>, AccessError> {
    if let Some(unknown) = raw
        .identities
        .iter()
        .find(|name| !identities.contains_key(name))
    {
        return Err(AccessError::UnknownIdentity(unknown.clone()));
    }
    let credential = credentials
        .get(&raw.upstream_credential)
        .map(std::sync::Arc::clone)
        .ok_or_else(|| AccessError::UnknownCredential(raw.upstream_credential.to_string()))?;
    let preset = |name: String| presets.get(&name).cloned().ok_or(name);
    let pushes = |pushes: gr_config::written::Pushes| {
        let parts = match pushes {
            gr_config::written::Pushes::Preset(name) => {
                return preset(name).map_err(AccessError::UnknownPreset);
            }
            gr_config::written::Pushes::Parts(parts) => parts,
        };
        // A preset's entries go where the entry that names it is.
        let expanded = |(index, part)| match part {
            gr_config::written::PushPart::Rule(rule) => Ok(Vec1::from_one(rule)),
            gr_config::written::PushPart::Preset(name) => {
                preset(name).map_err(|name| AccessError::Push {
                    index,
                    error: gr_config::written::PushError::UnknownPreset(name),
                })
            }
        };
        let (first, later) = parts.into_head_and_tail();
        let mut rules = expanded((0, first))?;
        for (index, part) in later.into_iter().enumerate() {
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
    let allows = match raw.allows {
        gr_config::written::Allows::Fetch => gr_policy::access::Allows::Fetch,
        gr_config::written::Allows::Push(push) => gr_policy::access::Allows::Push(pushes(push)?),
        gr_config::written::Allows::FetchAndPush(push) => {
            gr_policy::access::Allows::FetchAndPush(pushes(push)?)
        }
    };
    Ok(gr_policy::access::Rule {
        identities: raw.identities,
        urls: raw.urls,
        allows,
        upstream_credential: credential,
        confirm: raw.confirm,
    })
}

#[cfg(test)]
mod tests;
