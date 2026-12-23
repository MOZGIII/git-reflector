//! Putting a configuration together: what its file holds, and what the files that one includes
//! hold, as one configuration whose rules are in the order they are looked at.
//!
//! This crate reads no files. A [`Build`] is given the configuration file as it is read, says
//! which other files it wants, of rules, of identities and of keys, and is handed them; once
//! it has them all it gives the configuration.

pub mod include_identities;
pub mod include_repositories;

use mitsein::prelude::*;

/// How many files deep a file that names others goes: a file the configuration file names is
/// one deep, and one that file names is two.
pub const MAX_DEPTH: usize = 8;

/// The files that lead to one that a file names, each naming the next, from the configuration
/// file on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain(pub Vec1<std::path::PathBuf>);

impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let files: Vec<String> = self
            .0
            .iter()
            .map(|file| file.display().to_string())
            .collect();
        f.write_str(&files.join(" includes "))
    }
}

/// A build was ended with this many of the files it wants not handed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} of the files the configuration names were not handed over")]
pub struct UnfinishedError(pub std::num::NonZeroUsize);

/// A file on the way to a wanted one.
#[derive(Debug, Clone)]
struct Leading {
    /// The path it was read from, which errors show.
    path: std::path::PathBuf,

    /// What tells it from others.
    identity: std::path::PathBuf,
}

/// The putting together of a configuration from its file and the files that one names.
///
/// Each of its two walks says which files it wants, all that it knows of at once, and takes
/// them in whatever order they come. A file that is handed over may want others, so the walks
/// are asked until they want none, and the build is then finished.
#[derive(Debug)]
pub struct Build {
    /// The configuration file, without its rules and its identities.
    config: gr_config::Config<(), ()>,

    /// The putting together of the rules, of the file and of the files it includes.
    pub repositories: include_repositories::Walk,

    /// The putting together of the identities, of the file and of the files it names.
    pub identities: include_identities::Walk,
}

/// What a build makes.
#[derive(Debug)]
pub struct Built {
    /// The configuration, with the rules of every file in the order they are looked at, and
    /// the identities of every file with their keys.
    pub config: gr_config::Config,

    /// The files that were handed over, by their whole paths.
    pub included_files: Vec<std::path::PathBuf>,
}

/// Why a build makes no configuration.
#[derive(Debug, thiserror::Error)]
pub enum FinishError {
    /// Files it wants were not handed over.
    #[error(transparent)]
    Unfinished(#[from] UnfinishedError),

    /// One key is listed for two identities, in one file or in two.
    #[error(transparent)]
    DuplicateKey(#[from] Box<gr_config::identities::DuplicateKeyError>),
}

impl Build {
    /// Starts on `file`, the configuration file at `path` as it is read, which `identity`
    /// tells from other files.
    pub fn start(
        file: gr_config::FileConfig,
        path: std::path::PathBuf,
        identity: std::path::PathBuf,
    ) -> Self {
        let (config, repositories, identities) = file.split();
        let identities = include_identities::Walk::start(
            identities,
            config.identities_from.clone(),
            path.clone(),
            identity.clone(),
        );
        Self {
            config,
            repositories: include_repositories::Walk::start(repositories, path, identity),
            identities,
        }
    }

    /// The configuration, once every file wanted is handed over.
    pub fn finish(self) -> Result<Built, FinishError> {
        let entries = self.repositories.finish()?;
        let identities = self.identities.finish()?;
        let mut included_files = Vec::new();
        let mut rules = Vec::new();
        collect(entries, None, &mut rules, &mut included_files);
        included_files.extend(identities.files);
        let identities = gr_config::Identities::new(identities.listed)?;
        Ok(Built {
            config: self.config.with(rules, identities),
            included_files,
        })
    }
}

/// Adds the rules that `entries` hold, and those of the files they include, to `rules`, and
/// the files to `included_files`. `included` is the file `entries` are from, with the place in
/// the configuration file of the entry that led to it, or none for the entries of the
/// configuration file itself.
fn collect(
    entries: Vec<gr_config::repositories::Entry<gr_config::repositories::Included>>,
    included: Option<&gr_config::repositories::FromFile<usize>>,
    rules: &mut gr_config::Rules,
    included_files: &mut Vec<std::path::PathBuf>,
) {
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
            gr_config::repositories::Entry::Rule(rule) => {
                rules.push(gr_config::Sourced {
                    origin,
                    value: *rule,
                });
                continue;
            }
            gr_config::repositories::Entry::Include(included) => included,
        };
        // The place in the configuration file of the entry all of this comes from.
        let index = included.map_or(place, |file| file.held);
        for gr_config::repositories::FromFile { path, held } in include.0 {
            included_files.push(path.clone());
            let file = gr_config::repositories::FromFile { path, held: index };
            collect(held, Some(&file), rules, included_files);
        }
    }
}

#[cfg(test)]
mod tests;
