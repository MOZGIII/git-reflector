//! Putting a configuration together: what its file holds, and what the files that one includes
//! hold, as one configuration whose rules are in the order they are looked at.
//!
//! This crate reads no files. A [`Build`] is given the configuration file as it is read, says
//! which other files it wants, and is handed them; once it has them all it gives the
//! configuration. What the reflector runs by is made of that by the bringup crates.

mod include_repositories;

pub use include_repositories::{Chain, Error as IncludeError, MAX_DEPTH, Read, Ticket, Wanted};

/// The putting together of a configuration from its file and the files that one includes.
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
    /// The configuration, with the rules of every file in the order they are looked at.
    pub config: gr_config::Config,

    /// The files that were included, by their whole paths.
    pub included_files: Vec<std::path::PathBuf>,
}

impl Build {
    /// Starts on `file`, the configuration file at `path` as it is read, which `identity`
    /// tells from other files.
    pub fn start(
        file: gr_config::FileConfig,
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

    /// The configuration, once every file wanted is handed over.
    pub fn finish(self) -> Result<Built, IncludeError> {
        let file = self.files.finish()?;
        let mut included_files = Vec::new();
        let config = file.try_map_repositories(|entries| {
            let mut rules = Vec::new();
            collect(entries, None, &mut rules, &mut included_files);
            Ok::<_, IncludeError>(rules)
        })?;
        Ok(Built {
            config,
            included_files,
        })
    }
}

/// Adds the rules that `entries` hold, and those of the files they include, to `rules`, and
/// the files to `included_files`. `included` is the file `entries` are from, with the place in
/// the configuration file of the entry that led to it, or none for the entries of the
/// configuration file itself.
fn collect(
    entries: Vec<
        gr_config::repositories::RepositoryEntry<gr_config::repositories::IncludedRepositories>,
    >,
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
            gr_config::repositories::RepositoryEntry::Rule(rule) => {
                rules.push(gr_config::Sourced {
                    origin,
                    value: *rule,
                });
                continue;
            }
            gr_config::repositories::RepositoryEntry::Include(included) => included,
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
