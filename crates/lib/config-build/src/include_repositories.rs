//! Putting what the files a configuration file includes hold in place of their names, without
//! reading any of them: a [`Walk`] says which file it wants next, and whoever reads files
//! hands it over, at once or after waiting for it.

use mitsein::prelude::*;

/// How many files deep includes go: a file the configuration includes is one deep, and one
/// that file includes is two.
pub const MAX_DEPTH: usize = 8;

/// The files that lead to an included one, each including the next, from the configuration
/// file on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain(pub Vec<std::path::PathBuf>);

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

/// Why a walk can't go on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A file includes itself, through others or not.
    #[error("a file includes itself: {0}")]
    Cycle(Chain),

    /// Files include each other deeper than includes go.
    #[error("includes go {MAX_DEPTH} files deep, and these go deeper: {0}")]
    TooDeep(Chain),

    /// A file was handed over that this walk doesn't want, or wants no more.
    #[error("a file was handed over that isn't wanted")]
    NotWanted,

    /// The walk was ended with files it wants not handed over.
    #[error("{0} of the included files were not handed over")]
    Unfinished(usize),
}

/// A file as it is read for a build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The file, by its whole path: what it includes is named relative to it.
    pub path: std::path::PathBuf,

    /// What tells the file from others, whatever path names it: the path it resolves to,
    /// where there is a file system to ask.
    pub identity: std::path::PathBuf,

    /// Its entries.
    pub entries: Vec<gr_config::written::RepositoryEntry>,
}

/// Which wanted file one that is handed over is: the place, in each file on the way to it, of
/// the entry that includes the next and of the next among that entry's files.
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket(Vec<(usize, usize)>);

/// A file a walk wants.
#[derive(Debug, PartialEq, Eq)]
pub struct Wanted {
    /// What it is handed over with.
    pub ticket: Ticket,

    /// The file that includes it, by its whole path.
    pub from: std::path::PathBuf,

    /// The place among that file's `repositories` of the entry that includes it, counted from
    /// 0.
    pub index: usize,

    /// The file, as the entry names it.
    pub named: gr_config::written::PathText,
}

/// A file on the way to a wanted one.
#[derive(Debug)]
struct Leading {
    /// The file.
    path: std::path::PathBuf,

    /// What tells it from others.
    identity: std::path::PathBuf,
}

impl From<&Node> for Leading {
    fn from(node: &Node) -> Self {
        Self {
            path: node.path.clone(),
            identity: node.identity.clone(),
        }
    }
}

/// The entries of the configuration file while a walk has them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Taken {}

/// A file that was read.
#[derive(Debug)]
struct Node {
    /// The file.
    path: std::path::PathBuf,

    /// What tells it from others.
    identity: std::path::PathBuf,

    /// Its entries.
    entries: Vec<Entry>,
}

/// An entry of a file that was read.
#[derive(Debug)]
enum Entry {
    /// An access rule.
    Rule(Box<gr_config::written::Repository>),

    /// The files it includes, in their order.
    Include(Vec1<Slot>),
}

/// A file an entry includes.
#[derive(Debug)]
enum Slot {
    /// It is wanted.
    Wanted,

    /// It was handed over.
    Read(Node),
}

impl Node {
    /// A file as it is read, which is at `at`. The files it wants are added to `wanted`.
    fn new(read: Read, at: &[(usize, usize)], wanted: &mut Vec<Wanted>) -> Self {
        let entries = read.entries.into_iter().enumerate();
        let entries = entries
            .map(|(index, entry)| {
                let include = match entry {
                    gr_config::written::RepositoryEntry::Rule(rule) => return Entry::Rule(rule),
                    gr_config::written::RepositoryEntry::Include(include) => include,
                };
                let mut want = |(file, named): (usize, &gr_config::written::PathText)| {
                    let mut ticket = at.to_vec();
                    ticket.push((index, file));
                    wanted.push(Wanted {
                        ticket: Ticket(ticket),
                        from: read.path.clone(),
                        index,
                        named: named.clone(),
                    });
                    Slot::Wanted
                };
                let (first, later) = include.include.files().split_first();
                let first = want((0, first));
                let later = later
                    .iter()
                    .enumerate()
                    .map(|(file, named)| (file + 1, named));
                Entry::Include(Vec1::from_head_and_tail(first, later.map(want)))
            })
            .collect();
        Self {
            path: read.path,
            identity: read.identity,
            entries,
        }
    }

    /// The file's entries with what they include, or how many files are still wanted.
    fn done(
        self,
    ) -> Result<
        Vec<gr_config::written::RepositoryEntry<gr_config::written::IncludedRepositories>>,
        usize,
    > {
        let mut entries = Vec::new();
        let mut wanted = 0;
        for entry in self.entries {
            let slots = match entry {
                Entry::Rule(rule) => {
                    entries.push(gr_config::written::RepositoryEntry::Rule(rule));
                    continue;
                }
                Entry::Include(slots) => slots,
            };
            let mut files = Vec::new();
            for slot in slots {
                let Slot::Read(node) = slot else {
                    wanted += 1;
                    continue;
                };
                let path = node.path.clone();
                match node.done() {
                    Ok(held) => files.push(gr_config::written::FromFile { path, held }),
                    Err(more) => wanted += more,
                }
            }
            if let Ok(files) = Vec1::try_from(files) {
                let included = gr_config::written::IncludedRepositories(files);
                entries.push(gr_config::written::RepositoryEntry::Include(included));
            }
        }
        if wanted == 0 {
            Ok(entries)
        } else {
            Err(wanted)
        }
    }
}

/// The putting together of a configuration file's entries and those of the files it includes.
///
/// It says which files it wants, all that it knows of at once, and takes them in whatever
/// order they come: where what a file holds goes is where the entry that names it is.
#[derive(Debug)]
pub struct Walk {
    /// The configuration file, without its entries.
    config: gr_config::written::Config<Taken>,

    /// The configuration file's entries.
    root: Node,

    /// The files wanted that weren't said to be yet.
    wanted: Vec<Wanted>,
}

impl Walk {
    /// Starts on `file`, the configuration file at `path`, which `identity` tells from other
    /// files.
    pub fn start(
        file: gr_config::written::Config,
        path: std::path::PathBuf,
        identity: std::path::PathBuf,
    ) -> Self {
        let mut entries = Vec::new();
        let config = file.try_map_repositories(|taken| {
            entries = taken;
            Ok::<_, std::convert::Infallible>(Vec::new())
        });
        let config = match config {
            Ok(config) => config,
            Err(never) => match never {},
        };
        let mut wanted = Vec::new();
        let read = Read {
            path,
            identity,
            entries,
        };
        let root = Node::new(read, &[], &mut wanted);
        Self {
            config,
            root,
            wanted,
        }
    }

    /// The files that are wanted and weren't said to be yet: each is said once. A file that is
    /// handed over may want others, so this is asked again until it has none.
    pub fn wanted(&mut self) -> Vec<Wanted> {
        std::mem::take(&mut self.wanted)
    }

    /// The place for the file `ticket` is for, and the files that lead to it, from the
    /// configuration file on.
    fn place(&mut self, ticket: &Ticket) -> Result<(&mut Slot, Vec<Leading>), Error> {
        let mut node = &mut self.root;
        let mut leading = vec![Leading::from(&*node)];
        let Some((last, way)) = ticket.0.split_last() else {
            return Err(Error::NotWanted);
        };
        for (index, file) in way {
            let Some(Entry::Include(slots)) = node.entries.get_mut(*index) else {
                return Err(Error::NotWanted);
            };
            let Some(Slot::Read(next)) = slots.get_mut(*file) else {
                return Err(Error::NotWanted);
            };
            node = next;
            leading.push(Leading::from(&*node));
        }
        let Some(Entry::Include(slots)) = node.entries.get_mut(last.0) else {
            return Err(Error::NotWanted);
        };
        let Some(slot @ Slot::Wanted) = slots.get_mut(last.1) else {
            return Err(Error::NotWanted);
        };
        Ok((slot, leading))
    }

    /// The place for the file `ticket` is for, if the file at `path`, which `identity` tells
    /// from others, may go there.
    fn place_for(
        &mut self,
        ticket: &Ticket,
        path: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<&mut Slot, Error> {
        let (slot, leading) = self.place(ticket)?;
        let chain = || {
            let mut files: Vec<_> = leading.iter().map(|file| file.path.clone()).collect();
            files.push(path.to_owned());
            Chain(files)
        };
        if leading.iter().any(|file| file.identity == identity) {
            return Err(Error::Cycle(chain()));
        }
        if ticket.0.len() > MAX_DEPTH {
            return Err(Error::TooDeep(chain()));
        }
        Ok(slot)
    }

    /// Whether the file at `path`, which `identity` tells from others, may be the one `ticket`
    /// is for: a file that wouldn't be taken needn't be read.
    pub fn admits(
        &mut self,
        ticket: &Ticket,
        path: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<(), Error> {
        self.place_for(ticket, path, identity).map(|_| ())
    }

    /// Hands over the file `ticket` is for.
    pub fn supply(&mut self, ticket: Ticket, read: Read) -> Result<(), Error> {
        let mut wanted = Vec::new();
        let slot = self.place_for(&ticket, &read.path, &read.identity)?;
        *slot = Slot::Read(Node::new(read, &ticket.0, &mut wanted));
        self.wanted.append(&mut wanted);
        Ok(())
    }

    /// The configuration file with what the files it includes hold, once every file wanted is
    /// handed over.
    pub fn finish(
        self,
    ) -> Result<gr_config::written::Config<gr_config::written::IncludedRepositories>, Error> {
        let entries = self.root.done().map_err(Error::Unfinished)?;
        let done = self
            .config
            .try_map_repositories(|_| Ok::<_, std::convert::Infallible>(entries));
        match done {
            Ok(done) => Ok(done),
            Err(never) => match never {},
        }
    }
}
