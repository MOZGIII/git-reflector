//! Putting what the files a configuration file includes hold in place of their names, without
//! reading any of them: a [`Walk`] says which file it wants next, and whoever reads files
//! hands it over, at once or after waiting for it.

use mitsein::prelude::*;

/// Why a walk doesn't take a file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A file includes itself, through others or not.
    #[error("a file includes itself: {0}")]
    Cycle(crate::Chain),

    /// Files include each other deeper than includes go.
    #[error("includes go {max} files deep, and these go deeper: {0}", max = crate::MAX_DEPTH)]
    TooDeep(crate::Chain),

    /// A file was handed over that this walk doesn't want, or wants no more.
    #[error("a file was handed over that isn't wanted")]
    NotWanted,
}

/// A file as it is read for a build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The file, by its whole path: what it includes is named relative to it.
    pub path: std::path::PathBuf,

    /// What tells the file from others, whatever path names it: the path it resolves to,
    /// where there is a file system to ask.
    pub identity: std::path::PathBuf,

    /// What its `repositories` holds, with the files it includes still as names.
    pub entries: Vec<gr_config::repositories::Entry>,
}

/// Which wanted file one that is handed over is: the place, in each file on the way to it, of
/// the entry that includes the next and of the next among that entry's files.
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket(Vec1<(usize, usize)>);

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
    pub named: gr_config::PathText,
}

impl From<&Node> for crate::Leading {
    fn from(node: &Node) -> Self {
        Self {
            path: node.path.clone(),
            identity: node.identity.clone(),
        }
    }
}

/// A file that was read.
#[derive(Debug)]
struct Node {
    /// The path it was read from: what it includes is named relative to it.
    path: std::path::PathBuf,

    /// What tells it from others.
    identity: std::path::PathBuf,

    /// What its `repositories` holds, with a slot for each file it includes.
    entries: Vec<Entry>,
}

/// An entry of a file that was read.
#[derive(Debug)]
enum Entry {
    /// An access rule.
    Rule(Box<gr_config::repositories::Rule>),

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
                    gr_config::repositories::Entry::Rule(rule) => {
                        return Entry::Rule(rule);
                    }
                    gr_config::repositories::Entry::Include(include) => include,
                };
                let mut want = |(file, named): (usize, &gr_config::PathText)| {
                    let way = at.iter().copied();
                    wanted.push(Wanted {
                        ticket: Ticket(Vec1::from_rtail_and_head(way, (index, file))),
                        from: read.path.clone(),
                        index,
                        named: named.clone(),
                    });
                    Slot::Wanted
                };
                let (first, later) = include.include.0.split_first();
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
        Vec<gr_config::repositories::Entry<gr_config::repositories::Included>>,
        std::num::NonZeroUsize,
    > {
        let mut entries = Vec::new();
        let mut wanted: usize = 0;
        for entry in self.entries {
            let slots = match entry {
                Entry::Rule(rule) => {
                    entries.push(gr_config::repositories::Entry::Rule(rule));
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
                    Ok(held) => files.push(gr_config::repositories::FromFile { path, held }),
                    Err(more) => wanted += more.get(),
                }
            }
            if let Ok(files) = Vec1::try_from(files) {
                let included = gr_config::repositories::Included(files);
                entries.push(gr_config::repositories::Entry::Include(included));
            }
        }
        match std::num::NonZeroUsize::new(wanted) {
            None => Ok(entries),
            Some(wanted) => Err(wanted),
        }
    }
}

/// The putting together of a configuration file's entries and those of the files it includes.
///
/// It says which files it wants, all that it knows of at once, and takes them in whatever
/// order they come: where what a file holds goes is where the entry that names it is.
#[derive(Debug)]
pub struct Walk {
    /// The configuration file's entries.
    root: Node,

    /// The files wanted that weren't said to be yet.
    wanted: Vec<Wanted>,
}

impl Walk {
    /// Starts on `entries`, what `repositories` holds in the configuration file at `path`,
    /// which `identity` tells from other files.
    pub fn start(
        entries: Vec<gr_config::repositories::Entry>,
        path: std::path::PathBuf,
        identity: std::path::PathBuf,
    ) -> Self {
        let mut wanted = Vec::new();
        let read = Read {
            path,
            identity,
            entries,
        };
        let root = Node::new(read, &[], &mut wanted);
        Self { root, wanted }
    }

    /// The files that are wanted and weren't said to be yet: each is said once. A file that is
    /// handed over may want others, so this is asked again until it has none.
    pub fn wanted(&mut self) -> Vec<Wanted> {
        std::mem::take(&mut self.wanted)
    }

    /// The place for the file `ticket` is for, and the files that lead to it, from the
    /// configuration file on, if the walk wants a file there.
    fn place(&mut self, ticket: &Ticket) -> Option<(&mut Slot, Vec1<crate::Leading>)> {
        let mut node = &mut self.root;
        let mut leading = Vec1::from_one(crate::Leading::from(&*node));
        let (last, way) = ticket.0.split_last();
        for (index, file) in way {
            let Some(Entry::Include(slots)) = node.entries.get_mut(*index) else {
                return None;
            };
            let Some(Slot::Read(next)) = slots.get_mut(*file) else {
                return None;
            };
            node = next;
            leading.push(crate::Leading::from(&*node));
        }
        let Some(Entry::Include(slots)) = node.entries.get_mut(last.0) else {
            return None;
        };
        let Some(slot @ Slot::Wanted) = slots.get_mut(last.1) else {
            return None;
        };
        Some((slot, leading))
    }

    /// The place for the file `ticket` is for, if the file at `path`, which `identity` tells
    /// from others, may go there.
    fn place_for(
        &mut self,
        ticket: &Ticket,
        path: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<&mut Slot, Error> {
        let (slot, leading) = self.place(ticket).ok_or(Error::NotWanted)?;
        let chain = || {
            let leading = leading.iter().map(|file| file.path.clone());
            crate::Chain(Vec1::from_rtail_and_head(leading, path.to_owned()))
        };
        if leading.iter().any(|file| file.identity == identity) {
            return Err(Error::Cycle(chain()));
        }
        if ticket.0.len().get() > crate::MAX_DEPTH {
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
        *slot = Slot::Read(Node::new(read, ticket.0.as_slice(), &mut wanted));
        self.wanted.append(&mut wanted);
        Ok(())
    }

    /// What `repositories` holds in the configuration file, with what the files it includes
    /// hold, once every file wanted is handed over.
    pub fn finish(
        self,
    ) -> Result<
        Vec<gr_config::repositories::Entry<gr_config::repositories::Included>>,
        crate::UnfinishedError,
    > {
        self.root.done().map_err(crate::UnfinishedError)
    }
}
