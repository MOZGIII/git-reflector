//! Putting the keys that other files hold with the identities they are of, without reading
//! any file: a [`Walk`] says which files it wants, and whoever reads files hands them over.

use mitsein::prelude::*;

/// Why a walk doesn't take a file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A file of identities names itself, through others or not.
    #[error("a file of identities names itself: {0}")]
    Cycle(crate::Chain),

    /// Files of identities name each other deeper than they go.
    #[error("files of identities go {max} deep, and these go deeper: {0}", max = crate::MAX_DEPTH)]
    TooDeep(crate::Chain),

    /// A file was handed over that this walk doesn't want, or wants no more, or that is not
    /// of the kind it wants there.
    #[error("a file was handed over that isn't wanted")]
    NotWanted,
}

/// Which wanted file one that is handed over is.
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket(usize);

/// What a file that is wanted holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Identities, as a configuration file has them, and files of more.
    Identities,

    /// Keys, of the identity whose list names the file.
    Keys,
}

/// A file a walk wants.
#[derive(Debug, PartialEq, Eq)]
pub struct Wanted {
    /// What it is handed over with.
    pub ticket: Ticket,

    /// What it holds, and so how it is read.
    pub kind: Kind,

    /// The file that names it, by its whole path.
    pub from: std::path::PathBuf,

    /// The file, as that one names it.
    pub named: gr_config::PathText,
}

/// A file as it is read for a walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// A file of identities.
    Identities {
        /// The file, by its whole path: what it names is named relative to it.
        path: std::path::PathBuf,

        /// What tells the file from others, whatever path names it.
        identity: std::path::PathBuf,

        /// What it holds.
        held: gr_config::identities::File,
    },

    /// A file of keys.
    Keys {
        /// The file, by its whole path.
        path: std::path::PathBuf,

        /// The keys it holds, in its order.
        keys: Vec<ssh_key::PublicKey>,
    },
}

/// A part of the keys of an identity.
#[derive(Debug)]
enum Part {
    /// A key that is written out.
    Key(ssh_key::PublicKey),

    /// The keys of the file that this place of [`Walk::files`] is for.
    File(usize),
}

/// What a file says of identities: the configuration file, or a file of identities.
#[derive(Debug)]
struct Said {
    /// The file that says it, by its whole path.
    path: std::path::PathBuf,

    /// The identities it names, each with the parts of its keys, in order.
    identities: Vec<(gr_policy::IdentityName, Vec<Part>)>,

    /// The places of [`Walk::files`] that are for the files of identities it names, in order.
    more: Vec<usize>,
}

/// A file that a file names.
#[derive(Debug)]
enum File {
    /// It is wanted, and was not handed over yet.
    Wanted {
        /// What it is to hold.
        kind: Kind,

        /// The files that lead to it, from the configuration file on.
        leading: Vec1<crate::Leading>,
    },

    /// A file of identities, as it was handed over.
    Identities {
        /// The path it was read from.
        path: std::path::PathBuf,

        /// What it says.
        said: Said,
    },

    /// A file of keys, as it was handed over.
    Keys {
        /// The path it was read from.
        path: std::path::PathBuf,

        /// The keys it holds.
        keys: Vec<ssh_key::PublicKey>,
    },
}

/// The putting together of the identities of a configuration file and of the files it names.
///
/// It says which files it wants, all that it knows of at once, and takes them in whatever
/// order they come: the identities come out in the order the files name them all the same.
#[derive(Debug)]
pub struct Walk {
    /// What the configuration file says.
    root: Said,

    /// The files that were named, each at the place its ticket has.
    files: Vec<File>,

    /// The files wanted that weren't said to be yet.
    wanted: Vec<Wanted>,
}

/// What a walk makes.
#[derive(Debug)]
pub struct Finished {
    /// Every identity with its keys, each as a file names it and with the file that lists
    /// the key, in the files' order: the configuration file first, then the files of
    /// identities it names with those they name.
    pub listed: Vec<(gr_policy::IdentityName, Vec<gr_config::identities::Listed>)>,

    /// The files that were handed over, by their whole paths.
    pub files: Vec<std::path::PathBuf>,
}

impl Walk {
    /// Starts on what the configuration file at `path` has of identities, `identities` with
    /// the files `identities_from` names for more. `identity` tells the file from others.
    pub fn start(
        identities: gr_config::identities::Sources,
        identities_from: Vec<gr_config::PathText>,
        path: std::path::PathBuf,
        identity: std::path::PathBuf,
    ) -> Self {
        let mut walk = Self {
            root: Said {
                path: path.clone(),
                identities: Vec::new(),
                more: Vec::new(),
            },
            files: Vec::new(),
            wanted: Vec::new(),
        };
        let held = gr_config::identities::File {
            identities_from,
            identities,
        };
        let leading = Vec1::from_one(crate::Leading { path, identity });
        walk.root = walk.said(held, leading);
        walk
    }

    /// What `held` says, the content of the last of the files `leading`, with the files it
    /// names wanted.
    fn said(&mut self, held: gr_config::identities::File, leading: Vec1<crate::Leading>) -> Said {
        let from = leading.last().path.clone();
        let want = |walk: &mut Self, kind, named: gr_config::PathText| {
            let from = from.clone();
            let place = walk.files.len();
            walk.files.push(File::Wanted {
                kind,
                leading: leading.clone(),
            });
            walk.wanted.push(Wanted {
                ticket: Ticket(place),
                kind,
                from,
                named,
            });
            place
        };
        let identities = held.identities.0.into_iter().map(|(name, sources)| {
            let mut parts = Vec::new();
            for source in sources {
                match source {
                    gr_config::identities::Source::Key(key) => parts.push(Part::Key(key)),
                    gr_config::identities::Source::KeysFrom(files) => {
                        for named in files {
                            parts.push(Part::File(want(self, Kind::Keys, named)));
                        }
                    }
                }
            }
            (name, parts)
        });
        let identities = identities.collect();
        let more = held.identities_from.into_iter();
        let more = more.map(|named| want(self, Kind::Identities, named));
        let more = more.collect();
        Said {
            path: from,
            identities,
            more,
        }
    }

    /// The files that are wanted and weren't said to be yet: each is said once. A file that is
    /// handed over may want others, so this is asked again until it has none.
    pub fn wanted(&mut self) -> Vec<Wanted> {
        std::mem::take(&mut self.wanted)
    }

    /// The files that lead to the file `ticket` is for, if a file of `kind` is wanted there
    /// and the file at `path`, which `identity` tells from others, may be it.
    fn leading_to(
        &self,
        ticket: &Ticket,
        kind: Kind,
        path: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<&Vec1<crate::Leading>, Error> {
        let Some(File::Wanted {
            kind: wanted,
            leading,
        }) = self.files.get(ticket.0)
        else {
            return Err(Error::NotWanted);
        };
        if *wanted != kind {
            return Err(Error::NotWanted);
        }
        // A file of keys names no file, so it is on the way to none.
        if kind == Kind::Keys {
            return Ok(leading);
        }
        let chain = || {
            let leading = leading.iter().map(|file| file.path.clone());
            crate::Chain(Vec1::from_rtail_and_head(leading, path.to_owned()))
        };
        if leading.iter().any(|file| file.identity == identity) {
            return Err(Error::Cycle(chain()));
        }
        if leading.len().get() > crate::MAX_DEPTH {
            return Err(Error::TooDeep(chain()));
        }
        Ok(leading)
    }

    /// Whether the file at `path`, which `identity` tells from others, may be the one `ticket`
    /// is for, a file of `kind`: a file that wouldn't be taken needn't be read.
    pub fn admits(
        &self,
        ticket: &Ticket,
        kind: Kind,
        path: &std::path::Path,
        identity: &std::path::Path,
    ) -> Result<(), Error> {
        self.leading_to(ticket, kind, path, identity).map(|_| ())
    }

    /// Hands over the file `ticket` is for.
    pub fn supply(&mut self, ticket: Ticket, read: Read) -> Result<(), Error> {
        let file = match read {
            Read::Keys { path, keys } => {
                self.leading_to(&ticket, Kind::Keys, &path, &path)?;
                File::Keys { path, keys }
            }
            Read::Identities {
                path,
                identity,
                held,
            } => {
                let leading = self.leading_to(&ticket, Kind::Identities, &path, &identity)?;
                let mut leading = leading.clone();
                leading.push(crate::Leading {
                    path: path.clone(),
                    identity,
                });
                let said = self.said(held, leading);
                File::Identities { path, said }
            }
        };
        self.files[ticket.0] = file;
        Ok(())
    }

    /// Every identity with its keys, once every file wanted is handed over.
    pub fn finish(self) -> Result<Finished, crate::UnfinishedError> {
        let wanted = self.files.iter();
        let wanted = wanted.filter(|file| matches!(file, File::Wanted { .. }));
        if let Some(wanted) = std::num::NonZeroUsize::new(wanted.count()) {
            return Err(crate::UnfinishedError(wanted));
        }
        let mut listed = Vec::new();
        // The files of identities still to look at, the next one last.
        let mut next = vec![&self.root];
        while let Some(said) = next.pop() {
            for (name, parts) in &said.identities {
                let mut keys = Vec::new();
                for part in parts {
                    let (file, held) = match part {
                        Part::Key(key) => (&said.path, std::slice::from_ref(key)),
                        Part::File(place) => match self.files.get(*place) {
                            Some(File::Keys { path, keys }) => (path, keys.as_slice()),
                            _ => continue,
                        },
                    };
                    keys.extend(held.iter().map(|key| gr_config::identities::Listed {
                        key: key.clone(),
                        file: file.clone(),
                    }));
                }
                listed.push((name.clone(), keys));
            }
            // In the order they are named: the first is looked at next, with what it names
            // before the one after it.
            for place in said.more.iter().rev() {
                if let Some(File::Identities { said, .. }) = self.files.get(*place) {
                    next.push(said);
                }
            }
        }
        let files = self.files.iter().filter_map(|file| match file {
            File::Identities { path, .. } | File::Keys { path, .. } => Some(path.clone()),
            File::Wanted { .. } => None,
        });
        Ok(Finished {
            listed,
            files: files.collect(),
        })
    }
}
