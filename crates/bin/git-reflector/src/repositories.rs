//! The `repositories` commands: the access rules of the configuration's files, shown and
//! edited as the files write them.

use gr_config_loader::edit::repositories::{Change, Target};

/// What to do with the access rules.
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Prints entries of `repositories` as the files write them, as JSON: each with the file
    /// it is in and its place there. With no target and no file, the rules of every file, in
    /// the order they are looked at.
    Show {
        /// The entry to print [default: all of them].
        #[command(flatten)]
        target: TargetArgs,

        /// The file whose entries are printed.
        #[command(flatten)]
        file: FileArg,
    },

    /// Puts an entry into `repositories`: at the end, or where --first, --before or --after
    /// says. The rest of the file, comments included, stays as it is.
    Insert {
        /// The entry.
        #[command(flatten)]
        entry: EntryArgs,

        /// Puts it first, ahead of every entry of the file.
        #[arg(long, conflicts_with_all = ["TargetArgs", "before", "after"])]
        first: bool,

        /// Puts it right before the entry that is named.
        #[arg(long, requires = "TargetArgs", conflicts_with = "after")]
        before: bool,

        /// Puts it right after the entry that is named.
        #[arg(long, requires = "TargetArgs")]
        after: bool,

        /// The entry it goes before or after.
        #[command(flatten)]
        target: TargetArgs,

        /// The file to edit.
        #[command(flatten)]
        file: FileArg,
    },

    /// Puts an entry in the place of one of `repositories`. The rest of the file, comments
    /// included, stays as it is.
    Replace {
        /// The entry.
        #[command(flatten)]
        entry: EntryArgs,

        /// The entry whose place it takes.
        #[command(flatten)]
        target: TargetArgs,

        /// The file to edit.
        #[command(flatten)]
        file: FileArg,
    },

    /// Takes an entry out of `repositories`. The rest of the file, comments included, stays
    /// as it is.
    Remove {
        /// The entry to take out.
        #[command(flatten)]
        target: TargetArgs,

        /// The file to edit.
        #[command(flatten)]
        file: FileArg,
    },
}

/// An entry of `repositories` a command is given.
#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
pub struct EntryArgs {
    /// The entry, as a JSON configuration writes one: an access rule, such as
    /// '{"identities":["ci"],"url":"git@github.com:org/repo","upstream_credential":"me"}',
    /// or an inclusion of files of rules.
    #[arg(long, value_name = "JSON", value_parser = parse_json_object)]
    json: Option<Entry>,

    /// A file that holds the entry as JSON, or - to read it from stdin.
    #[arg(long, value_name = "FILE")]
    json_file: Option<crate::InputSource>,
}

/// Says which entry of `repositories` a command is about.
#[derive(Debug, clap::Args)]
pub struct TargetArgs {
    /// The entry at this place among the file's `repositories`, counted from 0.
    #[arg(long, value_name = "N", conflicts_with_all = ["matching", "deciding"])]
    index: Option<usize>,

    /// With --index: what the entry there is to be, as JSON. If it is another, the file has
    /// changed, and nothing is done.
    #[arg(long, value_name = "JSON", requires = "index", value_parser = parse_json_value)]
    expect: Option<serde_json::Value>,

    /// The one entry of the file that says all of this JSON: each key of it with this value,
    /// as the file writes it, such as '{"url":"git@github.com:org/repo"}'.
    #[arg(
        long = "match",
        value_name = "JSON",
        value_parser = parse_json_object,
        conflicts_with = "deciding"
    )]
    matching: Option<Entry>,

    /// The rule that decides what this identity may do with this repository, in whichever
    /// file it is.
    #[arg(long, num_args = 2, value_names = ["IDENTITY", "URL"])]
    deciding: Option<Vec<String>>,
}

/// The file of rules a command is about.
#[derive(Debug, clap::Args)]
pub struct FileArg {
    /// The file: the configuration file, or a file of rules it includes [default: the
    /// configuration file, or with --deciding the file the rule is in].
    #[arg(long)]
    file: Option<std::path::PathBuf>,
}

/// An entry of `repositories`, or what one is to say, as JSON.
type Entry = serde_json::Map<String, serde_json::Value>;

/// Reads the JSON an argument holds.
fn parse_json_value(argument: &str) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::from_str(argument)
}

/// Reads the JSON object an argument holds.
fn parse_json_object(argument: &str) -> Result<Entry, serde_json::Error> {
    serde_json::from_str(argument)
}

/// The entry a command names, in a way that is understood.
#[derive(Debug)]
enum Wanted {
    /// One of the file the command is about.
    InFile(Target),

    /// The rule that decides for an identity at a repository.
    Deciding(gr_policy::IdentityName, gr_repo_url::Url),
}

/// Why the rule that decides for an identity at a repository isn't one to work on.
#[derive(Debug, thiserror::Error)]
pub enum DecidingError {
    /// The identity's name isn't one.
    #[error("--deciding: {0:?} is no identity's name: {1}")]
    Identity(String, gr_policy::identity_name::ParseError),

    /// The repository's URL isn't one.
    #[error("--deciding: {0:?} is no repository URL: {1}")]
    Url(String, gr_repo_url::url::ParseError),

    /// No rule decides: none names the identity for the repository.
    #[error("no rule decides what {identity} may do with {url}")]
    NoRule {
        /// The identity.
        identity: gr_policy::IdentityName,

        /// The repository, as it was given.
        url: String,
    },

    /// The rule is in another file than the one the command names.
    #[error(
        "the rule that decides is in {}, and --file names {}",
        file.display(),
        named.display()
    )]
    OtherFile {
        /// The file the rule is in.
        file: std::path::PathBuf,

        /// The file the command names.
        named: std::path::PathBuf,
    },
}

/// Why a `repositories` command couldn't make its change to the file it edits.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    /// The file's entries couldn't be read.
    #[error(transparent)]
    Entries(#[from] gr_config_loader::edit::repositories::EntriesError),

    /// The command names no entry of the file.
    #[error(transparent)]
    Target(#[from] gr_config_loader::edit::repositories::TargetError),

    /// The rule that decides isn't one to work on.
    #[error(transparent)]
    Deciding(#[from] DecidingError),

    /// The change can't be made to what the file holds.
    #[error(transparent)]
    Change(#[from] gr_config_loader::edit::repositories::ChangeError),
}

/// Why a `repositories` command failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The entry the command is given couldn't be read.
    #[error("reading {origin}: {error}")]
    ReadEntry {
        /// Where it was to come from.
        origin: crate::InputSource,

        /// What failed.
        error: std::io::Error,
    },

    /// What the command is given isn't an entry as JSON.
    #[error("{origin}: not an entry as JSON, which is an object: {error}")]
    Json {
        /// Where it came from.
        origin: crate::InputSource,

        /// Why it isn't one.
        error: serde_json::Error,
    },

    /// A command that is about one entry names none.
    #[error("name the entry: with --index, --match or --deciding")]
    NoTarget,

    /// A command that names an entry to put another next to doesn't say on which side.
    #[error("an entry is put --before or --after the one that is named")]
    NoSide,

    /// The rule that decides isn't one to work on.
    #[error(transparent)]
    Deciding(#[from] DecidingError),

    /// A file whose entries were to be shown couldn't be read.
    #[error("reading {}: {error}", path.display())]
    Read {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// A file whose entries were to be shown has an extension that names no format.
    #[error("{}: unknown format", path.display())]
    UnknownFormat {
        /// The file.
        path: std::path::PathBuf,
    },

    /// A file's entries couldn't be read.
    #[error("{}: {error}", path.display())]
    Entries {
        /// The file.
        path: std::path::PathBuf,

        /// Why not.
        error: gr_config_loader::edit::repositories::EntriesError,
    },

    /// The command names no entry of the file.
    #[error(transparent)]
    Target(#[from] gr_config_loader::edit::repositories::TargetError),

    /// The file couldn't be edited.
    #[error(transparent)]
    Edit(#[from] gr_config_bringup::edit::Error<ChangeError>),

    /// The entries couldn't be printed.
    #[error("writing the entries: {0}")]
    Output(std::io::Error),
}

impl EntryArgs {
    /// The entry.
    fn read(self) -> Result<Entry, Error> {
        let origin = match (self.json, self.json_file) {
            (Some(entry), _) => return Ok(entry),
            (None, Some(origin)) => origin,
            // One of the two is required.
            (None, None) => crate::InputSource::Stdin,
        };
        let read = match &origin {
            crate::InputSource::Stdin => {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).map(|_| text)
            }
            crate::InputSource::File(path) => std::fs::read_to_string(path),
        };
        let text = match read {
            Ok(text) => text,
            Err(error) => return Err(Error::ReadEntry { origin, error }),
        };
        serde_json::from_str(&text).map_err(|error| Error::Json { origin, error })
    }
}

impl TargetArgs {
    /// The entry that is named, if one is.
    fn wanted(self) -> Result<Option<Wanted>, DecidingError> {
        if let Some(index) = self.index {
            let expect = self.expect;
            return Ok(Some(Wanted::InFile(Target::Index { index, expect })));
        }
        if let Some(says) = self.matching {
            return Ok(Some(Wanted::InFile(Target::Match(says))));
        }
        let Some(deciding) = self.deciding else {
            return Ok(None);
        };
        // The two that --deciding takes.
        let mut deciding = deciding.into_iter();
        let (identity, url) = (
            deciding.next().unwrap_or_default(),
            deciding.next().unwrap_or_default(),
        );
        let identity = match identity.parse() {
            Ok(parsed) => parsed,
            Err(error) => return Err(DecidingError::Identity(identity, error)),
        };
        let url = match url.parse() {
            Ok(parsed) => parsed,
            Err(error) => return Err(DecidingError::Url(url, error)),
        };
        Ok(Some(Wanted::Deciding(identity, url)))
    }
}

/// Where a rule is written: its file, and its place among the file's `repositories`.
fn written_at(
    config_path: &std::path::Path,
    origin: &gr_config::Origin,
) -> (std::path::PathBuf, usize) {
    match origin {
        gr_config::Origin::Entry { index } => (config_path.to_owned(), *index),
        gr_config::Origin::Included { file, rule, .. } => (file.clone(), *rule),
    }
}

/// Where the rule is written that decides what `identity` may do with `url`, under the
/// configuration `checked` at `config_path`.
fn deciding(
    config_path: &std::path::Path,
    checked: &gr_config_bringup::Checked,
    identity: &gr_policy::IdentityName,
    url: &gr_repo_url::Url,
) -> Result<(std::path::PathBuf, usize), DecidingError> {
    // One rule decides both ways, so it is the one that allows either, whichever that is.
    let policy = &checked.policy;
    let read = policy
        .authorize_read(identity, url)
        .map(|grant| grant.index);
    let index = read.or_else(|_| {
        policy
            .authorize_write(identity, url)
            .map(|grant| grant.index)
    });
    let rule = index
        .ok()
        .and_then(|index| checked.loaded.config.repositories.get(index));
    let rule = rule.ok_or_else(|| DecidingError::NoRule {
        identity: identity.clone(),
        url: url.exact_spelling(),
    })?;
    Ok(written_at(config_path, &rule.origin))
}

/// Whether two paths lead to one file.
fn same_file(one: &std::path::Path, other: &std::path::Path) -> bool {
    match (std::fs::canonicalize(one), std::fs::canonicalize(other)) {
        (Ok(one), Ok(other)) => one == other,
        (Err(_), _) | (_, Err(_)) => one == other,
    }
}

/// The file an edit is of, given which entry it is about: the one that is named, or else the
/// one the rule that decides is in, or else the configuration file.
fn file_of(
    config_path: &std::path::Path,
    file: Option<std::path::PathBuf>,
    wanted: Option<&Wanted>,
) -> Result<std::path::PathBuf, Error> {
    let Some(Wanted::Deciding(identity, url)) = wanted else {
        return Ok(file.unwrap_or_else(|| config_path.to_owned()));
    };
    let checked = gr_config_bringup::load(config_path)?;
    let (decides_in, _) = deciding(config_path, &checked, identity, url)?;
    match file {
        Some(named) if !same_file(&named, &decides_in) => Err(DecidingError::OtherFile {
            file: decides_in,
            named,
        }
        .into()),
        Some(_) | None => Ok(decides_in),
    }
}

/// The place among `entries`, those of the file `editing` is of, of the entry `wanted`
/// names: looked up while the file is held, so that it is the place in what is edited.
fn place(
    config_path: &std::path::Path,
    editing: &gr_config_loader::edit::Editing,
    entries: &[serde_json::Value],
    wanted: &Wanted,
) -> Result<usize, ChangeError> {
    match wanted {
        Wanted::InFile(target) => Ok(target.resolve(entries)?),
        Wanted::Deciding(identity, url) => {
            let no_rule = || DecidingError::NoRule {
                identity: identity.clone(),
                url: url.exact_spelling(),
            };
            // The configuration was checked as the edit began.
            let checked =
                gr_config_bringup::check(editing.before().clone()).map_err(|_| no_rule())?;
            let (file, index) = deciding(config_path, &checked, identity, url)?;
            if !same_file(&file, editing.file()) {
                return Err(DecidingError::OtherFile {
                    file,
                    named: editing.file().to_owned(),
                }
                .into());
            }
            Ok(index)
        }
    }
}

/// The entries of `repositories` that the file at `path` writes.
fn entries_of(path: &std::path::Path) -> Result<Vec<serde_json::Value>, Error> {
    let text = std::fs::read_to_string(path).map_err(|error| Error::Read {
        path: path.to_owned(),
        error,
    })?;
    let format = gr_config_loader::Format::from_path(path).ok_or_else(|| Error::UnknownFormat {
        path: path.to_owned(),
    })?;
    gr_config_loader::edit::repositories::entries(format, &text).map_err(|error| Error::Entries {
        path: path.to_owned(),
        error,
    })
}

/// An entry as `show` prints it.
fn shown(file: &std::path::Path, index: usize, entry: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "file": file.display().to_string(), "index": index, "entry": entry })
}

/// What `repositories show` prints: the entry `wanted` names, or those of `file`, or with
/// neither the rules of every file, each as [`shown`] has it.
fn listed(
    config_path: &std::path::Path,
    file: Option<std::path::PathBuf>,
    wanted: Option<&Wanted>,
) -> Result<Vec<serde_json::Value>, Error> {
    let checked = gr_config_bringup::load(config_path)?;
    let mut printed = Vec::new();
    match (wanted, file) {
        // The rules there are, in the order they are looked at, each from its file.
        (None, None) => {
            let mut files = std::collections::HashMap::new();
            for rule in &checked.loaded.config.repositories {
                let (file, index) = written_at(config_path, &rule.origin);
                let entries = match files.entry(file.clone()) {
                    std::collections::hash_map::Entry::Occupied(read) => read.into_mut(),
                    std::collections::hash_map::Entry::Vacant(unread) => {
                        unread.insert(entries_of(&file)?)
                    }
                };
                if let Some(entry) = entries.get(index) {
                    printed.push(shown(&file, index, entry));
                }
            }
        }
        (None, Some(file)) => {
            let entries = entries_of(&file)?;
            let places = entries.iter().enumerate();
            printed.extend(places.map(|(index, entry)| shown(&file, index, entry)));
        }
        (Some(wanted), file) => {
            let (file, index) = match wanted {
                Wanted::InFile(target) => {
                    let file = file.unwrap_or_else(|| config_path.to_owned());
                    let index = target.resolve(&entries_of(&file)?)?;
                    (file, index)
                }
                Wanted::Deciding(identity, url) => {
                    let (decides_in, index) = deciding(config_path, &checked, identity, url)?;
                    if let Some(named) = file
                        && !same_file(&named, &decides_in)
                    {
                        return Err(DecidingError::OtherFile {
                            file: decides_in,
                            named,
                        }
                        .into());
                    }
                    (decides_in, index)
                }
            };
            if let Some(entry) = entries_of(&file)?.get(index) {
                printed.push(shown(&file, index, entry));
            }
        }
    }
    Ok(printed)
}

/// The `repositories show` command.
fn show(
    config_path: &std::path::Path,
    file: Option<std::path::PathBuf>,
    wanted: Option<&Wanted>,
) -> Result<(), Error> {
    let printed = listed(config_path, file, wanted)?;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &printed)
        .map_err(|error| Error::Output(error.into()))?;
    std::io::Write::write_all(&mut out, b"\n").map_err(Error::Output)
}

/// The `repositories` commands.
pub fn run(
    config_path: &std::path::Path,
    command: Command,
) -> Result<std::process::ExitCode, Error> {
    match command {
        Command::Show { target, file } => {
            show(config_path, file.file, target.wanted()?.as_ref())?;
        }
        Command::Insert {
            entry,
            first,
            before,
            after,
            target,
            file,
        } => {
            let entry = entry.read()?;
            let wanted = target.wanted()?;
            if wanted.is_some() && !before && !after {
                return Err(Error::NoSide);
            }
            let file = file_of(config_path, file.file, wanted.as_ref())?;
            let index = gr_config_bringup::edit::edit(config_path, Some(&file), |editing| {
                let entries = gr_config_loader::edit::repositories::entries(
                    editing.format(),
                    editing.text(),
                )?;
                let index = match &wanted {
                    Some(wanted) => {
                        let named = place(config_path, editing, &entries, wanted)?;
                        named.saturating_add(usize::from(after))
                    }
                    None if first => 0,
                    None => entries.len(),
                };
                let change = Change::Insert { index, entry };
                let text = gr_config_loader::edit::repositories::change(editing, &change)?;
                Ok::<_, ChangeError>((Some(text), index))
            })?;
            println!(
                "put an entry in at repositories[{index}] of {}",
                file.display()
            );
        }
        Command::Replace {
            entry,
            target,
            file,
        } => {
            let entry = entry.read()?;
            let wanted = target.wanted()?.ok_or(Error::NoTarget)?;
            let file = file_of(config_path, file.file, Some(&wanted))?;
            let index = gr_config_bringup::edit::edit(config_path, Some(&file), |editing| {
                let entries = gr_config_loader::edit::repositories::entries(
                    editing.format(),
                    editing.text(),
                )?;
                let index = place(config_path, editing, &entries, &wanted)?;
                let change = Change::Replace { index, entry };
                let text = gr_config_loader::edit::repositories::change(editing, &change)?;
                Ok::<_, ChangeError>((Some(text), index))
            })?;
            println!("replaced repositories[{index}] of {}", file.display());
        }
        Command::Remove { target, file } => {
            let wanted = target.wanted()?.ok_or(Error::NoTarget)?;
            let file = file_of(config_path, file.file, Some(&wanted))?;
            let index = gr_config_bringup::edit::edit(config_path, Some(&file), |editing| {
                let entries = gr_config_loader::edit::repositories::entries(
                    editing.format(),
                    editing.text(),
                )?;
                let index = place(config_path, editing, &entries, &wanted)?;
                let change = Change::Remove { index };
                let text = gr_config_loader::edit::repositories::change(editing, &change)?;
                Ok::<_, ChangeError>((Some(text), index))
            })?;
            println!("took repositories[{index}] out of {}", file.display());
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests;
