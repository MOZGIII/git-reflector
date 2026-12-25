//! Editing a file of a configuration, so that what is written is a configuration to go by.

/// Why a file of a configuration wasn't edited.
#[derive(Debug, thiserror::Error)]
pub enum Error<Change> {
    /// The file can't be edited, or the configuration can't be read as it is.
    #[error(transparent)]
    Open(#[from] gr_config_loader::edit::OpenError),

    /// The configuration isn't one to go by as it is: it is put right first, and not
    /// written to.
    #[error("{}: {error}", path.display())]
    NotToGoBy {
        /// The configuration file.
        path: std::path::PathBuf,

        /// What is wrong.
        error: Box<gr_policy_bringup::Error>,
    },

    /// The change can't be made to what the file holds.
    #[error(transparent)]
    Change(Change),

    /// The configuration wouldn't read as one with the change made.
    #[error("the change would leave the configuration invalid: {0}")]
    Invalid(gr_config_loader::LoadError),

    /// The configuration's rules would name what it doesn't have with the change made.
    #[error("the change would leave the configuration invalid: {0}")]
    Refused(Box<gr_policy_bringup::Error>),

    /// The edited file couldn't be put in place.
    #[error(transparent)]
    Commit(#[from] gr_config_loader::edit::CommitError),
}

/// Edits `file`, a file of the configuration at `config_path`, or the configuration file
/// itself if none is named: `change` makes the file's new text of the edit it is given, or
/// none if there is nothing to change, with what it has to say of the change, which is
/// handed back.
///
/// The file is locked from before it is read until the new text is in place, and nothing is
/// written unless the configuration is one to go by, as [`crate::check`] has it, both as it
/// is and with the change made.
pub fn edit<Outcome, Change>(
    config_path: &std::path::Path,
    file: Option<&std::path::Path>,
    change: impl FnOnce(&gr_config_loader::edit::Editing) -> Result<(Option<String>, Outcome), Change>,
) -> Result<Outcome, Error<Change>> {
    let editing = gr_config_loader::edit::Editing::open(config_path, file)?;
    crate::check(editing.before().clone()).map_err(|error| Error::NotToGoBy {
        path: config_path.to_owned(),
        error,
    })?;
    let (text, outcome) = change(&editing).map_err(Error::Change)?;
    let Some(text) = text else {
        return Ok(outcome);
    };
    let after = editing.propose(&text).map_err(Error::Invalid)?;
    crate::check(after).map_err(Error::Refused)?;
    editing.commit(&text)?;
    Ok(outcome)
}
