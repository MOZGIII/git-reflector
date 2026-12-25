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

#[cfg(test)]
mod tests {
    /// An empty directory of its own for a test, with a configuration in it whose one rule
    /// names the identity `dev`, which a file of identities lists.
    fn config_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("gr-config-bringup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = indoc::indoc! {r#"
            identities_from = "team.toml"

            [upstream_credentials]
            me = [{ agent = "*" }]

            [[upstream_paths]]
            url = "git@github.com:**"
            mode = "forge"

            [[repositories]]
            identities = ["dev"]
            url = "git@github.com:org/repo"
            upstream_credential = "me"
        "#};
        std::fs::write(dir.join("config.toml"), config).unwrap();
        std::fs::write(dir.join("team.toml"), "[identities]\ndev = []\nci = []\n").unwrap();
        dir
    }

    /// Takes `identity` out of the file of identities in `dir`.
    fn remove(
        dir: &std::path::Path,
        identity: &str,
    ) -> Result<(), super::Error<gr_config_loader::edit::RemoveIdentityError>> {
        let identity = identity.parse().unwrap();
        let team = dir.join("team.toml");
        super::edit(&dir.join("config.toml"), Some(&team), |editing| {
            gr_config_loader::edit::remove_identity(editing, &identity, None)
                .map(|text| (Some(text), ()))
        })
    }

    #[test]
    fn an_edit_that_leaves_a_rule_naming_what_is_gone_writes_nothing() {
        let dir = config_dir("refused");
        let team = dir.join("team.toml");
        let before = std::fs::read_to_string(&team).unwrap();
        // A rule names `dev`.
        let refused = remove(&dir, "dev");
        assert!(
            matches!(refused, Err(super::Error::Refused(_))),
            "{refused:?}"
        );
        assert_eq!(std::fs::read_to_string(&team).unwrap(), before);
        // None names `ci`, and the file it is in is the one that changes.
        remove(&dir, "ci").unwrap();
        assert_eq!(
            std::fs::read_to_string(&team).unwrap(),
            "[identities]\ndev = []\n"
        );
        // What the change itself refuses is said as it says it.
        let absent = remove(&dir, "ci");
        assert!(matches!(absent, Err(super::Error::Change(_))), "{absent:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_configuration_that_is_not_one_to_go_by_is_not_written_to() {
        let dir = config_dir("not-to-go-by");
        let team = dir.join("team.toml");
        // The rule names `dev`, which is nowhere now.
        std::fs::write(&team, "[identities]\nci = []\n").unwrap();
        let refused = remove(&dir, "ci");
        assert!(
            matches!(refused, Err(super::Error::NotToGoBy { .. })),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&team).unwrap(),
            "[identities]\nci = []\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
