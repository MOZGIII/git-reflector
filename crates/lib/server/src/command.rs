//! The commands clients may run: the git services, and nothing else.

/// A git service a client may run over SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitService {
    /// `git-upload-pack`: fetch and clone.
    UploadPack,

    /// `git-upload-archive`: `git archive --remote`.
    UploadArchive,

    /// `git-receive-pack`: push.
    ReceivePack,
}

impl GitService {
    /// Every service, for lookups by name.
    const ALL: [Self; 3] = [Self::UploadPack, Self::UploadArchive, Self::ReceivePack];

    /// The program name git runs on the server side.
    pub fn program(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::UploadArchive => "git-upload-archive",
            Self::ReceivePack => "git-receive-pack",
        }
    }

    /// Whether the service changes the repository.
    pub fn writes(self) -> bool {
        self == Self::ReceivePack
    }
}

/// A command a client asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The git service.
    pub service: GitService,

    /// The repository path, unquoted.
    pub path: String,
}

/// Why a command isn't allowed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// The command isn't one of the git services with a path.
    #[error("only git fetch, clone, archive and push are allowed")]
    NotGit,

    /// The path has characters no repository path has, such as quotes or spaces.
    #[error("invalid repository path")]
    Path,
}

impl std::str::FromStr for Command {
    type Err = CommandError;

    /// Parses `git-upload-pack '/path'` and the like, also as `git upload-pack path`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (program, arg) = s.split_once(' ').ok_or(CommandError::NotGit)?;
        let (program, arg) = if program == "git" {
            let (sub, arg) = arg
                .trim_start()
                .split_once(' ')
                .ok_or(CommandError::NotGit)?;
            (format!("git-{sub}"), arg)
        } else {
            (program.to_owned(), arg)
        };
        let service = GitService::ALL
            .into_iter()
            .find(|service| service.program() == program)
            .ok_or(CommandError::NotGit)?;
        let arg = arg.trim();
        let path = arg
            .strip_prefix('\'')
            .and_then(|a| a.strip_suffix('\''))
            .unwrap_or(arg);
        if path.is_empty()
            || path.contains(|c: char| c.is_control() || matches!(c, '\'' | '"' | '\\' | ' '))
        {
            return Err(CommandError::Path);
        }
        Ok(Self {
            service,
            path: path.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s` as a command.
    fn parse(s: &str) -> Result<super::Command, super::CommandError> {
        s.parse()
    }

    #[test]
    fn git_services() {
        assert_eq!(
            parse("git-upload-pack '/github/a/b.git'"),
            Ok(super::Command {
                service: super::GitService::UploadPack,
                path: "/github/a/b.git".to_owned(),
            })
        );
        let push = parse("git receive-pack 'x/y'").unwrap();
        assert_eq!(push.service, super::GitService::ReceivePack);
        assert!(push.service.writes());
        assert_eq!(parse("git-upload-pack x/y").unwrap().path, "x/y");
        assert_eq!(
            parse("git-upload-archive '/a'").unwrap().service,
            super::GitService::UploadArchive
        );
    }

    #[test]
    fn refusals() {
        assert_eq!(parse("ls /"), Err(super::CommandError::NotGit));
        assert_eq!(parse("git-upload-pack"), Err(super::CommandError::NotGit));
        assert_eq!(parse("git-shell -c foo"), Err(super::CommandError::NotGit));
        assert_eq!(
            parse("git-upload-packx 'a'"),
            Err(super::CommandError::NotGit)
        );
        for path in [
            "git-upload-pack 'a'; rm -rf /'",
            "git-upload-pack 'a b'",
            "git-upload-pack 'a\"b'",
            "git-upload-pack 'a\\b'",
            "git-upload-pack 'a\nb'",
            "git-upload-pack ''",
        ] {
            assert_eq!(parse(path), Err(super::CommandError::Path), "{path}");
        }
    }
}
