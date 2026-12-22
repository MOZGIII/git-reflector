//! The commands clients may run: the git services, and nothing else.

use mitsein::prelude::*;

/// A git service a client may run over SSH, named as the program git runs on the server side.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    strum::EnumString,
    strum::Display,
    strum::AsRefStr,
    strum::IntoStaticStr,
)]
pub enum GitService {
    /// `git-upload-pack`: fetch and clone.
    #[strum(serialize = "git-upload-pack")]
    UploadPack,

    /// `git-upload-archive`: `git archive --remote`.
    #[strum(serialize = "git-upload-archive")]
    UploadArchive,

    /// `git-receive-pack`: push.
    #[strum(serialize = "git-receive-pack")]
    ReceivePack,
}

/// A command a client asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The service the command names.
    pub service: GitService,

    /// The repository path, unquoted.
    pub path: gr_policy::RequestPath,
}

/// A `GIT_PROTOCOL` value a client may pass on: from 1 to 64 characters, of letters, digits and
/// `=:.,_-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitProtocol(String1);

/// A string that isn't a `GIT_PROTOCOL` value a client may pass on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid GIT_PROTOCOL value {0:?}")]
pub struct ParseGitProtocolError(pub String);

impl std::str::FromStr for GitProtocol {
    type Err = ParseGitProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let valid = s.len() <= Self::MAX_LEN
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "=:.,_-".contains(c));
        match String1::try_from(s) {
            Ok(value) if valid => Ok(Self(value)),
            _ => Err(ParseGitProtocolError(s.to_owned())),
        }
    }
}

impl GitProtocol {
    /// The longest value allowed.
    const MAX_LEN: usize = 64;

    /// The value as the client sent it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a command isn't allowed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The command isn't one of the git services with a path.
    #[error("only git fetch, clone, archive and push are allowed")]
    NotGit,

    /// The path has characters no repository path has, such as quotes or spaces.
    #[error("invalid repository path")]
    Path {
        /// The service the command names.
        service: GitService,
    },

    /// The path is none a repository can be asked for by.
    #[error("{error}")]
    RequestPath {
        /// The service the command names.
        service: GitService,

        /// What is wrong with the path.
        error: gr_policy::request_path::ParseError,
    },
}

impl ParseError {
    /// The service the command names, if it got as far as naming one.
    pub fn service(&self) -> Option<GitService> {
        match self {
            Self::NotGit => None,
            Self::Path { service } | Self::RequestPath { service, .. } => Some(*service),
        }
    }
}

impl std::str::FromStr for Command {
    type Err = ParseError;

    /// Parses `git-upload-pack '/path'` and the like, also as `git upload-pack path`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (program, arg) = s.split_once(' ').ok_or(ParseError::NotGit)?;
        let (program, arg) = if program == "git" {
            let (sub, arg) = arg.trim_start().split_once(' ').ok_or(ParseError::NotGit)?;
            (format!("git-{sub}"), arg)
        } else {
            (program.to_owned(), arg)
        };
        let service: GitService = program.parse().map_err(|_| ParseError::NotGit)?;
        let arg = arg.trim();
        let path = arg
            .strip_prefix('\'')
            .and_then(|a| a.strip_suffix('\''))
            .unwrap_or(arg);
        if path.contains(|c: char| c.is_control() || matches!(c, '\'' | '"' | '\\' | ' ')) {
            return Err(ParseError::Path { service });
        }
        match path.parse() {
            Ok(path) => Ok(Self { service, path }),
            Err(error) => Err(ParseError::RequestPath { service, error }),
        }
    }
}

#[cfg(test)]
mod tests {
    /// Parses `s` as a command.
    fn parse(s: &str) -> Result<super::Command, super::ParseError> {
        s.parse()
    }

    #[test]
    fn git_services() {
        assert_eq!(
            parse("git-upload-pack '/github/a/b.git'"),
            Ok(super::Command {
                service: super::GitService::UploadPack,
                path: "/github/a/b.git".parse().unwrap(),
            })
        );
        let push = parse("git receive-pack 'x/y'").unwrap();
        assert_eq!(push.service, super::GitService::ReceivePack);
        assert_eq!(parse("git-upload-pack x/y").unwrap().path.as_str(), "x/y");
        assert_eq!(
            parse("git-upload-archive '/a'").unwrap().service,
            super::GitService::UploadArchive
        );
    }

    #[test]
    fn refusals() {
        assert_eq!(parse("ls /"), Err(super::ParseError::NotGit));
        assert_eq!(super::ParseError::NotGit.service(), None);
        assert_eq!(parse("git-upload-pack"), Err(super::ParseError::NotGit));
        assert_eq!(parse("git-shell -c foo"), Err(super::ParseError::NotGit));
        assert_eq!(
            parse("git-upload-packx 'a'"),
            Err(super::ParseError::NotGit)
        );
        for path in [
            "git-upload-pack 'a'; rm -rf /'",
            "git-upload-pack 'a b'",
            "git-upload-pack 'a\"b'",
            "git-upload-pack 'a\\b'",
            "git-upload-pack 'a\nb'",
        ] {
            let upload_pack = super::GitService::UploadPack;
            assert_eq!(
                parse(path),
                Err(super::ParseError::Path {
                    service: upload_pack
                }),
                "{path}"
            );
        }
        // What is no repository path is refused here too, and never reaches the policy.
        for path in [
            "git-upload-pack ''",
            "git-upload-pack '~/a'",
            "git-upload-pack '/a/../b'",
            "git-upload-pack '//a'",
        ] {
            assert!(
                matches!(
                    parse(path),
                    Err(super::ParseError::RequestPath {
                        service: super::GitService::UploadPack,
                        ..
                    })
                ),
                "{path}"
            );
        }
    }

    #[test]
    fn git_protocol() {
        let parse = |s: &str| s.parse::<super::GitProtocol>();
        assert!(parse("version=2").is_ok());
        assert!(parse("version=2:object-format=sha256").is_ok());
        assert!(parse("a b").is_err());
        assert!(parse("").is_err());
        assert!(parse(&"x".repeat(65)).is_err());
    }
}
