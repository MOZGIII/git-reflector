//! Request paths: the repository paths clients ask for.

/// A repository path as a client asks for it.
///
/// It may start with `/`, and may end with `/` or `.git`, as git remotes spell them. One that
/// starts with `~/` is none: the reflector's paths have no home directory, so it can only be a
/// home-relative upstream URL that an `insteadOf` rule caught, and taking it as the same path
/// from the root would name another repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestPath {
    /// The path as it was asked for.
    spelling: String,

    /// The path, less the slashes around it and the `.git` suffix.
    path: gr_repo_url::url::Path,

    /// Whether it ended with `.git`.
    git_suffix: bool,
}

impl RequestPath {
    /// The path as it was asked for.
    pub fn as_str(&self) -> &str {
        &self.spelling
    }

    /// The path, less the slashes around it and the `.git` suffix.
    pub(crate) fn path(&self) -> &gr_repo_url::url::Path {
        &self.path
    }

    /// Whether it ended with `.git`.
    pub(crate) fn git_suffix(&self) -> bool {
        self.git_suffix
    }
}

/// A string that is no request path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid repository path {path:?}: {source}")]
pub struct ParseError {
    /// The string as it was given, which is what the message quotes.
    pub path: String,

    /// What is wrong with it.
    pub source: gr_repo_url::url::ParsePathError,
}

impl std::str::FromStr for RequestPath {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.strip_prefix('/').unwrap_or(s);
        match gr_repo_url::url::Path::parse_with_git_suffix(trimmed) {
            Ok((path, git_suffix)) => Ok(Self {
                spelling: s.to_owned(),
                path,
                git_suffix,
            }),
            Err(source) => Err(ParseError {
                path: s.to_owned(),
                source,
            }),
        }
    }
}

/// The request path that `path` spells, read as any other is: a path that ends with `.git`
/// asks for the repository of the name before it.
impl TryFrom<&gr_repo_url::url::Path> for RequestPath {
    type Error = ParseError;

    fn try_from(path: &gr_repo_url::url::Path) -> Result<Self, Self::Error> {
        path.as_str().parse()
    }
}

impl std::fmt::Display for RequestPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.spelling)
    }
}
