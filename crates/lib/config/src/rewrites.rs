//! The rewrites of a configuration, from request paths to upstream URLs.

/// A rewrite as it is written.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    /// A request path, or a path prefix ending in `/*`, or `*` alone for every path.
    path: String,

    /// A repository URL, or for a wildcard path a URL whose path is `*` or ends in `/*`.
    url: String,
}

/// What is wrong with a rewrite.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request path is invalid.
    #[error("path: {0}")]
    Path(gr_repo_url::url::ParsePathError),

    /// The path is a wildcard, and the URL isn't.
    #[error("path ends in `*`, so url must too, as in `git@github.com:*`")]
    UrlNotWildcard,

    /// The URL is a wildcard, and the path isn't.
    #[error("url ends in `*`, so path must too, as in `/github/*`")]
    PathNotWildcard,

    /// The URL is invalid.
    #[error("url: {0}")]
    Url(gr_repo_url::url::ParseError),

    /// The address part of the URL prefix is invalid.
    #[error("url: {0}")]
    PrefixAddress(gr_repo_url::address::ParseError),

    /// The path part of the URL prefix is invalid.
    #[error("url: {0}")]
    PrefixPath(gr_repo_url::url::ParsePathError),
}

/// A rewrite as it is read.
#[derive(serde::Deserialize)]
#[serde(try_from = "Keys")]
struct Read(gr_policy::Rewrite);

impl TryFrom<Keys> for Read {
    type Error = Error;

    fn try_from(keys: Keys) -> Result<Self, Self::Error> {
        rewrite(&keys).map(Self)
    }
}

/// Reads `rewrites`: the rewrites, in order.
pub fn read<'de, Deserializer: serde::Deserializer<'de>>(
    deserializer: Deserializer,
) -> Result<Vec<gr_policy::Rewrite>, Deserializer::Error> {
    let read = <Vec<Read> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(read.into_iter().map(|read| read.0).collect())
}

/// The rewrite an entry says.
fn rewrite(raw: &Keys) -> Result<gr_policy::Rewrite, Error> {
    let path = raw.path.strip_prefix('/').unwrap_or(&raw.path);
    let wildcard = if path == "*" {
        Some(None)
    } else {
        path.strip_suffix("/*")
            .map(|prefix| prefix.parse().map(Some).map_err(Error::Path))
            .transpose()?
    };
    match wildcard {
        Some(path) => {
            let url = raw.url.parse().map_err(|error| match error {
                gr_repo_url::prefix::ParseError::NoWildcard => Error::UrlNotWildcard,
                gr_repo_url::prefix::ParseError::Address(error) => Error::PrefixAddress(error),
                gr_repo_url::prefix::ParseError::Path(error) => Error::PrefixPath(error),
            })?;
            Ok(gr_policy::Rewrite::Prefix { path, url })
        }
        None => {
            if raw.url.ends_with('*') {
                return Err(Error::PathNotWildcard);
            }
            let (path, _) =
                gr_repo_url::url::Path::parse_with_git_suffix(path).map_err(Error::Path)?;
            let url = raw.url.parse().map_err(Error::Url)?;
            Ok(gr_policy::Rewrite::Exact { path, url })
        }
    }
}
