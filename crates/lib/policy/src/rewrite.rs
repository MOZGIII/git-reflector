//! Rewrites: how the paths clients ask for map to upstream repositories.

/// A mapping from request paths to upstream repositories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rewrite {
    /// One request path names one repository.
    Exact {
        /// The request path.
        path: gr_repo_url::url::Path,

        /// The repository it names.
        url: gr_repo_url::Url,
    },

    /// A request path that starts with `path` and goes on names the repository at the rest of
    /// it under `url`.
    Prefix {
        /// The segments the request path starts with; none to take every request path.
        path: Option<gr_repo_url::url::Path>,

        /// Where the rest of the request path goes.
        url: gr_repo_url::Prefix,
    },
}

/// Why a request path names no repository.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// The request path is malformed.
    #[error("invalid repository path {path:?}: {source}")]
    Path {
        /// The request path.
        path: String,

        /// What is wrong with it.
        source: gr_repo_url::url::ParsePathError,
    },

    /// No rewrite takes the request path.
    #[error("{0:?} is not a known repository path")]
    NoRewrite(String),

    /// The path leads to a repository on an upstream of no known kind.
    #[error("the configuration doesn't say what kind of upstream {0} is on")]
    UnknownUpstream(gr_repo_url::Url),
}

/// Maps `request` through the first of `rewrites` that takes it.
///
/// A request path may start with `/`, and may end with `/` or `.git`, as git remotes spell them.
/// One that starts with `~/` is refused: the reflector's paths have no home directory, so it
/// can only be a home-relative upstream URL that an `insteadOf` rule caught, and taking it as
/// the same path from the root would name another repository.
pub(crate) fn resolve(
    rewrites: &[Rewrite],
    request: &str,
) -> Result<gr_repo_url::Url, ResolveError> {
    let trimmed = request.strip_prefix('/').unwrap_or(request);
    let (path, git_suffix) =
        gr_repo_url::url::Path::parse_with_git_suffix(trimmed).map_err(|source| {
            ResolveError::Path {
                path: request.to_owned(),
                source,
            }
        })?;
    let segments: Vec<&str> = path.segments().collect();
    rewrites
        .iter()
        .find_map(|rewrite| match rewrite {
            Rewrite::Exact {
                path: rewrite_path,
                url,
            } => (*rewrite_path == path).then(|| url.clone()),
            Rewrite::Prefix {
                path: rewrite_path,
                url,
            } => {
                let prefix: Vec<&str> = rewrite_path
                    .as_ref()
                    .map(|p| p.segments().collect())
                    .unwrap_or_default();
                let rest = segments.strip_prefix(prefix.as_slice())?;
                // `rest` is a run of segments `path` already checked, so it parses whenever it
                // isn't empty.
                let rest: gr_repo_url::url::Path = rest.join("/").parse().ok()?;
                Some(url.join(&rest, git_suffix))
            }
        })
        .ok_or_else(|| ResolveError::NoRewrite(request.to_owned()))
}

#[cfg(test)]
mod tests {
    /// The rewrites the tests resolve through.
    fn rewrites() -> Vec<crate::Rewrite> {
        vec![
            crate::Rewrite::Prefix {
                path: Some("github".parse().unwrap()),
                url: "git@github.com:*".parse().unwrap(),
            },
            crate::Rewrite::Prefix {
                path: Some("lab".parse().unwrap()),
                url: "ssh://git@gitlab.example:2222/*".parse().unwrap(),
            },
            crate::Rewrite::Exact {
                path: "backend".parse().unwrap(),
                url: "git@github.com:myorg/backend.git".parse().unwrap(),
            },
        ]
    }

    /// Resolves `request`, which the test expects to resolve.
    fn resolve(request: &str) -> gr_repo_url::Url {
        super::resolve(&rewrites(), request).unwrap()
    }

    #[test]
    fn prefix_rewrites() {
        let u = resolve("/github/myorg/backend.git");
        assert_eq!(u.to_string(), "git@github.com:myorg/backend");
        assert_eq!(u.upstream_path(), "myorg/backend.git");
        assert_eq!(
            resolve("github/myorg/backend").upstream_path(),
            "myorg/backend"
        );
        assert!(matches!(
            super::resolve(&rewrites(), "~/github/myorg/backend"),
            Err(crate::rewrite::ResolveError::Path { .. })
        ));

        let u = resolve("/lab/team/sub/p.git");
        assert_eq!(u.address.port.get(), 2222);
        assert_eq!(u.upstream_path(), "/team/sub/p.git");
    }

    #[test]
    fn exact_rewrites() {
        // The rewrite's own spelling goes upstream, whatever the client wrote.
        assert_eq!(resolve("/backend").upstream_path(), "myorg/backend.git");
        assert_eq!(resolve("/backend.git").upstream_path(), "myorg/backend.git");
    }

    #[test]
    fn catch_all_rewrite() {
        let all = [crate::Rewrite::Prefix {
            path: None,
            url: "git@git.example:/srv/git/*".parse().unwrap(),
        }];
        let u = super::resolve(&all, "/a/b.git").unwrap();
        assert_eq!(u.upstream_path(), "/srv/git/a/b.git");
    }

    #[test]
    fn refusals() {
        for request in [
            "/github",
            "/github/",
            "/github/../etc/passwd",
            "/github/a/-b",
            "/github/a//b",
            "//github/a",
            "/other/a/b",
            "/backend/x",
            "",
        ] {
            assert!(super::resolve(&rewrites(), request).is_err(), "{request}");
        }
    }
}
