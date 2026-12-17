//! Git configuration for clients: `insteadOf` rules that undo the reflector's rewrites, so that
//! upstream URLs on a client go to the reflector.

/// A git `insteadOf` rule: URLs that start with `upstream` go to `reflector` instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsteadOfRule {
    /// What replaces the matched prefix: a URL of the reflector.
    pub reflector: String,

    /// The prefix of upstream URLs the rule matches.
    pub upstream: String,
}

impl InsteadOfRule {
    /// A shell command that sets the rule in the client's global git configuration. Running it
    /// again changes nothing.
    pub fn command(&self) -> String {
        // Neither side can hold a `'`: URLs parse only from safe characters.
        let Self {
            reflector,
            upstream,
        } = self;
        format!(
            "git config --global --fixed-value --replace-all 'url.{reflector}.insteadOf' \
             '{upstream}' '{upstream}'"
        )
    }
}

/// The rules that send upstream URLs to the reflector at `base`, such as
/// `ssh://git@192.0.2.10:2222/`, by reversing `policy`'s rewrites.
///
/// With `https`, the `https://host/` spellings of upstreams on SSH's default port count too.
/// That assumes the host serves the same paths over HTTPS as over SSH, as the big forges do.
///
/// A prefix rewrite gets a rule for every spelling of its upstream prefix. An exact rewrite gets
/// rules for its URL with and without `.git`, unless a prefix rewrite already covers the URL:
/// git matches rules by prefix, so the exact one would also catch repositories whose names
/// merely start the same. Where two rewrites have the same upstream, the first one's rule wins,
/// as it does in the reflector.
pub fn instead_of<C>(
    policy: &git_reflector_policy::Policy<C>,
    base: &str,
    https: bool,
) -> Vec<InsteadOfRule> {
    let mut rules: Vec<InsteadOfRule> = Vec::new();
    let mut add = |upstream: String, reflector: String| {
        if !rules.iter().any(|rule| rule.upstream == upstream) {
            rules.push(InsteadOfRule {
                reflector,
                upstream,
            });
        }
    };
    for rewrite in &policy.rewrites {
        match rewrite {
            git_reflector_policy::Rewrite::Prefix { path, url } => {
                let options = policy.match_options(&url.address);
                let reflector = match path {
                    Some(path) => format!("{base}{path}/"),
                    None => base.to_owned(),
                };
                let rest = url
                    .path
                    .as_ref()
                    .map_or_else(String::new, |path| format!("{path}/"));
                for spelling in spellings(&url.address, options.leading_slash, https) {
                    add(format!("{spelling}{rest}"), reflector.clone());
                }
            }
            git_reflector_policy::Rewrite::Exact { path, url } => {
                let options = policy.match_options(&url.address);
                let covered = policy.rewrites.iter().any(|other| {
                    matches!(
                        other,
                        git_reflector_policy::Rewrite::Prefix { url: prefix, .. }
                            if prefix.contains(url, options.leading_slash)
                    )
                });
                if covered {
                    continue;
                }
                let reflector = format!("{base}{path}");
                for spelling in spellings(&url.address, options.leading_slash, https) {
                    add(format!("{spelling}{}.git", url.path), reflector.clone());
                    add(format!("{spelling}{}", url.path), reflector.clone());
                }
            }
        }
    }
    rules
}

/// The ways a git remote can spell `address`, up to where the path starts, and with `https`
/// also `https://host/` if the address is on SSH's default port.
fn spellings(
    address: &git_reflector_repo::Address,
    leading_slash: git_reflector_repo::LeadingSlash,
    https: bool,
) -> Vec<String> {
    let mut spellings = address.spellings(leading_slash);
    if https && address.port == git_reflector_repo::DEFAULT_PORT {
        spellings.push(format!("https://{}/", address.host));
    }
    spellings
}

#[cfg(test)]
mod tests {
    /// A policy with these rewrites, and GitHub's root-insensitive host options.
    fn policy(rewrites: &[(&str, &str)]) -> git_reflector_policy::Policy<()> {
        git_reflector_policy::Policy {
            identities: std::collections::HashMap::new(),
            hosts: [(
                "github.com".parse().unwrap(),
                git_reflector_repo::MatchOptions {
                    case: git_reflector_repo::glob::Case::Insensitive,
                    leading_slash: git_reflector_repo::LeadingSlash::Ignored,
                },
            )]
            .into(),
            rewrites: rewrites
                .iter()
                .map(|(path, url)| {
                    let path = path.strip_prefix('/').unwrap_or(path);
                    if path == "*" {
                        git_reflector_policy::Rewrite::Prefix {
                            path: None,
                            url: url.parse().unwrap(),
                        }
                    } else if let Some(path) = path.strip_suffix("/*") {
                        git_reflector_policy::Rewrite::Prefix {
                            path: Some(path.parse().unwrap()),
                            url: url.parse().unwrap(),
                        }
                    } else {
                        git_reflector_policy::Rewrite::Exact {
                            path: path.parse().unwrap(),
                            url: url.parse().unwrap(),
                        }
                    }
                })
                .collect(),
            access: Vec::new(),
        }
    }

    /// The rules for `rewrites`, as `(upstream, reflector)` pairs.
    fn rules(rewrites: &[(&str, &str)]) -> Vec<(String, String)> {
        rules_with(rewrites, false)
    }

    /// The rules for `rewrites`, with or without `https` spellings.
    fn rules_with(rewrites: &[(&str, &str)], https: bool) -> Vec<(String, String)> {
        super::instead_of(&policy(rewrites), "ssh://git@gw:2222/", https)
            .into_iter()
            .map(|rule| (rule.upstream, rule.reflector))
            .collect()
    }

    /// Pairs from string slices.
    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn prefix_rewrites_cover_every_spelling() {
        assert_eq!(
            rules(&[("/github/*", "git@github.com:*")]),
            pairs(&[
                ("git@github.com:", "ssh://git@gw:2222/github/"),
                ("ssh://git@github.com/~/", "ssh://git@gw:2222/github/"),
                ("git@github.com:/", "ssh://git@gw:2222/github/"),
                ("ssh://git@github.com/", "ssh://git@gw:2222/github/"),
            ])
        );
        // On a plain host the root matters, so only spellings of the same root count.
        assert_eq!(
            rules(&[("/up/*", "ssh://up@h.example:2201/srv/git/*")]),
            pairs(&[("ssh://up@h.example:2201/srv/git/", "ssh://git@gw:2222/up/")])
        );
        assert_eq!(
            rules(&[("*", "git@h.example:/srv/*")]),
            pairs(&[
                ("git@h.example:/srv/", "ssh://git@gw:2222/"),
                ("ssh://git@h.example/srv/", "ssh://git@gw:2222/"),
            ])
        );
    }

    #[test]
    fn https_spellings_on_request() {
        let with = rules_with(&[("/github/*", "git@github.com:*")], true);
        assert_eq!(with.len(), 5);
        assert_eq!(
            with.last(),
            Some(&(
                "https://github.com/".to_owned(),
                "ssh://git@gw:2222/github/".to_owned()
            ))
        );
        assert!(
            rules_with(&[("/team/*", "git@h.example:team/*")], true).contains(&(
                "https://h.example/team/".to_owned(),
                "ssh://git@gw:2222/team/".to_owned()
            ))
        );
        assert!(
            rules_with(&[("/b", "git@h.example:x/b.git")], true).contains(&(
                "https://h.example/x/b.git".to_owned(),
                "ssh://git@gw:2222/b".to_owned()
            ))
        );
        // An SSH port of its own says nothing about HTTPS.
        assert!(
            rules_with(&[("/up/*", "ssh://up@h.example:2201/srv/*")], true)
                .iter()
                .all(|(upstream, _)| !upstream.starts_with("https://"))
        );
    }

    #[test]
    fn exact_rewrites() {
        assert_eq!(
            rules(&[("/backend", "ssh://git@h.example:2201/srv/backend.git")]),
            pairs(&[
                (
                    "ssh://git@h.example:2201/srv/backend.git",
                    "ssh://git@gw:2222/backend"
                ),
                (
                    "ssh://git@h.example:2201/srv/backend",
                    "ssh://git@gw:2222/backend"
                ),
            ])
        );
        // Covered by a prefix rewrite, which serves it already, and without capturing
        // `backend-other`.
        assert_eq!(
            rules(&[
                ("/github/*", "git@github.com:*"),
                ("/backend", "ssh://git@github.com/myorg/backend.git"),
            ])
            .len(),
            4
        );
    }

    #[test]
    fn the_first_rewrite_of_an_upstream_wins() {
        assert_eq!(
            rules(&[
                ("/a/*", "ssh://git@h.example:2201/x/*"),
                ("/b/*", "ssh://git@h.example:2201/x/*"),
            ]),
            pairs(&[("ssh://git@h.example:2201/x/", "ssh://git@gw:2222/a/")])
        );
    }

    #[test]
    fn commands() {
        let rule = super::InsteadOfRule {
            reflector: "ssh://git@gw:2222/github/".to_owned(),
            upstream: "git@github.com:".to_owned(),
        };
        assert_eq!(
            rule.command(),
            "git config --global --fixed-value --replace-all \
             'url.ssh://git@gw:2222/github/.insteadOf' 'git@github.com:' 'git@github.com:'"
        );
    }
}
