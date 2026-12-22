//! Git configuration for clients: `insteadOf` rules that undo the reflector's rewrites, so that
//! upstream URLs on a client go to the reflector.

use mitsein::prelude::*;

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
        let key = shell_quoted(&format!("url.{}.insteadOf", self.reflector));
        let upstream = shell_quoted(&self.upstream);
        format!("git config --global --fixed-value --replace-all {key} {upstream} {upstream}")
    }
}

/// `text` as one word of a POSIX shell command, in single quotes.
fn shell_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Why a rewrite got no `insteadOf` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeftOutRewrite {
    /// A prefix rewrite that an earlier rewrite shadows: the reflector wouldn't send what the
    /// rule catches back to this upstream.
    Shadowed {
        /// The rewrite's upstream.
        url: gr_repo_url::Prefix,

        /// The reflector URL the rule would send the upstream's repositories to.
        reflector: String,
    },

    /// An exact rewrite whose rule would also catch repositories whose names start the same,
    /// which another rewrite sends elsewhere.
    CatchesOthers {
        /// The rewrite's upstream.
        url: gr_repo_url::Url,

        /// The reflector URL of the repository, to use as the remote in place of a rule.
        remote: String,
    },
}

impl std::fmt::Display for LeftOutRewrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shadowed { url, reflector } => write!(
                f,
                "{url} gets no rule: an earlier rewrite takes the paths under {reflector}"
            ),
            Self::CatchesOthers { url, remote } => write!(
                f,
                "{url} gets no rule: it would also send repositories whose names start the same \
                 to another rewrite's upstream; use {remote} as the remote"
            ),
        }
    }
}

/// The `insteadOf` rules for a client, and the rewrites that got none.
#[derive(Debug, Default)]
pub struct InsteadOfRules {
    /// The rules, in the order of the rewrites they come from. No two have the same upstream.
    pub rules: Vec<InsteadOfRule>,

    /// The rewrites that got no rule, each with why.
    pub left_out: Vec<LeftOutRewrite>,
}

/// The rules that send upstream URLs to the reflector at `base`, such as
/// `ssh://git@192.0.2.10:2222/`, by reversing `policy`'s rewrites.
///
/// With `https`, the `https://host/` spellings of upstreams on SSH's default port count too.
/// That assumes the host serves the same paths over HTTPS as over SSH, as the big forges do.
///
/// The rules cover every spelling of each upstream. Where two rewrites have the same upstream,
/// the first one's rule wins.
///
/// A rewrite gets no rule when the reflector wouldn't send what the rule catches back to the same
/// upstream: [`InsteadOfRules::left_out`] names those.
pub fn instead_of_rules<Credential>(
    policy: &gr_policy::Policy<Credential>,
    base: &str,
    https: bool,
) -> InsteadOfRules {
    let mut rules: Vec<InsteadOfRule> = Vec::new();
    let mut left_out = Vec::new();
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
            gr_policy::Rewrite::Prefix { path, url } => {
                let reflector = match path {
                    Some(path) => format!("{base}{path}/"),
                    None => base.to_owned(),
                };
                // A repository under the prefix has to come back through this rewrite.
                let probe: gr_repo_url::url::Path = "probe".parse().expect("a valid segment");
                // How the upstream treats the paths under the prefix, by one of them. A
                // checked configuration says it for every rewrite; one that doesn't gets the
                // spellings of an upstream where a leading slash counts, which are the fewer.
                let options = policy
                    .match_options(&url.join(&probe, false))
                    .unwrap_or_default();
                let request = match path {
                    Some(path) => format!("{path}/{probe}"),
                    None => probe.to_string(),
                };
                let reached = request
                    .parse()
                    .ok()
                    .and_then(|request| policy.resolve(&request).ok());
                if reached != Some(url.join(&probe, false)) {
                    left_out.push(LeftOutRewrite::Shadowed {
                        url: url.clone(),
                        reflector,
                    });
                    continue;
                }
                let rest = url
                    .path
                    .as_ref()
                    .map_or_else(String::new, |path| format!("{path}/"));
                for spelling in spellings(&url.address, options.leading_slash, https) {
                    add(format!("{spelling}{rest}"), reflector.clone());
                }
            }
            gr_policy::Rewrite::Exact { path, url } => {
                let options = policy.match_options(url).unwrap_or_default();
                // git matches rules by prefix, so where a prefix rewrite covers the URL, a rule
                // for the exact one would add nothing.
                let covered = policy.rewrites.iter().any(|other| {
                    matches!(
                        other,
                        gr_policy::Rewrite::Prefix { url: prefix, .. }
                            if prefix.contains(url, options.leading_slash)
                    )
                });
                if covered {
                    continue;
                }
                // git applies the rule to every URL that starts with this one, so the longer
                // names it catches have to reach their own repositories, or nowhere.
                let elsewhere = ["-probe", "/probe"].iter().any(|longer| {
                    format!("{path}{longer}")
                        .parse()
                        .ok()
                        .and_then(|request| policy.resolve(&request).ok())
                        .is_some_and(|reached| reached.to_string() != format!("{url}{longer}"))
                });
                if elsewhere {
                    left_out.push(LeftOutRewrite::CatchesOthers {
                        url: url.clone(),
                        remote: format!("{base}{path}"),
                    });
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
    InsteadOfRules { rules, left_out }
}

/// The ways a git remote can spell `address`, up to where the path starts, and with `https`
/// also `https://host/` if the address is on SSH's default port.
fn spellings(
    address: &gr_repo_url::Address,
    leading_slash: gr_repo_url::pattern::LeadingSlash,
    https: bool,
) -> Vec1<String> {
    let mut spellings = address.spellings(leading_slash);
    if https && address.port == gr_repo_url::address::DEFAULT_PORT {
        spellings.push(format!("https://{}/", address.host));
    }
    spellings
}

#[cfg(test)]
mod tests {
    /// A policy with these rewrites, in which a leading slash counts everywhere but on GitHub.
    fn policy(rewrites: &[(&str, &str)]) -> gr_policy::Policy<()> {
        let rewrites: Vec<gr_policy::Rewrite> = rewrites
            .iter()
            .map(|(path, url)| {
                let path = path.strip_prefix('/').unwrap_or(path);
                if path == "*" {
                    gr_policy::Rewrite::Prefix {
                        path: None,
                        url: url.parse().unwrap(),
                    }
                } else if let Some(path) = path.strip_suffix("/*") {
                    gr_policy::Rewrite::Prefix {
                        path: Some(path.parse().unwrap()),
                        url: url.parse().unwrap(),
                    }
                } else {
                    gr_policy::Rewrite::Exact {
                        path: path.parse().unwrap(),
                        url: url.parse().unwrap(),
                    }
                }
            })
            .collect();
        // GitHub is a forge, and every other upstream a rewrite leads to is a file system.
        let every_path = "git@h.example:**"
            .parse::<gr_repo_url::Pattern>()
            .unwrap()
            .path;
        let file_systems = rewrites.iter().map(|rewrite| {
            let address = match rewrite {
                gr_policy::Rewrite::Exact { url, .. } => url.address.clone(),
                gr_policy::Rewrite::Prefix { url, .. } => url.address.clone(),
            };
            gr_policy::UpstreamPaths {
                url: gr_repo_url::Pattern {
                    address: gr_repo_url::Address {
                        user: gr_repo_url::pattern::User::Named(address.user),
                        host: address.host,
                        port: address.port,
                        root: address.root,
                    },
                    path: every_path.clone(),
                },
                options: gr_repo_url::pattern::MatchOptions {
                    leading_slash: gr_repo_url::pattern::LeadingSlash::Significant,
                    ..Default::default()
                },
            }
        });
        let forge = gr_policy::UpstreamPaths {
            url: "git@github.com:**".parse().unwrap(),
            options: gr_repo_url::pattern::MatchOptions {
                leading_slash: gr_repo_url::pattern::LeadingSlash::Ignored,
                ..Default::default()
            },
        };
        gr_policy::Policy {
            identities: std::collections::HashMap::new(),
            upstream_paths: std::iter::once(forge).chain(file_systems).collect(),
            rewrites,
            access: Vec::new(),
        }
    }

    /// The rules for `rewrites`, as `(upstream, reflector)` pairs.
    fn rules(rewrites: &[(&str, &str)]) -> Vec<(String, String)> {
        rules_with(rewrites, false)
    }

    /// The rules for `rewrites`, with or without `https` spellings.
    fn rules_with(rewrites: &[(&str, &str)], https: bool) -> Vec<(String, String)> {
        super::instead_of_rules(&policy(rewrites), "ssh://git@gw:2222/", https)
            .rules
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
    fn shadowed_prefix_rewrites_get_no_rule() {
        // `/gh/corp/...` resolves through `/gh/*`, to github.com, so a rule sending
        // git.corp.example to it would push to the wrong host.
        let rewrites = [
            ("/gh/*", "git@github.com:*"),
            ("/gh/corp/*", "git@git.corp.example:*"),
        ];
        let rules = super::instead_of_rules(&policy(&rewrites), "ssh://git@gw:2222/", false);
        assert!(
            rules
                .rules
                .iter()
                .all(|rule| !rule.upstream.contains("corp.example"))
        );
        assert!(
            matches!(
                rules.left_out.as_slice(),
                [super::LeftOutRewrite::Shadowed { .. }]
            ),
            "{:?}",
            rules.left_out
        );
    }

    #[test]
    fn exact_rewrites_that_would_catch_other_repositories_get_no_rule() {
        // `.../srv/backend-old` would come to the reflector as `backend-old`, which the
        // catch-all sends to another host.
        let rewrites = [
            ("/backend", "ssh://git@h.example:2201/srv/backend.git"),
            ("*", "git@other.example:*"),
        ];
        let rules = super::instead_of_rules(&policy(&rewrites), "ssh://git@gw:2222/", false);
        assert!(
            rules
                .rules
                .iter()
                .all(|rule| !rule.upstream.contains("h.example:2201"))
        );
        assert!(
            matches!(
                rules.left_out.as_slice(),
                [super::LeftOutRewrite::CatchesOthers { .. }]
            ),
            "{:?}",
            rules.left_out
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
        let quote = super::InsteadOfRule {
            reflector: "ssh://gw/it's/".to_owned(),
            upstream: "up".to_owned(),
        };
        assert_eq!(
            quote.command(),
            "git config --global --fixed-value --replace-all 'url.ssh://gw/it'\\''s/.insteadOf' \
             'up' 'up'"
        );
    }
}
