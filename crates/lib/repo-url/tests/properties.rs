//! Properties of globs, URLs and patterns, over generated inputs.

/// A glob matcher that is slow but plainly right: `*` tries every split, `?` takes one
/// character.
fn reference(pattern: &[char], text: &[char]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some(('*', rest)) => (0..=text.len()).any(|at| reference(rest, &text[at..])),
        Some(('?', rest)) => !text.is_empty() && reference(rest, &text[1..]),
        Some((c, rest)) => text.first() == Some(c) && reference(rest, &text[1..]),
    }
}

/// A URL in the spelling git remotes use: scp-like on the default port, `ssh://` on another.
fn spell(user: &str, host: &str, port: u16, absolute: bool, segments: &[String]) -> String {
    let path = segments.join("/");
    if port == 22 {
        let root = if absolute { "/" } else { "" };
        format!("{user}@{host}:{root}{path}")
    } else {
        let root = if absolute { "" } else { "~/" };
        format!("ssh://{user}@{host}:{port}/{root}{path}")
    }
}

proptest::proptest! {
    #[test]
    fn globs_agree_with_the_reference(pattern in "[ab*?/]{0,8}", text in "[ab/]{0,10}") {
        let p: Vec<char> = pattern.chars().collect();
        let t: Vec<char> = text.chars().collect();
        proptest::prop_assert_eq!(
            gr_repo_url::glob::matches(&pattern, &text, gr_repo_url::glob::Case::Sensitive),
            reference(&p, &t)
        );
    }

    #[test]
    fn insensitive_globs_fold_ascii_case(pattern in "[aAbB*?]{0,8}", text in "[aAbB]{0,10}") {
        proptest::prop_assert_eq!(
            gr_repo_url::glob::matches(&pattern, &text, gr_repo_url::glob::Case::Insensitive),
            gr_repo_url::glob::matches(
                &pattern.to_ascii_lowercase(),
                &text.to_ascii_lowercase(),
                gr_repo_url::glob::Case::Sensitive,
            )
        );
    }

    #[test]
    fn urls_survive_printing(
        user in "[a-z][a-z0-9_]{0,5}",
        host in "[a-z][a-z0-9-]{0,6}(\\.[a-z]{2,4}){0,2}",
        port in 1u16..,
        absolute in proptest::prelude::any::<bool>(),
        segments in proptest::collection::vec("[a-zA-Z0-9_][a-zA-Z0-9._-]{0,6}", 1..4),
    ) {
        let url: gr_repo_url::Url = spell(&user, &host, port, absolute, &segments).parse().unwrap();
        let again: gr_repo_url::Url = url.to_string().parse().unwrap();
        proptest::prop_assert_eq!(&again.address, &url.address);
        proptest::prop_assert_eq!(&again.path, &url.path);
    }

    #[test]
    fn a_url_matches_the_pattern_written_from_it(
        user in "[a-z][a-z0-9_]{0,5}",
        host in "[a-z][a-z0-9-]{0,6}",
        port in 1u16..,
        absolute in proptest::prelude::any::<bool>(),
        segments in proptest::collection::vec("[a-zA-Z0-9_][a-zA-Z0-9_-]{0,6}", 1..4),
    ) {
        let url: gr_repo_url::Url = spell(&user, &host, port, absolute, &segments).parse().unwrap();
        let pattern: gr_repo_url::Pattern = url.to_string().parse().unwrap();
        proptest::prop_assert!(pattern.matches(&url, gr_repo_url::pattern::MatchOptions::default()));
    }
}
