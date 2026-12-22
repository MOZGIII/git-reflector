//! Properties of ref names and rewrites, over generated inputs.

proptest::proptest! {
    #[test]
    fn accepted_ref_names_keep_their_promises(name in "(refs/)?[a-z./@{}~^:?*\\[\\\\ -]{0,20}") {
        if let Ok(parsed) = name.parse::<gr_policy::RefName>() {
            let name = parsed.as_str();
            proptest::prop_assert!(name.starts_with("refs/"));
            proptest::prop_assert!(!name.ends_with('/'));
            for forbidden in ["..", "//", "@{", " ", "~", "^", ":", "?", "*", "[", "\\"] {
                proptest::prop_assert!(!name.contains(forbidden), "{name:?} has {forbidden:?}");
            }
        }
    }

    #[test]
    fn a_prefix_rewrite_maps_every_path_under_it(
        segments in proptest::collection::vec("[a-zA-Z0-9_][a-zA-Z0-9_-]{0,6}", 1..4),
        leading_slash in proptest::prelude::any::<bool>(),
    ) {
        let policy = gr_policy::Policy::<()> {
            identities: std::collections::HashMap::new(),
            upstream_paths: vec![gr_policy::UpstreamPaths {
                url: "ssh://git@h.example/**".parse().unwrap(),
                options: gr_repo_url::pattern::MatchOptions::default(),
            }],
            rewrites: vec![gr_policy::Rewrite::Prefix {
                path: Some("up".parse().unwrap()),
                url: "ssh://git@h.example/srv/*".parse().unwrap(),
            }],
            access: Vec::new(),
        };
        let rest = segments.join("/");
        let request = format!("{}up/{rest}", if leading_slash { "/" } else { "" });
        let url = policy.resolve(&request.parse().unwrap()).unwrap();
        proptest::prop_assert_eq!(url.to_string(), format!("git@h.example:/srv/{rest}"));
        // A path that leaves the prefix never resolves.
        let escaping = format!("up/{rest}/../x");
        let home = format!("~/up/{rest}");
        proptest::prop_assert!(escaping.parse::<gr_policy::RequestPath>().is_err());
        proptest::prop_assert!(home.parse::<gr_policy::RequestPath>().is_err());
    }
}
