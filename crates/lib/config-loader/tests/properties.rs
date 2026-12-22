//! Properties of configuration loading, over generated inputs: no text makes it panic.

proptest::proptest! {
    #[test]
    fn any_text_in_any_format_is_safe(text in "\\PC{0,300}") {
        for name in ["config.toml", "config.yaml", "config.jsonc"] {
            let path = std::path::Path::new("/c").join(name);
            let _ = gr_config_loader::load_text(&path, &text);
        }
    }

    #[test]
    fn configuration_like_text_is_safe(
        lines in proptest::collection::vec(
            proptest::sample::select(vec![
                "[identities]",
                "alice = []",
                "alice = [\"ssh-ed25519 AAAA\"]",
                "[upstream_credentials]",
                "c = [{ agent = \"*\" }]",
                "c = [{ key_file = \"k\", passphrase_env = \"P\" }]",
                "[hosts.\"h:22\"]",
                "[hosts.h]",
                "case = \"insensitive\"",
                "git_suffix = \"ignored\"",
                "[[rewrites]]",
                "path = \"/a/*\"",
                "url = \"git@h:*\"",
                "[[repositories]]",
                "identities = [\"alice\"]",
                "url = \"git@h:x/*\"",
                "fetch = false",
                "upstream_credential = \"c\"",
                "push = [\"refs/heads/*\", { refs = [\"refs/tags/*\"], delete = false }]",
                "[limits]",
                "connections = 0",
                "upstream_timeout_seconds = 99999999",
            ]),
            0..24,
        ),
    ) {
        let text = lines.join("\n");
        let _ = gr_config_loader::load_text(std::path::Path::new("/c/config.toml"), &text);
    }
}
