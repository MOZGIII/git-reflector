//! Properties of the command parser, over generated inputs.

proptest::proptest! {
    #[test]
    fn an_accepted_command_names_a_plain_path(text in "\\PC{0,80}") {
        if let Ok(command) = text.parse::<gr_ssh_server::Command>() {
            let path = command.path.as_str();
            proptest::prop_assert!(!path.is_empty());
            proptest::prop_assert!(
                !path.contains(|c: char| c.is_control() || matches!(c, '\'' | '"' | '\\' | ' ')),
                "{path:?}"
            );
        }
    }

    #[test]
    fn git_commands_with_odd_paths_are_safe(
        service in proptest::sample::select(vec!["git-upload-pack", "git receive-pack", "git-upload-archive"]),
        path in "[a-z/.~ '\"\\\\;$`-]{0,20}",
        quoted in proptest::prelude::any::<bool>(),
    ) {
        let text = if quoted { format!("{service} '{path}'") } else { format!("{service} {path}") };
        if let Ok(command) = text.parse::<gr_ssh_server::Command>() {
            proptest::prop_assert!(!command.path.as_str().contains(['\'', ' ', '"', '\\']));
        }
    }
}
