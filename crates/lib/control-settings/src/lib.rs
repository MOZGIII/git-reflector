//! The settings as the control API shows them: what the configuration file says, in the
//! state's terms. The reflector reads its settings from that file and from nowhere else.

/// The settings that `file`, the configuration file at `config_path` as it is written, has.
pub fn view(
    config_path: &std::path::Path,
    file: &gr_config::file::Config,
) -> gr_control_state::Settings {
    let rule = |rule: &gr_config::file::Repository| gr_control_state::RepositoryRule {
        identities: rule.identities.clone(),
        url: rule.url.clone(),
        allow: match rule.allow {
            gr_config::file::Permission::Ro => gr_control_state::Permission::Ro,
            gr_config::file::Permission::Rw => gr_control_state::Permission::Rw,
        },
        upstream_credential: rule.upstream_credential.clone(),
        push_refs: rule.push_refs.clone(),
        allow_delete: rule.allow_delete,
        confirm: rule.confirm,
    };
    let rewrite = |rewrite: &gr_config::file::Rewrite| gr_control_state::Rewrite {
        path: rewrite.path.clone(),
        url: rewrite.url.clone(),
    };
    let hosts = file.hosts.iter();
    let lists = file.upstream_credentials.iter();
    gr_control_state::Settings {
        config_file: config_path.display().to_string(),
        identities: file.identities.clone(),
        repositories: file.repositories.iter().map(rule).collect(),
        rewrites: file.rewrites.iter().map(rewrite).collect(),
        hosts: hosts
            .map(|(name, host)| (name.clone(), shown_host(host)))
            .collect(),
        upstream_credentials: lists
            .map(|(name, list)| (name.clone(), list.iter().map(shown_credential).collect()))
            .collect(),
    }
}

/// `host`, a configuration file's entry, as the state shows one.
fn shown_host(host: &gr_config::file::Host) -> gr_control_state::Host {
    gr_control_state::Host {
        case: host.case.map(|case| match case {
            gr_config::file::Case::Sensitive => gr_control_state::Case::Sensitive,
            gr_config::file::Case::Insensitive => gr_control_state::Case::Insensitive,
        }),
        leading_slash: host.leading_slash.map(|leading_slash| match leading_slash {
            gr_config::file::LeadingSlash::Significant => {
                gr_control_state::Significance::Significant
            }
            gr_config::file::LeadingSlash::Ignored => gr_control_state::Significance::Ignored,
        }),
        git_suffix: host.git_suffix.map(|git_suffix| match git_suffix {
            gr_config::file::GitSuffix::Significant => gr_control_state::Significance::Significant,
            gr_config::file::GitSuffix::Ignored => gr_control_state::Significance::Ignored,
        }),
        keys: host.keys.clone(),
    }
}

/// `credential`, a configuration file's entry, as the state shows one.
fn shown_credential(credential: &gr_config::file::Credential) -> gr_control_state::Credential {
    gr_control_state::Credential {
        agent: credential.agent.clone(),
        key_file: credential.key_file.clone(),
        passphrase_env: credential.passphrase_env.clone(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_view_is_what_the_file_says() {
        let file: gr_config::file::Config = toml::from_str(
            r#"
            [identities]
            alice = ["ssh-ed25519 AAAA alice"]

            [upstream_credentials]
            me = [{ agent = "*" }, { key_file = "k", passphrase_env = "P" }]

            [hosts."git.example"]
            case = "insensitive"
            git_suffix = "ignored"

            [[rewrites]]
            path = "/gh/*"
            url = "git@github.com:*"

            [[repositories]]
            identities = ["alice"]
            url = "git@github.com:org/*"
            allow = "rw"
            upstream_credential = "me"
            push_refs = ["refs/heads/*"]
            confirm = true
            "#,
        )
        .unwrap();
        let settings = super::view(std::path::Path::new("/etc/gr/config.toml"), &file);
        assert_eq!(settings.config_file, "/etc/gr/config.toml");
        assert_eq!(settings.identities["alice"], ["ssh-ed25519 AAAA alice"]);
        let rule = &settings.repositories[0];
        assert_eq!(rule.allow, gr_control_state::Permission::Rw);
        assert_eq!(
            rule.push_refs.as_deref(),
            Some(&["refs/heads/*".to_owned()][..])
        );
        assert_eq!((rule.allow_delete, rule.confirm), (None, Some(true)));
        assert_eq!(settings.rewrites[0].path, "/gh/*");
        let host = &settings.hosts["git.example"];
        assert_eq!(host.case, Some(gr_control_state::Case::Insensitive));
        assert_eq!(host.leading_slash, None);
        assert_eq!(
            host.git_suffix,
            Some(gr_control_state::Significance::Ignored)
        );
        let list = &settings.upstream_credentials["me"];
        assert_eq!(list[0].agent.as_deref(), Some("*"));
        assert_eq!(list[1].passphrase_env.as_deref(), Some("P"));
    }
}
