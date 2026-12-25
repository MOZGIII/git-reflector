//! Bringup for the control API: the reflector's state, what puts the server's transfers in it,
//! the settings as the state shows them, and the local socket the API is served on.

use mitsein::prelude::*;

/// The control API, as it runs.
#[derive(Debug)]
pub struct Started {
    /// The reflector's state.
    pub store: std::sync::Arc<gr_control_store::Store>,

    /// What the server tells of its transfers, and what ends one.
    pub transfers: gr_control_transfers::Transfers,

    /// What the server tells of the keys that belong to no identity.
    pub unknown_keys: std::sync::Arc<gr_control_unknown_keys::UnknownKeys>,

    /// What the server tells of the requests the access rules refuse.
    pub access_refusals: std::sync::Arc<gr_control_access_refusals::AccessRefusals>,

    /// What the server asks before a request goes ahead that a rule wants confirmed.
    pub prompts: gr_control_prompts::Prompts,

    /// The socket the API is served on, if the reflector made it. One that was handed down is
    /// whoever made it's to remove.
    pub socket: Option<std::path::PathBuf>,

    /// The API's task. It goes on until it is aborted.
    pub task: tokio::task::JoinHandle<()>,
}

impl Started {
    /// Stops serving the API, and removes its socket if the reflector made it.
    pub fn stop(self) {
        self.task.abort();
        let Some(socket) = self.socket else {
            return;
        };
        if let Err(error) = gr_control_socket::remove(&socket) {
            tracing::debug!("removing {}: {error}", socket.display());
        }
    }
}

/// The control API's socket couldn't be listened on.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StartError(#[from] pub gr_control_socket::BindError);

/// The state and the transfers of a reflector that starts now.
fn state() -> (
    std::sync::Arc<gr_control_store::Store>,
    gr_control_transfers::Transfers,
) {
    // A name no other run has, so a client can tell the runs apart.
    let instance = gr_control_state::InstanceId(format!("{:016x}", rand::random::<u64>()));
    let store = std::sync::Arc::new(gr_control_store::Store::new(instance));
    let transfers = gr_control_transfers::Transfers::new(std::sync::Arc::clone(&store));
    (store, transfers)
}

/// What a control API works with, besides the socket it is served on.
#[derive(Debug)]
pub struct Parts {
    /// The settings the reflector starts with, which the state shows from its first
    /// revision on: no client is served a state without them.
    pub settings: gr_control_state::Settings,

    /// The metrics it serves.
    pub metrics: gr_control_http::Metrics,

    /// How long a request that is to be confirmed waits for its answer.
    pub prompt_timeout: gr_nonzero_duration::NonZeroDuration,
}

/// Starts the control API of a reflector of `version` on the socket at `socket`, for the user
/// the reflector runs as and nobody else.
pub async fn start(
    socket: std::path::PathBuf,
    version: &str,
    parts: Parts,
) -> Result<Started, StartError> {
    let listener = gr_control_socket::Listener::bind(&socket).await?;
    tracing::info!("serving the control API on {}", socket.display());
    let mut started = start_on(listener, version, parts);
    started.socket = Some(socket);
    Ok(started)
}

/// Starts the control API of a reflector of `version` on `listener`, which is listened on
/// already and isn't the reflector's to remove.
pub fn start_on(listener: gr_control_socket::Listener, version: &str, parts: Parts) -> Started {
    let Parts {
        settings,
        metrics,
        prompt_timeout,
    } = parts;
    let (store, transfers) = state();
    // Before anything is served.
    store.set_settings(settings);
    let unknown_keys = std::sync::Arc::new(gr_control_unknown_keys::UnknownKeys::new(
        std::sync::Arc::clone(&store),
    ));
    let access_refusals = std::sync::Arc::new(gr_control_access_refusals::AccessRefusals::new(
        std::sync::Arc::clone(&store),
    ));
    let prompts = gr_control_prompts::Prompts::new(std::sync::Arc::clone(&store), prompt_timeout);
    let api = gr_control_http::Api {
        store: std::sync::Arc::clone(&store),
        transfers: transfers.clone(),
        unknown_keys: std::sync::Arc::clone(&unknown_keys),
        access_refusals: std::sync::Arc::clone(&access_refusals),
        prompts: prompts.clone(),
        metrics,
    };
    let version = version.to_owned();
    let task = tokio::spawn(async move {
        gr_control_http::serve(listener, api, &version).await;
    });
    Started {
        store,
        transfers,
        unknown_keys,
        access_refusals,
        prompts,
        socket: None,
        task,
    }
}

/// The settings the reflector runs by, as the state shows them: what `config`, the
/// configuration made of the file at `config_path`, holds, with paths leading where `bases`
/// say, and its rewrites and access rules as `policy`, the policy made of it, has them: a
/// rule's credential list is known by the name `named` gives for it. The state shows what is in use,
/// and has no reading of the file of its own.
pub fn settings<Credential>(
    config_path: &std::path::Path,
    config: &gr_config::Config,
    bases: &gr_config::Bases,
    policy: &gr_policy::Policy<Credential>,
    named: impl Fn(&Credential) -> String,
) -> gr_control_state::Settings {
    let rule = |rule: &gr_policy::access::Rule<Credential>| gr_control_state::RepositoryRule {
        identities: rule.identities.iter1().map(ToString::to_string).collect1(),
        urls: rule.urls.iter1().map(ToString::to_string).collect1(),
        upstream_credential: named(&rule.upstream_credential),
        fetch: rule.allows.fetch(),
        push: shown_push(rule.allows.push()),
        confirm: rule.confirm.then_some(true),
    };
    // A rewrite is shown as a file would say it.
    let rewrite = |rewrite: &gr_policy::Rewrite| match rewrite {
        gr_policy::Rewrite::Exact { path, url } => gr_control_state::Rewrite {
            path: format!("/{path}"),
            url: url.to_string(),
        },
        gr_policy::Rewrite::Prefix { path, url } => gr_control_state::Rewrite {
            path: path
                .as_ref()
                .map_or_else(|| "/*".to_owned(), |path| format!("/{path}/*")),
            url: url.to_string(),
        },
    };
    let keys = |keys: &[ssh_key::PublicKey]| keys.iter().map(shown_key).collect();
    gr_control_state::Settings {
        config_file: config_path.display().to_string(),
        identities: config
            .identities
            .iter()
            .map(|(name, of)| (name.to_string(), keys(of)))
            .collect(),
        repositories: policy.access.iter().map(rule).collect(),
        rewrites: policy.rewrites.iter().map(rewrite).collect(),
        hosts: config
            .hosts
            .iter()
            .map(|(host, of)| (host.to_string(), gr_control_state::Host { keys: keys(of) }))
            .collect(),
        upstream_paths: config
            .upstream_paths
            .iter()
            .map(shown_upstream_paths)
            .collect(),
        upstream_credentials: config
            .upstream_credentials
            .iter()
            .map(|(name, list)| {
                let list = list
                    .iter1()
                    .map(|credential| shown_credential(credential, bases));
                (name.to_string(), list.collect1())
            })
            .collect(),
    }
}

/// `key` as the state shows one: in OpenSSH form, with its comment.
fn shown_key(key: &ssh_key::PublicKey) -> String {
    key.to_openssh()
        .unwrap_or_else(|_| key.fingerprint(ssh_key::HashAlg::Sha256).to_string())
}

/// What a rule lets a push do, as the state shows it: every entry in full.
fn shown_push(push: gr_policy::access::Pushing<'_>) -> Vec<gr_control_state::PushRule> {
    let rules = match push {
        gr_policy::access::Pushing::NotAllowed => return Vec::new(),
        gr_policy::access::Pushing::Allowed(rules) => rules,
    };
    let shown = rules.0.iter().map(|rule| gr_control_state::PushRule {
        refs: match &rule.refs {
            gr_policy::access::RefFilter::Any => Vec1::from_one("*".to_owned()),
            gr_policy::access::RefFilter::Matching(globs) => globs
                .iter1()
                .map(|glob| glob.as_str().to_owned())
                .collect1(),
        },
        create: rule.pushes.allows(gr_policy::access::RefChange::Create),
        update: rule.pushes.allows(gr_policy::access::RefChange::Update),
        delete: rule.pushes.allows(gr_policy::access::RefChange::Delete),
    });
    shown.collect()
}

/// `paths`, an entry of `upstream_paths`, as the state shows one.
fn shown_upstream_paths(paths: &gr_config::UpstreamPaths) -> gr_control_state::UpstreamPaths {
    gr_control_state::UpstreamPaths {
        url: paths.url.to_string(),
        mode: match paths.mode {
            gr_config::UpstreamMode::Forge => gr_control_state::UpstreamMode::Forge,
            gr_config::UpstreamMode::Filesystem => gr_control_state::UpstreamMode::Filesystem,
        },
        case: Some(match paths.case {
            gr_config::Case::Sensitive => gr_control_state::Case::Sensitive,
            gr_config::Case::Insensitive => gr_control_state::Case::Insensitive,
        }),
        git_suffix: Some(match paths.git_suffix {
            gr_config::GitSuffix::Significant => gr_control_state::GitSuffix::Significant,
            gr_config::GitSuffix::Ignored => gr_control_state::GitSuffix::Ignored,
        }),
    }
}

/// `credential`, one of a list, as the state shows one: a key file where `bases` say it is.
fn shown_credential(
    credential: &gr_ssh_client_core::Credential<gr_config::PathText>,
    bases: &gr_config::Bases,
) -> gr_control_state::Credential {
    match credential {
        gr_ssh_client_core::Credential::Agent(key) => gr_control_state::Credential::Agent {
            agent: match key {
                gr_ssh_client_core::AgentKeySelector::Any => gr_control_state::AgentKey::Any,
                gr_ssh_client_core::AgentKeySelector::Fingerprint(fingerprint) => {
                    gr_control_state::AgentKey::Fingerprint(fingerprint.to_string())
                }
            },
        },
        gr_ssh_client_core::Credential::KeyFile(key_file) => {
            gr_control_state::Credential::KeyFile {
                key_file: bases.resolve(&key_file.path).display().to_string(),
                passphrase_env: key_file
                    .passphrase_env
                    .as_ref()
                    .map(|name| name.as_str().to_owned()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mitsein::prelude::*;

    #[tokio::test]
    async fn the_state_has_the_settings_from_the_start() {
        let dir = std::env::temp_dir().join(format!("gr-control-bringup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let settings = gr_control_state::Settings {
            config_file: "/etc/gr/config.toml".to_owned(),
            identities: [("alice".to_owned(), vec!["ssh-ed25519 AAAA".to_owned()])].into(),
            ..Default::default()
        };
        let parts = super::Parts {
            settings: settings.clone(),
            metrics: gr_control_http::Metrics {
                content_type: "text/plain",
                render: std::sync::Arc::new(String::new),
            },
            prompt_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap(),
        };
        let started = super::start(dir.join("control.sock"), "0.0.0-test", parts)
            .await
            .unwrap();
        // What the first client to come is served, whenever it comes.
        let snapshot = started.store.snapshot();
        assert_eq!(snapshot.state.settings, settings);
        assert_eq!(snapshot.revision, gr_control_state::Revision(1));
        started.stop();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A client key.
    const CLIENT_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice";

    /// A host key.
    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf host";

    #[test]
    fn the_view_is_what_the_reflector_runs_by() {
        let text = indoc::formatdoc! {r#"
            [identities]
            alice = ["{CLIENT_KEY}"]

            [upstream_credentials]
            me = [{{ agent = "*" }}, {{ key_file = "k", passphrase_env = "P" }}]

            [hosts."git.example"]
            keys = ["{HOST_KEY}"]

            [[upstream_paths]]
            url = "git@git.example:**"
            mode = "filesystem"
            case = "sensitive"
            git_suffix = "significant"

            [[upstream_paths]]
            url = "git@github.com:**"
            mode = "forge"

            [[rewrites]]
            path = "gh/*"
            url = "git@github.com:*"

            [[repositories]]
            identities = ["alice"]
            urls = ["git@github.com:org/*", "git@github.com:other/repo"]
            upstream_credential = "me"
            fetch = false
            push = [
              "refs/heads/agent/*",
              {{ refs = ["refs/heads/main"], create = false, delete = false }},
              {{ refs = ["refs/tags/*"], write = false }},
              {{ refs = ["refs/heads/release/*"], readonly = true }},
            ]
            confirm = true
        "#};
        let file: gr_config::FileConfig = toml::from_str(&text).unwrap();
        let build = gr_config_build::Build::start(file, "config".into(), "config".into());
        let bases = gr_config::Bases {
            dir: "/etc/gr".into(),
            home: None,
        };
        let config = build.finish().unwrap().config;
        let policy =
            gr_policy_bringup::policy(&config, gr_policy_bringup::by_name(&config)).unwrap();
        let path = std::path::Path::new("/etc/gr/config.toml");
        let settings = super::settings(path, &config, &bases, &policy, ToString::to_string);
        assert_eq!(settings.config_file, "/etc/gr/config.toml");
        assert_eq!(settings.identities["alice"], [CLIENT_KEY]);
        let rule = &settings.repositories[0];
        assert!(!rule.fetch);
        assert_eq!(rule.confirm, Some(true));
        assert_eq!(rule.identities, ["alice"]);
        assert_eq!(
            rule.urls,
            ["git@github.com:org/*", "git@github.com:other/repo"]
        );
        assert_eq!(rule.upstream_credential, "me");
        // Every entry is shown in full, with what it leaves out said.
        let push = |refs: &str, create, update, delete| gr_control_state::PushRule {
            refs: Vec1::from_one(refs.to_owned()),
            create,
            update,
            delete,
        };
        assert_eq!(
            rule.push,
            [
                push("refs/heads/agent/*", true, true, true),
                push("refs/heads/main", false, true, false),
                push("refs/tags/*", false, false, true),
                // A read-only entry is one that lets a push do none of the three.
                push("refs/heads/release/*", false, false, false),
            ]
        );
        // A rewrite is shown as a file would say it, however the file did.
        assert_eq!(settings.rewrites[0].path, "/gh/*");
        assert_eq!(settings.rewrites[0].url, "git@github.com:*");
        assert_eq!(settings.hosts["git.example"].keys, [HOST_KEY]);
        let paths = &settings.upstream_paths[0];
        assert_eq!(paths.url, "git@git.example:**");
        assert_eq!(paths.mode, gr_control_state::UpstreamMode::Filesystem);
        assert_eq!(paths.case, Some(gr_control_state::Case::Sensitive));
        assert_eq!(
            paths.git_suffix,
            Some(gr_control_state::GitSuffix::Significant)
        );
        // What an entry leaves out is shown as what holds for it.
        assert_eq!(
            settings.upstream_paths[1].case,
            Some(gr_control_state::Case::Insensitive)
        );
        assert_eq!(
            settings.upstream_paths[1].git_suffix,
            Some(gr_control_state::GitSuffix::Ignored)
        );
        let list = &settings.upstream_credentials["me"];
        assert_eq!(
            list,
            &[
                gr_control_state::Credential::Agent {
                    agent: gr_control_state::AgentKey::Any,
                },
                // A path is shown whole.
                gr_control_state::Credential::KeyFile {
                    key_file: "/etc/gr/k".to_owned(),
                    passphrase_env: Some("P".to_owned()),
                },
            ]
        );
    }
}
