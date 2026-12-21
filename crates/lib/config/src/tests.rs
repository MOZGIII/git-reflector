//! Tests of configuration checking.

/// A client key.
const CLIENT_KEY_1: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice";

/// Another client key.
const CLIENT_KEY_2: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf bob";

/// A SHA-256 key fingerprint.
const FINGERPRINT: &str = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";

/// The directory relative paths in test configurations resolve against.
fn base() -> &'static std::path::Path {
    std::path::Path::new("/etc/git-reflector")
}

/// A configuration that uses every section.
fn full() -> String {
    format!(
        r#"
listen = "0.0.0.0:2200"
audit_log = "audit.jsonl"
metrics_listen = "127.0.0.1:9464"
control_socket = "control.sock"
agent = "pageant"

[identities]
alice = ["{CLIENT_KEY_1}"]
bob = ["{CLIENT_KEY_2}"]
spare = []

[upstream_credentials]
me = [{{ agent = "{FINGERPRINT}" }}, {{ agent = "*" }}]
dep = [{{ key_file = "/nonexistent/key", passphrase_env = "DEP_PASS" }}]
idle = [{{ agent = "*" }}]

[hosts."GitHub.com"]
case = "insensitive"
leading_slash = "ignored"

[hosts."git.example"]
keys = ["{CLIENT_KEY_1}"]

[hosts."git.example:2222"]
keys = ["{CLIENT_KEY_2}"]

[[rewrites]]
path = "/github/*"
url = "git@github.com:*"

[[rewrites]]
path = "/backend.git"
url = "git@github.com:myorg/backend.git"

[[rewrites]]
path = "*"
url = "ssh://git@git.example:2222/srv/*"

[[repositories]]
identities = ["alice"]
url = "git@github.com:myorg/backend"
allow = "rw"
upstream_credential = "me"
push_refs = ["refs/heads/agent/*"]

[[repositories]]
identities = ["alice", "bob"]
url = "git@github.com:myorg/*"
allow = "ro"
upstream_credential = "dep"
"#
    )
}

/// Parses `text`, which the test expects to be valid.
fn parse(text: &str) -> crate::Config {
    try_parse(text).unwrap()
}

/// Why test text didn't make a configuration.
#[derive(Debug, thiserror::Error)]
enum TryParseError {
    /// It isn't TOML of the configuration's shape.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),

    /// The configuration is invalid.
    #[error(transparent)]
    Check(#[from] crate::CheckError),
}

/// Parses `text` as TOML and checks it.
fn try_parse(text: &str) -> Result<crate::Config, TryParseError> {
    let file = toml::from_str(text)?;
    let bases = crate::PathBases {
        dir: base(),
        home: Some(std::path::Path::new("/home/user")),
    };
    Ok(crate::Config::check(file, bases)?)
}

/// Parses `s`, which the test expects to be valid.
fn id(s: &str) -> gr_policy::IdentityName {
    s.parse().unwrap()
}

#[test]
fn full_config() {
    let c = parse(&full());
    assert_eq!(c.listen, "0.0.0.0:2200".parse().unwrap());
    assert_eq!(c.host_keys.as_slice(), [base().join("host_ed25519_key")]);
    assert_eq!(c.audit_log, Some(base().join("audit.jsonl")));
    assert_eq!(c.metrics_listen, Some("127.0.0.1:9464".parse().unwrap()));
    assert_eq!(
        c.control_socket,
        Some(crate::ControlSocket::Path(base().join("control.sock")))
    );
    // The control API may write the file, unless the file says it may not.
    assert!(c.control_config_edits);
    assert!(!parse("control_config_edits = false").control_config_edits);
    // `true` is the default place, and `false` is none, as leaving the key out is.
    let with = |value: &str| parse(&full().replace("\"control.sock\"", value)).control_socket;
    assert_eq!(with("true"), Some(crate::ControlSocket::Default));
    assert_eq!(with("false"), None);
    assert_eq!(c.agent, Some(gr_ssh_client_core::AgentLocation::Pageant));
    assert_eq!(c.identities.len(), 3);
    assert_eq!(c.credentials.len(), 3);
    assert_eq!(c.policy.rewrites.len(), 3);
    assert_eq!(c.policy.access.len(), 2);

    let address = |url: &str| url.parse::<gr_repo_url::Url>().unwrap().address;
    assert_eq!(
        c.policy.match_options(&address("git@github.com:x")).case,
        gr_repo_url::glob::Case::Insensitive
    );
    let key = |line: &str| {
        ssh_key::PublicKey::from_openssh(line)
            .unwrap()
            .key_data()
            .clone()
    };
    let pinned = |url| {
        gr_repo_url::HostSelector::lookup(&c.upstream_host_keys, &address(url))
            .map(|keys| keys.to_vec())
    };
    assert_eq!(pinned("git@git.example:x"), Some(vec![key(CLIENT_KEY_1)]));
    assert_eq!(
        pinned("ssh://git@git.example:2222/x"),
        Some(vec![key(CLIENT_KEY_2)])
    );
    assert_eq!(
        pinned("ssh://git@git.example:2200/x"),
        Some(vec![key(CLIENT_KEY_1)])
    );
    assert_eq!(pinned("git@github.com:x"), None);

    let backend = c.policy.resolve("/github/MyOrg/backend").unwrap();
    let grant = c.policy.authorize_write(&id("alice"), &backend).unwrap();
    assert_eq!(grant.rule.upstream_credential.name.as_str(), "me");
    assert!(
        grant
            .push
            .check(
                &"refs/heads/main".parse().unwrap(),
                gr_policy::access::RefChange::Set
            )
            .is_err()
    );
    assert_eq!(
        c.policy.resolve("/backend").unwrap().upstream_path(),
        "myorg/backend.git"
    );
    assert_eq!(
        c.policy.resolve("/team/x").unwrap().upstream_path(),
        "/srv/team/x"
    );

    let dep = &c.credentials[&"dep".parse().unwrap()].credentials;
    assert_eq!(
        dep.as_slice(),
        [gr_ssh_client_core::Credential::KeyFile(
            gr_ssh_client_core::KeyFile {
                path: "/nonexistent/key".into(),
                passphrase_env: Some("DEP_PASS".parse().unwrap()),
            }
        )]
    );
    let me = &c.credentials[&"me".parse().unwrap()].credentials;
    assert_eq!(me.len().get(), 2);
    assert_eq!(
        me[1],
        gr_ssh_client_core::Credential::Agent(gr_ssh_client_core::AgentKeySelector::Any),
        "credentials keep their order"
    );
}

#[test]
fn warnings() {
    let c = parse(&full());
    let warnings = c.warnings();
    assert!(warnings.contains(&crate::Warning::IdentityWithoutKeys(id("spare"))));
    assert!(warnings.contains(&crate::Warning::UnusedIdentity(id("spare"))));
    assert!(warnings.contains(&crate::Warning::UnusedCredential("idle".parse().unwrap())));
    assert_eq!(warnings.len(), 3, "{warnings:?}");

    let no_rules = parse(&format!("[identities]\nalice = [\"{CLIENT_KEY_1}\"]"));
    assert_eq!(no_rules.warnings(), [crate::Warning::NoAccessRules]);
}

#[test]
fn host_keys() {
    let c = parse("host_keys = [\"keys/ed25519\", \"/etc/rsa\"]");
    assert_eq!(
        c.host_keys.as_slice(),
        [base().join("keys/ed25519"), "/etc/rsa".into()]
    );
}

#[test]
fn limits() {
    assert_eq!(parse("").limits, crate::Limits::DEFAULT);
    // A request that is to be confirmed waits a minute, unless the limits say otherwise.
    assert_eq!(
        parse("").limits.confirm_timeout.get(),
        std::time::Duration::from_secs(60)
    );
    assert_eq!(
        parse("[limits]\nconfirm_timeout_seconds = 5")
            .limits
            .confirm_timeout
            .get(),
        std::time::Duration::from_secs(5)
    );
    let c = parse("[limits]\nconnections = 8\nlogin_timeout_seconds = 5");
    assert_eq!(c.limits.connections.get(), 8);
    assert_eq!(
        c.limits.connections_per_identity,
        crate::Limits::DEFAULT.connections_per_identity
    );
    assert_eq!(
        c.limits.login_timeout.get(),
        std::time::Duration::from_secs(5)
    );
    for bad in [
        "[limits]\nconnections = 0",
        "[limits]\nlogin_timeout_seconds = -1",
        "[limits]\nbogus = 1",
        // Larger than the server can use: these would panic it rather than limit anything.
        "[limits]\nlogin_timeout_seconds = 9223372036854775807",
        "[limits]\nconnections = 9223372036854775807",
        "[limits]\nconnections_per_identity = 1000001",
    ] {
        assert!(try_parse(bad).is_err(), "{bad}");
    }
    let most = parse("[limits]\nconnections = 1000000\nlogin_timeout_seconds = 86400");
    assert_eq!(most.limits.connections, crate::Limits::MAX_CONNECTIONS);
}

#[test]
fn a_port_entry_takes_the_host_options_it_leaves_out() {
    let c = parse(&format!(
        "[hosts.\"github.com\"]\ncase = \"insensitive\"\nleading_slash = \"ignored\"\n\
         [hosts.\"github.com:22\"]\nkeys = [\"{CLIENT_KEY_1}\"]\n\
         [hosts.\"github.com:2222\"]\ncase = \"sensitive\""
    ));
    let options = |url: &str| {
        c.policy
            .match_options(&url.parse::<gr_repo_url::Url>().unwrap().address)
    };
    let port_22 = options("git@github.com:a/b");
    assert_eq!(port_22.case, gr_repo_url::glob::Case::Insensitive);
    assert_eq!(
        port_22.leading_slash,
        gr_repo_url::pattern::LeadingSlash::Ignored
    );
    let port_2222 = options("ssh://git@github.com:2222/a/b");
    assert_eq!(port_2222.case, gr_repo_url::glob::Case::Sensitive);
    assert_eq!(
        port_2222.leading_slash,
        gr_repo_url::pattern::LeadingSlash::Ignored
    );
}

#[test]
fn ipv6_hosts_are_one_host_however_spelled() {
    let c = parse("[hosts.\"[2001:db8::0:1]\"]\ncase = \"insensitive\"");
    let url: gr_repo_url::Url = "git@[2001:0db8::1]:a/b".parse().unwrap();
    assert_eq!(
        c.policy.match_options(&url.address).case,
        gr_repo_url::glob::Case::Insensitive
    );
}

#[test]
fn home_paths() {
    let c = parse("known_hosts = \"~/.ssh/known_hosts\"\naudit_log = \"logs/audit.jsonl\"");
    assert_eq!(c.known_hosts, Some("/home/user/.ssh/known_hosts".into()));
    assert_eq!(c.audit_log, Some(base().join("logs/audit.jsonl")));

    let file = toml::from_str("known_hosts = \"~/kh\"").unwrap();
    let homeless = crate::PathBases {
        dir: base(),
        home: None,
    };
    let c = crate::Config::check(file, homeless).unwrap();
    assert_eq!(c.known_hosts, Some(base().join("~/kh")));
}

#[test]
fn rejects_bad_configs() {
    let rule = |extra: &str| {
        indoc::formatdoc! {r#"
            [identities]
            a = ["{CLIENT_KEY_1}"]
            [upstream_credentials]
            c = [{{ agent = "*" }}]
            [[repositories]]
            identities = ["a"]
            url = "git@h.example:x/y"
            upstream_credential = "c"
            {extra}"#}
    };
    assert!(try_parse(&rule("allow = \"ro\"")).is_ok());
    let bad = [
        // Shape.
        "default_credential = \"x\"".to_owned(),
        "listen = \"localhost\"".to_owned(),
        "host_keys = []".to_owned(),
        "host_key = \"k\"".to_owned(),
        // Identities.
        format!("[identities]\n\"-a\" = [\"{CLIENT_KEY_1}\"]"),
        "[identities]\na = [\"ssh-ed25519 nope\"]".to_owned(),
        format!("[identities]\na = [\"{CLIENT_KEY_1}\"]\nb = [\"{CLIENT_KEY_1}\"]"),
        // Credentials.
        "[upstream_credentials]\nx = [{ agent = \"*\", key_file = \"k\" }]".to_owned(),
        "[upstream_credentials]\nx = [{}]".to_owned(),
        "[upstream_credentials]\nx = [{ agent = \"SHA256:abc\" }]".to_owned(),
        "[upstream_credentials]\nx = [{ agent = \"*\", passphrase_env = \"P\" }]".to_owned(),
        "[upstream_credentials]\nx = [{ key_file = \"k\", passphrase_env = \"A-B\" }]".to_owned(),
        "[upstream_credentials]\nx = []".to_owned(),
        "[upstream_credentials]\nx = { agent = \"*\" }".to_owned(),
        // Hosts.
        "[hosts.\"a/b\"]".to_owned(),
        "[hosts.h]\n[hosts.H]".to_owned(),
        "[hosts.\"h:22\"]\n[hosts.\"H:22\"]".to_owned(),
        "[hosts.\"h:0\"]".to_owned(),
        "[hosts.\"h:x\"]".to_owned(),
        "[hosts.h]\nhost = \"h\"".to_owned(),
        "[hosts.h]\ncase = \"upper\"".to_owned(),
        "[hosts.h]\nkeys = [\"nope\"]".to_owned(),
        // Rewrites.
        "[[rewrites]]\npath = \"/g/*\"\nurl = \"git@github.com:org\"".to_owned(),
        "[[rewrites]]\npath = \"/g\"\nurl = \"git@github.com:*\"".to_owned(),
        "[[rewrites]]\npath = \"/../*\"\nurl = \"git@github.com:*\"".to_owned(),
        "[[rewrites]]\npath = \"/g\"\nurl = \"git@github.com:a/../b\"".to_owned(),
        // Access rules.
        rule("allow = \"ro\"\npush_refs = [\"refs/heads/*\"]"),
        rule("allow = \"ro\"\nallow_delete = false"),
        rule("allow = \"rw\"\npush_refs = []"),
        rule("allow = \"rw\"\npush_refs = [\"\"]"),
        rule("allow = \"maybe\""),
        rule("allow = \"ro\"").replace("identities = [\"a\"]", "identities = []"),
        rule("allow = \"ro\"").replace("identities = [\"a\"]", "identities = [\"b\"]"),
        rule("allow = \"ro\"")
            .replace("upstream_credential = \"c\"", "upstream_credential = \"d\""),
        rule("allow = \"ro\"").replace("git@h.example:x/y", "git@h.example:x/**/y"),
    ];
    for text in bad {
        assert!(try_parse(&text).is_err(), "{text}");
    }
}

#[test]
fn credential_errors_name_the_entry() {
    let text = "[upstream_credentials]\nx = [{ agent = \"*\" }, { agent = \"nope\" }]";
    let error = try_parse(text).unwrap_err();
    assert_eq!(
        error.to_string(),
        "upstream_credentials.x[1]: `agent` must be \"*\" or a \"SHA256:...\" fingerprint, not \"nope\""
    );
    let error = try_parse("[upstream_credentials]\nx = []").unwrap_err();
    assert_eq!(error.to_string(), "upstream_credentials.x is empty");
}

#[test]
fn host_errors_name_the_entry() {
    let error = try_parse("[hosts.\"git.example\"]\nkeys = [\"nope\"]").unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("hosts.\"git.example\": invalid host key: "),
        "{error}"
    );
    let error = try_parse("[hosts.h]\n[hosts.H]").unwrap_err();
    assert_eq!(
        error.to_string(),
        "hosts.\"h\": h has another entry, spelled differently"
    );
}

#[test]
fn error_messages_name_the_entry() {
    let text = indoc::indoc! {r#"
        [[rewrites]]
        path = "/a"
        url = "git@h:x"
        [[rewrites]]
        path = "/g/*"
        url = "git@github.com:org"
    "#};
    let error = try_parse(text).unwrap_err();
    assert_eq!(
        error.to_string(),
        "rewrites[1]: path ends in `*`, so url must too, as in `git@github.com:*`"
    );
}

#[test]
fn a_layer_adds_keys_and_puts_its_rules_first() {
    let raw = |text: &str| toml::from_str::<crate::file::Config>(text).unwrap();
    let base = raw(&full());
    let own_rules = base.repositories.len();
    let own_keys = base.identities["alice"].clone();
    let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDm4hYCFtDTtEDyN8WDcNfHZU8DJ0rz8z2B4GkTzXl3v";
    let guest_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFcVQ6XvW4o8l1cD3r2mYxkq0b1p1m9d4x7Q0b5m2n8a";
    let rule = crate::file::Repository {
        identities: vec!["guest".to_owned()],
        url: "git@github.com:myorg/docs".to_owned(),
        allow: crate::file::Permission::Ro,
        upstream_credential: "me".to_owned(),
        push_refs: None,
        allow_delete: None,
        confirm: Some(true),
    };
    let layer = crate::file::Layer {
        identities: [
            // A key the identity has already, and one it doesn't.
            (
                "alice".to_owned(),
                vec![own_keys[0].clone(), other.to_owned()],
            ),
            ("guest".to_owned(), vec![guest_key.to_owned()]),
        ]
        .into(),
        repositories: vec![rule.clone()],
        rewrites: vec![crate::file::Rewrite {
            path: "/tmp/*".to_owned(),
            url: "git@github.com:myorg/*".to_owned(),
        }],
        hosts: [(
            "new.example".to_owned(),
            crate::file::Host {
                case: Some(crate::file::Case::Insensitive),
                leading_slash: None,
                git_suffix: None,
                keys: Vec::new(),
            },
        )]
        .into(),
        upstream_credentials: [(
            "me".to_owned(),
            vec![crate::file::Credential {
                agent: Some("*".to_owned()),
                key_file: None,
                passphrase_env: None,
            }],
        )]
        .into(),
    };
    let merged = base.clone().with_layer(&layer);
    let mut alice = own_keys.clone();
    alice.push(other.to_owned());
    assert_eq!(merged.identities["alice"], alice);
    assert_eq!(merged.identities["guest"], [guest_key.to_owned()]);
    assert_eq!(merged.repositories.len(), own_rules + 1);
    assert_eq!(merged.repositories[0], rule);
    assert_eq!(merged.repositories[1..], base.repositories);
    // What a layer doesn't hold is the configuration's own.
    assert_eq!(merged.listen, base.listen);
    assert_eq!(merged.rewrites.len(), base.rewrites.len() + 1);
    assert_eq!(merged.rewrites[0].path, "/tmp/*");
    assert_eq!(merged.rewrites[1..], base.rewrites);
    // A host of the layer's own is added, and its list takes the place of the one named so.
    assert_eq!(merged.hosts.len(), base.hosts.len() + 1);
    assert!(merged.hosts.contains_key("new.example"));
    assert_eq!(
        merged.upstream_credentials.len(),
        base.upstream_credentials.len()
    );
    assert_eq!(
        merged.upstream_credentials["me"],
        layer.upstream_credentials["me"]
    );
    assert_ne!(
        merged.upstream_credentials["me"],
        base.upstream_credentials["me"]
    );

    // An empty layer changes nothing.
    assert_eq!(
        base.clone().with_layer(&crate::file::Layer::default()),
        base
    );
}
