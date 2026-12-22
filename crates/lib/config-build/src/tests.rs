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
agent = "agent.sock"

[identities]
alice = ["{CLIENT_KEY_1}"]
bob = ["{CLIENT_KEY_2}"]
spare = []

[upstream_credentials]
me = [{{ agent = "{FINGERPRINT}" }}, {{ agent = "*" }}]
dep = [{{ key_file = "/nonexistent/key", passphrase_env = "DEP_PASS" }}]
idle = [{{ agent = "*" }}]

[[upstream_paths]]
url = "ssh://git@git.example:2222/srv/**"
mode = "filesystem"
case = "sensitive"

[[upstream_paths]]
url = "git@github.com:**"
mode = "forge"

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
upstream_credential = "me"
push = [{{ refs = ["refs/heads/agent/*"], delete = false }}]

[[repositories]]
identities = ["alice", "bob"]
url = "git@github.com:myorg/*"
upstream_credential = "dep"
"#
    )
}

/// Parses `text`, which the test expects to be valid.
fn parse(text: &str) -> gr_config::Config {
    try_parse(text).unwrap()
}

/// Why test text didn't make a configuration.
#[derive(Debug, thiserror::Error)]
enum TryParseError {
    /// It isn't TOML of the configuration's shape.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),

    /// What its rules name isn't there.
    #[error(transparent)]
    Check(#[from] gr_policy_bringup::Error),

    /// What it says of an upstream host is wrong.
    #[error(transparent)]
    Hosts(#[from] gr_ssh_server_bringup::HostsError),

    /// A list of upstream credentials is wrong.
    #[error(transparent)]
    Credentials(#[from] gr_ssh_client_bringup::CredentialsError),
}

/// Where the paths of a test configuration lead.
fn bases() -> gr_config::Bases {
    gr_config::Bases {
        dir: base().to_owned(),
        home: Some("/home/user".into()),
    }
}

/// Where `path` of a test configuration leads.
fn at(path: &gr_config::PathText) -> std::path::PathBuf {
    bases().resolve(path)
}

/// The policy `config`, which the test expects to make one, makes.
fn policy_of(config: &gr_config::Config) -> gr_policy::Policy<gr_config::credential::Name> {
    gr_policy_bringup::policy(config, gr_policy_bringup::by_name(config)).unwrap()
}

/// Puts the configuration of `file`, which includes no other, together.
fn build(file: gr_config::FileConfig) -> gr_config::Config {
    let build = crate::Build::start(file, "config".into(), "config".into());
    build.finish().expect("no file is included").config
}

/// Parses `text` as TOML and makes the configuration of it, as a command would: with what
/// its rules name looked up.
fn try_parse(text: &str) -> Result<gr_config::Config, TryParseError> {
    let config = build(toml::from_str(text)?);
    gr_policy_bringup::policy(&config, gr_policy_bringup::by_name(&config))?;
    gr_ssh_server_bringup::pinned_host_keys(&config)?;
    gr_ssh_client_bringup::credential_lists(&config, &bases())?;
    Ok(config)
}

/// Parses `s`, which the test expects to be valid.
fn id(s: &str) -> gr_policy::IdentityName {
    s.parse().unwrap()
}

#[test]
fn full_config() {
    let c = parse(&full());
    assert_eq!(c.listen, "0.0.0.0:2200".parse().unwrap());
    assert_eq!(at(c.host_keys.first()), base().join("host_ed25519_key"));
    assert_eq!(
        c.audit_log.as_ref().map(at),
        Some(base().join("audit.jsonl"))
    );
    assert_eq!(c.metrics_listen, Some("127.0.0.1:9464".parse().unwrap()));
    let path = |text: &str| gr_config::PathText::try_from(text.to_owned()).unwrap();
    assert_eq!(
        c.control_socket,
        Some(gr_config::ControlSocket::Path(path("control.sock")))
    );
    // `true` is the default place, and `false` is none, as leaving the key out is.
    let with = |value: &str| parse(&full().replace("\"control.sock\"", value)).control_socket;
    assert_eq!(with("true"), Some(gr_config::ControlSocket::Default(true)));
    assert_eq!(
        with("false"),
        Some(gr_config::ControlSocket::Default(false))
    );
    assert_eq!(c.agent, Some(gr_config::Agent::Path(path("agent.sock"))));
    assert_eq!(c.identities.len(), 3);
    assert_eq!(c.upstream_credentials.len(), 3);
    assert_eq!(c.rewrites.len(), 3);
    assert_eq!(c.repositories.len(), 2);

    let address = |url: &str| url.parse::<gr_repo_url::Url>().unwrap().address;
    let options = |url: &str| policy_of(&c).match_options(&url.parse().unwrap());
    let forge = options("git@github.com:x").unwrap();
    assert_eq!(forge.case, gr_repo_url::glob::Case::Insensitive);
    assert_eq!(
        forge.leading_slash,
        gr_repo_url::pattern::LeadingSlash::Ignored
    );
    let filesystem = options("ssh://git@git.example:2222/srv/x").unwrap();
    assert_eq!(filesystem.case, gr_repo_url::glob::Case::Sensitive);
    assert_eq!(
        filesystem.leading_slash,
        gr_repo_url::pattern::LeadingSlash::Significant
    );
    let key = |line: &str| {
        ssh_key::PublicKey::from_openssh(line)
            .unwrap()
            .key_data()
            .clone()
    };
    let pinned_keys = gr_ssh_server_bringup::pinned_host_keys(&c).unwrap();
    let pinned = |url| {
        gr_repo_url::HostSelector::lookup(&pinned_keys, &address(url)).map(|keys| keys.to_vec())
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

    let backend = policy_of(&c)
        .resolve(&"/github/MyOrg/backend".parse().unwrap())
        .unwrap();
    let policy = policy_of(&c);
    let grant = policy.authorize_write(&id("alice"), &backend).unwrap();
    assert_eq!(grant.rule.upstream_credential.as_str(), "me");
    assert!(
        grant
            .push
            .check(
                &"refs/heads/main".parse().unwrap(),
                gr_policy::access::RefChange::Update
            )
            .is_err()
    );
    assert_eq!(
        policy_of(&c)
            .resolve(&"/backend".parse().unwrap())
            .unwrap()
            .upstream_path(),
        "myorg/backend.git"
    );
    assert_eq!(
        policy_of(&c)
            .resolve(&"/team/x".parse().unwrap())
            .unwrap()
            .upstream_path(),
        "/srv/team/x"
    );

    let lists = gr_ssh_client_bringup::credential_lists(&c, &bases()).unwrap();
    let dep = &lists[&"dep".parse().unwrap()];
    assert_eq!(
        dep.as_slice(),
        [gr_ssh_client_core::Credential::KeyFile(
            gr_ssh_client_core::KeyFile {
                path: "/nonexistent/key".into(),
                passphrase_env: Some("DEP_PASS".parse().unwrap()),
            }
        )]
    );
    let me = &lists[&"me".parse().unwrap()];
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
    assert!(warnings.contains(&gr_config::Warning::IdentityWithoutKeys(id("spare"))));
    assert!(warnings.contains(&gr_config::Warning::UnusedIdentity(id("spare"))));
    assert!(warnings.contains(&gr_config::Warning::UnusedCredential(
        "idle".parse().unwrap()
    )));
    assert_eq!(warnings.len(), 3, "{warnings:?}");

    let no_rules = parse(&format!("[identities]\nalice = [\"{CLIENT_KEY_1}\"]"));
    assert_eq!(no_rules.warnings(), [gr_config::Warning::NoAccessRules]);
}

#[test]
fn host_keys() {
    let c = parse("host_keys = [\"keys/ed25519\", \"/etc/rsa\"]");
    let paths: Vec<_> = c.host_keys.iter().map(at).collect();
    assert_eq!(paths, [base().join("keys/ed25519"), "/etc/rsa".into()]);
}

#[test]
fn limits() {
    assert_eq!(parse("").limits, gr_config::Limits::DEFAULT);
    // A request that is to be confirmed waits a minute, unless the limits say otherwise.
    assert_eq!(
        parse("").limits.confirm_timeout_seconds.duration().get(),
        std::time::Duration::from_secs(60)
    );
    assert_eq!(
        parse("[limits]\nconfirm_timeout_seconds = 5")
            .limits
            .confirm_timeout_seconds
            .duration()
            .get(),
        std::time::Duration::from_secs(5)
    );
    let c = parse(indoc::indoc! {"
        [limits]
        connections = 8
        login_timeout_seconds = 5
    "});
    assert_eq!(c.limits.connections.get().get(), 8);
    assert_eq!(
        c.limits.connections_per_identity,
        gr_config::Limits::DEFAULT.connections_per_identity
    );
    assert_eq!(
        c.limits.login_timeout_seconds.duration().get(),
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
    let most = parse(indoc::indoc! {"
        [limits]
        connections = 1000000
        login_timeout_seconds = 86400
    "});
    assert_eq!(most.limits.connections.get(), gr_config::Connections::MAX);
}

#[test]
fn an_upstream_is_a_forge_or_a_file_system_and_the_first_entry_that_covers_a_repository_holds() {
    let c = parse(indoc::indoc! {r#"
        [[upstream_paths]]
        url = "git@git.example:strict/**"
        mode = "filesystem"
        case = "sensitive"

        [[upstream_paths]]
        url = "git@git.example:**"
        mode = "forge"
    "#});
    let options = |url: &str| policy_of(&c).match_options(&url.parse().unwrap());
    // The first entry, in any spelling of a repository it covers: which entry a repository
    // is under is decided the loosest way.
    for url in ["git@git.example:strict/x", "git@git.example:/STRICT/x.git"] {
        let filesystem = options(url).unwrap();
        assert_eq!(filesystem.case, gr_repo_url::glob::Case::Sensitive, "{url}");
        assert_eq!(
            filesystem.leading_slash,
            gr_repo_url::pattern::LeadingSlash::Significant
        );
    }
    // The second: a forge, where neither a leading slash nor case makes a difference.
    let forge = options("git@git.example:other/x").unwrap();
    assert_eq!(forge.case, gr_repo_url::glob::Case::Insensitive);
    assert_eq!(
        forge.leading_slash,
        gr_repo_url::pattern::LeadingSlash::Ignored
    );
    // A `.git` suffix makes none on either, unless an entry says it does.
    for url in ["git@git.example:strict/x", "git@git.example:other/x"] {
        assert_eq!(
            options(url).unwrap().git_suffix,
            gr_repo_url::pattern::GitSuffix::Ignored
        );
    }
    // A repository under no entry, on another port or another host, is on an upstream of no
    // known kind.
    assert_eq!(options("ssh://git@git.example:2222/strict/x"), None);
    assert_eq!(options("git@github.com:strict/x"), None);

    let error = try_parse("[[upstream_paths]]\nurl = \"nonsense\"\nmode = \"forge\"").unwrap_err();
    assert!(
        error.to_string().contains("2 | url = \"nonsense\"")
            && error.to_string().contains("expected user@host:path"),
        "{error}"
    );
    // The kind has to be said, and is one of the two.
    assert!(try_parse("[[upstream_paths]]\nurl = \"git@h.example:**\"").is_err());
    let other = "[[upstream_paths]]\nurl = \"git@h.example:**\"\nmode = \"other\"";
    assert!(try_parse(other).is_err());
}

#[test]
fn a_rewrite_leads_to_an_upstream_whose_kind_is_said() {
    let rewrite = "[[rewrites]]\npath = \"/up/*\"\nurl = \"ssh://git@h.example/srv/*\"\n";
    let error = try_parse(rewrite).unwrap_err().to_string();
    assert!(
        error.starts_with(
            "rewrites[0]: no [[upstream_paths]] entry covers git@h.example:/srv/probe"
        ) && error.contains("mode = \"filesystem\""),
        "{error}"
    );
    // An entry for other repositories on the host is none for these.
    let elsewhere = format!(
        "{rewrite}[[upstream_paths]]\nurl = \"ssh://git@h.example/home/**\"\nmode = \"forge\""
    );
    assert!(try_parse(&elsewhere).is_err());
    let covered = format!(
        "{rewrite}[[upstream_paths]]\nurl = \"ssh://git@h.example/srv/**\"\nmode = \"filesystem\""
    );
    parse(&covered);
    // A request for a repository of no known kind names none.
    let exact = "[[rewrites]]\npath = \"/x\"\nurl = \"git@h.example:x\"";
    assert!(try_parse(exact).is_err());
}

#[test]
fn a_rule_for_a_repository_holds_for_every_spelling_a_client_can_give_it() {
    // A plain git server: asked for `backend`, it serves `backend.git` if there is no
    // `backend`. The rule for the one has to be the rule for the other, or the request would
    // go by the broader rule after it. Case makes no difference either, unless it is said to.
    let c = parse(&format!(
        r#"
        [identities]
        alice = ["{CLIENT_KEY_1}"]
        [upstream_credentials]
        me = [{{ agent = "*" }}]
        [[upstream_paths]]
        url = "ssh://git@h.example/**"
        mode = "filesystem"
        [[rewrites]]
        path = "/up/*"
        url = "ssh://git@h.example/srv/git/*"
        [[repositories]]
        identities = ["alice"]
        url = "ssh://git@h.example/srv/git/backend.git"
        upstream_credential = "me"
        [[repositories]]
        identities = ["alice"]
        url = "ssh://git@h.example/srv/git/*"
        push = true
        upstream_credential = "me"
        "#
    ));
    let alice = id("alice");
    for request in [
        "/up/backend.git",
        "/up/backend",
        "/up/backend/",
        "/up/Backend",
        "/up/BACKEND.GIT",
    ] {
        assert!(
            policy_of(&c)
                .decide_read(&alice, &request.parse().unwrap())
                .is_ok(),
            "{request}"
        );
        assert!(
            policy_of(&c)
                .decide_write(&alice, &request.parse().unwrap())
                .is_err(),
            "{request}"
        );
    }
    // Another repository goes by the rule after it.
    assert!(
        policy_of(&c)
            .decide_write(&alice, &"/up/frontend".parse().unwrap())
            .is_ok()
    );
}

#[test]
fn an_upstream_that_keeps_x_and_x_git_apart_can_be_said_to() {
    // The same rules as above, on an upstream that is said to have both repositories.
    let c = parse(&format!(
        r#"
        [identities]
        alice = ["{CLIENT_KEY_1}"]
        [upstream_credentials]
        me = [{{ agent = "*" }}]
        [[upstream_paths]]
        url = "ssh://git@h.example/**"
        mode = "filesystem"
        git_suffix = "significant"
        [[rewrites]]
        path = "/up/*"
        url = "ssh://git@h.example/srv/git/*"
        [[repositories]]
        identities = ["alice"]
        url = "ssh://git@h.example/srv/git/backend.git"
        upstream_credential = "me"
        [[repositories]]
        identities = ["alice"]
        url = "ssh://git@h.example/srv/git/*"
        push = true
        upstream_credential = "me"
        "#
    ));
    let alice = id("alice");
    // `backend.git` goes by its own rule, and `backend`, another repository, by the next.
    assert!(
        policy_of(&c)
            .decide_write(&alice, &"/up/backend.git".parse().unwrap())
            .is_err()
    );
    assert!(
        policy_of(&c)
            .decide_read(&alice, &"/up/backend.git".parse().unwrap())
            .is_ok()
    );
    assert!(
        policy_of(&c)
            .decide_write(&alice, &"/up/backend".parse().unwrap())
            .is_ok()
    );
}

#[test]
fn a_rule_says_whether_its_identities_fetch_and_what_they_push() {
    let c = parse(&format!(
        r#"
        [identities]
        alice = ["{CLIENT_KEY_1}"]
        [upstream_credentials]
        me = [{{ agent = "*" }}]
        [[upstream_paths]]
        url = "git@h.example:**"
        mode = "forge"
        [[rewrites]]
        path = "/h/*"
        url = "git@h.example:*"
        # Write-only: what is built goes in, and nothing comes out.
        [[repositories]]
        identities = ["alice"]
        url = "git@h.example:artifacts"
        upstream_credential = "me"
        fetch = false
        push = ["refs/heads/builds/*"]
        # Read-only, by saying nothing of pushes: two repositories, in one rule.
        [[repositories]]
        identities = ["alice"]
        urls = ["git@h.example:docs", "git@h.example:manual"]
        upstream_credential = "me"
        # The first entry that is for a ref says what a push may do to it.
        [[repositories]]
        identities = ["alice"]
        url = "git@h.example:code"
        upstream_credential = "me"
        push = [
          {{ refs = ["refs/heads/main"], create = false, delete = false }},
          {{ refs = ["refs/tags/*"], update = false, delete = false }},
          {{ refs = ["refs/heads/frozen/*"], write = false }},
          {{ refs = ["refs/heads/release/*", "refs/heads/production"], readonly = true }},
          "refs/heads/*",
        ]
        "#
    ));
    let alice = id("alice");
    let error = policy_of(&c)
        .decide_read(&alice, &"/h/artifacts".parse().unwrap())
        .unwrap_err();
    assert!(error.to_string().contains("write-only access"), "{error}");
    assert!(
        policy_of(&c)
            .decide_write(&alice, &"/h/artifacts".parse().unwrap())
            .is_ok()
    );
    assert!(
        policy_of(&c)
            .decide_read(&alice, &"/h/docs".parse().unwrap())
            .is_ok()
    );
    let error = policy_of(&c)
        .decide_write(&alice, &"/h/docs".parse().unwrap())
        .unwrap_err();
    assert!(error.to_string().contains("read-only access"), "{error}");
    // The rule's other repository goes by the same rule, and one it doesn't name by none.
    let manual = "/h/manual".parse().unwrap();
    assert_eq!(
        policy_of(&c).decide_read(&alice, &manual).unwrap().1.index,
        1
    );
    assert!(policy_of(&c).decide_write(&alice, &manual).is_err());
    assert!(
        policy_of(&c)
            .decide_read(&alice, &"/h/other".parse().unwrap())
            .is_err()
    );

    let policy = policy_of(&c);
    let (_, grant) = policy
        .decide_write(&alice, &"/h/code".parse().unwrap())
        .unwrap();
    let may = |name: &str, change| grant.push.check(&name.parse().unwrap(), change).is_ok();
    let (create, update, delete) = (
        gr_policy::access::RefChange::Create,
        gr_policy::access::RefChange::Update,
        gr_policy::access::RefChange::Delete,
    );
    let all = |name: &str| [may(name, create), may(name, update), may(name, delete)];
    assert_eq!(all("refs/heads/main"), [false, true, false]);
    assert_eq!(all("refs/tags/v1"), [true, false, false]);
    assert_eq!(all("refs/heads/frozen/x"), [false, false, true]);
    assert_eq!(all("refs/heads/feature"), [true, true, true]);
    // The read-only ones are under `refs/heads/*` too, and the entry before it keeps them.
    assert_eq!(all("refs/heads/release/1.0"), [false, false, false]);
    assert_eq!(all("refs/heads/production"), [false, false, false]);
    assert_eq!(all("refs/notes/x"), [false, false, false]);
}

#[test]
fn rules_share_what_may_be_pushed_through_presets() {
    let config = |presets: &str, push: &str| {
        format!(
            r#"
            [identities]
            alice = ["{CLIENT_KEY_1}"]
            [upstream_credentials]
            me = [{{ agent = "*" }}]
            [[upstream_paths]]
            url = "git@h.example:**"
            mode = "forge"
            [[rewrites]]
            path = "/h/*"
            url = "git@h.example:*"
            [push_presets]
            {presets}
            [[repositories]]
            identities = ["alice"]
            urls = ["git@h.example:one", "git@h.example:two"]
            upstream_credential = "me"
            push.preset = "branches-only"
            [[repositories]]
            identities = ["alice"]
            url = "git@h.example:three"
            upstream_credential = "me"
            push = {push}
            "#
        )
    };
    let branches_only = r#"branches-only = [
        { refs = ["refs/heads/main", "refs/heads/master"], readonly = true },
        "refs/heads/*",
    ]"#;
    // The preset's entries go where the entry that names it is: after the tags, and before
    // an entry for `main` that then comes too late.
    let c = parse(&config(
        branches_only,
        r#"["refs/tags/*", { preset = "branches-only" }, "refs/heads/main"]"#,
    ));
    let alice = id("alice");
    let may = |path: &str, name: &str| {
        let policy = policy_of(&c);
        let (_, grant) = policy.decide_write(&alice, &path.parse().unwrap()).unwrap();
        let update = gr_policy::access::RefChange::Update;
        grant.push.check(&name.parse().unwrap(), update).is_ok()
    };
    for path in ["/h/one", "/h/two", "/h/three"] {
        assert!(may(path, "refs/heads/feature"), "{path}");
        assert!(!may(path, "refs/heads/main"), "{path}");
        assert!(!may(path, "refs/heads/master"), "{path}");
    }
    assert!(may("/h/three", "refs/tags/v1"));
    assert!(!may("/h/one", "refs/tags/v1"));

    let fails = |presets: &str, push: &str, says: &str| {
        let error = try_parse(&config(presets, push)).unwrap_err().to_string();
        assert!(error.contains(says), "{error}");
    };
    let named = r#"{ preset = "branches-only" }"#;
    fails(
        branches_only,
        r#"{ preset = "nope" }"#,
        "there is no push preset \"nope\"",
    );
    fails(
        branches_only,
        r#"["refs/tags/*", { preset = "nope" }]"#,
        "repositories[1]: push[1]: there is no push preset \"nope\"",
    );
    fails(
        "branches-only = []",
        named,
        "push_presets.branches-only is empty",
    );
    fails(
        r#"branches-only = ["refs/heads/*", { refs = [] }]"#,
        named,
        "push_presets.branches-only[1]: refs is empty",
    );
    // A preset is made of entries of its own.
    let nested = format!("{branches_only}\nother = [{{ preset = \"branches-only\" }}]");
    fails(
        &nested,
        named,
        "push_presets.other[0]: a preset's entries name no other preset",
    );
    // A preset whose entries are all read-only lets nothing through, as a list of them.
    fails(
        r#"branches-only = [{ refs = ["refs/heads/*"], readonly = true }]"#,
        "true",
        "every entry of push is read-only",
    );
    // A preset is named in a table, and a list of one string names none.
    assert!(try_parse(&config(branches_only, r#"[["branches-only"]]"#)).is_err());
    // An entry is a preset or refs, not both.
    assert!(
        try_parse(&config(
            branches_only,
            r#"[{ preset = "branches-only", refs = ["refs/tags/*"] }]"#
        ))
        .is_err()
    );
}

#[test]
fn what_a_rule_allowed_is_no_longer_said_in_one_word() {
    let rule = |key: &str| {
        indoc::formatdoc! {r#"
            [identities]
            a = []
            [upstream_credentials]
            c = [{{ agent = "*" }}]
            [[repositories]]
            identities = ["a"]
            url = "git@h.example:x"
            upstream_credential = "c"
            {key}"#}
    };
    for (key, name) in [
        ("allow = \"rw\"", "allow"),
        ("push_refs = [\"refs/heads/*\"]", "push_refs"),
        ("allow_delete = true", "allow_delete"),
    ] {
        let message = try_parse(&rule(key)).unwrap_err().to_string();
        assert!(
            message.starts_with(&format!(
                "repositories[0]: `{name}` is no longer a key of a rule"
            )) && message.contains("push = true")
                && message.contains("fetch = false"),
            "{message}"
        );
    }
}

#[test]
fn how_paths_count_is_no_longer_said_per_host() {
    for key in [
        "case = \"insensitive\"",
        "leading_slash = \"ignored\"",
        "git_suffix = \"ignored\"",
    ] {
        let error = try_parse(&format!("[hosts.\"github.com\"]\n{key}")).unwrap_err();
        let name = key.split(' ').next().unwrap();
        let message = error.to_string();
        assert!(
            message.starts_with(&format!(
                "hosts.\"github.com\": `{name}` is no longer set under [hosts]"
            )) && message.contains("mode = \"forge\""),
            "{message}"
        );
    }
}

#[test]
fn ipv6_hosts_are_one_host_however_spelled() {
    let c = parse(indoc::indoc! {r#"
        [[upstream_paths]]
        url = "git@[2001:db8::0:1]:**"
        mode = "filesystem"
        case = "sensitive"
    "#});
    let url: gr_repo_url::Url = "git@[2001:0db8::1]:a/b".parse().unwrap();
    assert_eq!(
        policy_of(&c).match_options(&url).unwrap().case,
        gr_repo_url::glob::Case::Sensitive
    );
}

#[test]
fn home_paths() {
    let c = parse("known_hosts = \"~/.ssh/known_hosts\"\naudit_log = \"logs/audit.jsonl\"");
    assert_eq!(
        c.known_hosts.as_ref().map(at),
        Some("/home/user/.ssh/known_hosts".into())
    );
    assert_eq!(
        c.audit_log.as_ref().map(at),
        Some(base().join("logs/audit.jsonl"))
    );

    let c = parse("known_hosts = \"~/kh\"");
    let homeless = gr_config::Bases {
        dir: base().to_owned(),
        home: None,
    };
    assert_eq!(
        c.known_hosts.as_ref().map(|path| homeless.resolve(path)),
        Some(base().join("~/kh"))
    );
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
    assert!(try_parse(&rule("")).is_ok());
    let several = rule("push = true").replace(
        "url = \"git@h.example:x/y\"",
        "urls = [\"git@h.example:x/y\", \"git@h.example:x/z\"]",
    );
    assert!(try_parse(&several).is_ok(), "{several}");
    for good in [
        "push = true",
        "push = false",
        "fetch = false\npush = true",
        "push = [\"refs/heads/*\"]",
        "push = [\"refs/heads/a/*\", { refs = [\"refs/tags/*\"], delete = false }]",
        "push = [{ refs = [\"refs/heads/*\"], write = false }]",
        "push = [{ refs = [\"refs/heads/main\"], readonly = true }, \"refs/heads/*\"]",
        "push = [{ refs = [\"refs/heads/main\"], readonly = false, delete = false }]",
        "push = [{ refs = [\"refs/heads/*\"], create = false, update = false }]",
    ] {
        assert!(try_parse(&rule(good)).is_ok(), "{good}");
    }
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
        // A rule that allows nothing.
        rule("fetch = false"),
        rule("fetch = false\npush = false"),
        // The repositories a rule is for are said in one key or the other.
        rule("").replace("url = \"git@h.example:x/y\"", ""),
        rule("urls = [\"git@h.example:x/z\"]"),
        rule("").replace("url = \"git@h.example:x/y\"", "urls = []"),
        rule("").replace(
            "url = \"git@h.example:x/y\"",
            "urls = [\"git@h.example:x/y\", \"nope\"]",
        ),
        rule("").replace(
            "url = \"git@h.example:x/y\"",
            "urls = \"git@h.example:x/y\"",
        ),
        // What a push may change.
        rule("push = []"),
        rule("push = [\"\"]"),
        rule("push = [{ refs = [] }]"),
        rule("push = [{ refs = [\"refs/heads/*\"], write = true, create = false }]"),
        rule("push = [{ refs = [\"refs/heads/*\"], write = false, update = true }]"),
        rule("push = [{ refs = [\"refs/heads/*\"], write = false, delete = false }]"),
        rule("push = [{ refs = [\"refs/heads/*\"], force = true }]"),
        // Read-only is said in place of what a push may do, and of something a push may do.
        rule("push = [{ refs = [\"refs/heads/*\"], readonly = true, delete = false }]"),
        rule("push = [{ refs = [\"refs/heads/*\"], readonly = true, write = true }]"),
        rule("push = [{ refs = [\"refs/heads/*\"], readonly = true }]"),
        rule(
            "push = [{ refs = [\"refs/heads/*\"], create = false, update = false, delete = false }]",
        ),
        rule("push = \"refs/heads/*\""),
        // The keys that said it before.
        rule("allow = \"ro\""),
        rule("allow = \"rw\""),
        rule("push_refs = [\"refs/heads/*\"]"),
        rule("allow_delete = true"),
        rule("").replace("identities = [\"a\"]", "identities = []"),
        rule("").replace("identities = [\"a\"]", "identities = [\"b\"]"),
        rule("").replace("upstream_credential = \"c\"", "upstream_credential = \"d\""),
        rule("").replace("git@h.example:x/y", "git@h.example:x/**/y"),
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
        error.to_string().contains("2 | keys = [\"nope\"]")
            && error.to_string().contains("\ninvalid public key: "),
        "{error}"
    );
    let error = try_parse("[hosts.h]\n[hosts.H]").unwrap_err();
    assert_eq!(
        error.to_string(),
        "hosts.\"h\": h has another entry, spelled differently"
    );
}

#[test]
fn an_empty_path_is_none() {
    // Joined to the configuration's directory, an empty path would be the directory itself.
    // It is refused as it is read, where it is.
    for text in [
        "audit_log = \"\"",
        "known_hosts = \"\"",
        "agent = \"\"",
        "host_keys = [\"k\", \"\"]",
    ] {
        let error = try_parse(text).unwrap_err().to_string();
        assert!(
            error.contains(&format!("1 | {text}")) && error.contains("\nthe path is empty"),
            "{text}: {error}"
        );
    }
    // The control socket is a path or a yes or no, and what is neither is told so.
    let error = try_parse("control_socket = \"\"").unwrap_err().to_string();
    assert!(
        error.contains("true, false, or a path, which isn't empty"),
        "{error}"
    );
    let credential = "[upstream_credentials]\nme = [{ key_file = \"\" }]";
    let error = try_parse(credential).unwrap_err().to_string();
    assert!(
        error.contains("2 | me = [{ key_file = \"\" }]") && error.contains("\nthe path is empty"),
        "{error}"
    );
}

#[test]
fn pageant_is_an_agent_on_windows_only() {
    let parsed = try_parse("agent = \"pageant\"");
    if cfg!(windows) {
        let agent = parsed.unwrap().agent;
        assert_eq!(agent, Some(gr_config::Agent::Pageant));
    } else {
        let error = parsed.unwrap_err().to_string();
        assert!(
            error.contains("1 | agent = \"pageant\"")
                && error.contains("\nPageant is an agent on Windows only"),
            "{error}"
        );
    }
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

/// The entries a file of rules for `repositories` and includes of `includes` holds.
fn entries_of(text: &str) -> Vec<gr_config::repositories::RepositoryEntry> {
    let file: gr_config::repositories::RepositoriesFile = toml::from_str(text).unwrap();
    file.repositories
}

/// A file at `path`, told from others by its path, as a walk is handed it.
fn read_as(path: &str, text: &str) -> crate::include_repositories::Read {
    crate::include_repositories::Read {
        path: path.into(),
        identity: path.into(),
        entries: entries_of(text),
    }
}

#[test]
fn included_files_are_wanted_together_and_taken_in_any_order() {
    let rule = |repository: &str| {
        indoc::formatdoc! {r#"
            [[repositories]]
            identities = ["alice"]
            url = "git@github.com:org/{repository}"
            upstream_credential = "me"
        "#}
    };
    let include = |files: &str| {
        indoc::formatdoc! {"
            [[repositories]]
            include = {files}
        "}
    };
    let config = format!(
        "{}{}{}",
        rule("first"),
        include(r#"["a", "b"]"#),
        rule("last")
    );
    let config: gr_config::FileConfig = toml::from_str(&config).unwrap();
    let start = || {
        crate::include_repositories::Walk::start(config.clone(), "config".into(), "config".into())
    };

    // Both files of the entry are wanted at once, and what the later one holds is taken
    // first: the rules are in the order they are written all the same.
    let mut walk = start();
    let mut wanted = walk.wanted();
    let named: Vec<_> = wanted.iter().map(|wanted| wanted.named.as_str()).collect();
    assert_eq!(named, ["a", "b"]);
    assert_eq!(walk.wanted(), []);
    let b = wanted.pop().unwrap();
    let a = wanted.pop().unwrap();
    assert_eq!(
        (a.index, a.from.as_path()),
        (1, std::path::Path::new("config"))
    );
    walk.supply(b.ticket, read_as("b", &rule("b1"))).unwrap();
    let nested = format!("{}{}", include(r#""c""#), rule("a1"));
    walk.supply(a.ticket, read_as("a", &nested)).unwrap();
    // A file that is handed over wants what it includes.
    let mut wanted = walk.wanted();
    let c = wanted.pop().unwrap();
    assert_eq!(
        (c.named.as_str(), c.from.as_path()),
        ("c", std::path::Path::new("a"))
    );
    walk.supply(c.ticket, read_as("c", &rule("c1"))).unwrap();
    let file = walk.finish().unwrap();
    let mut urls = Vec::new();
    let mut left = vec![file.repositories];
    while let Some(entries) = left.pop() {
        let mut entries = entries.into_iter();
        for entry in entries.by_ref() {
            match entry {
                gr_config::repositories::RepositoryEntry::Rule(rule) => {
                    urls.push(rule.url.as_ref().unwrap().to_string())
                }
                gr_config::repositories::RepositoryEntry::Include(included) => {
                    // What is after the entry is looked at after what it includes.
                    left.push(entries.collect());
                    let files = included.0.into_iter().rev();
                    left.extend(files.map(|file| file.held));
                    break;
                }
            }
        }
    }
    let names: Vec<_> = urls
        .iter()
        .map(|url| url.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(names, ["first", "c1", "a1", "b1", "last"]);

    // A walk that is ended early says how much it still wants.
    let mut walk = start();
    let mut wanted = walk.wanted();
    wanted.pop();
    let a = wanted.pop().unwrap();
    walk.supply(a.ticket, read_as("a", &include(r#"["c", "d"]"#)))
        .unwrap();
    assert_eq!(
        walk.finish(),
        Err(crate::include_repositories::Error::Unfinished(3))
    );

    // A file that leads to itself is refused, and so is one too deep.
    let mut walk = start();
    let a = walk.wanted().remove(0);
    walk.supply(a.ticket, read_as("a", &include(r#""x""#)))
        .unwrap();
    let x = walk.wanted().remove(0);
    let error = walk.supply(x.ticket, read_as("config", "")).unwrap_err();
    assert_eq!(
        error.to_string(),
        "a file includes itself: config includes a includes config"
    );
    let mut walk = start();
    let mut depth = 0;
    let error = loop {
        let next = walk.wanted().remove(0);
        depth += 1;
        let file = read_as(&format!("f{depth}"), &include(r#""next""#));
        if let Err(error) = walk.supply(next.ticket, file) {
            break error;
        }
    };
    assert_eq!(depth, crate::include_repositories::MAX_DEPTH + 1);
    assert!(
        matches!(error, crate::include_repositories::Error::TooDeep(_)),
        "{error}"
    );
}

#[test]
fn what_is_wrong_with_a_value_is_said_at_its_key_as_it_is_read() {
    let wrong = |rule: &str| {
        let text = indoc::formatdoc! {r#"
            [identities]
            alice = []
            [upstream_credentials]
            me = [{{ agent = "*" }}]
            [[repositories]]
            identities = ["alice"]
            upstream_credential = "me"
            {rule}
        "#};
        try_parse(&text).unwrap_err().to_string()
    };
    let says = |rule: &str, expected: &str| {
        let error = wrong(rule);
        assert!(error.contains(expected), "{rule}: {error}");
    };
    // A value that is text for something is read as that, so what is wrong with the text is
    // said where the text is, with the key it is at and its place in a list.
    says(r#"url = "nonsense""#, "\nurl: expected user@host:path");
    says(
        r#"urls = ["git@h:a", "nonsense"]"#,
        "\nurls[1]: expected user@host:path",
    );
    // And so it is inside what `push` can be, each form of which is told from the others.
    says(
        "url = \"git@h:a\"\npush = [{ refs = [\"ok\"], force = false }]",
        "\npush[0]: force: unknown field `force`",
    );
    says(
        "url = \"git@h:a\"\npush = [\"refs/heads/*\", \"\"]",
        "\npush[1]: ",
    );
    says(
        "url = \"git@h:a\"\npush = [{ refs = [\"refs/heads/*\", \"\"] }]",
        "\npush[0]: refs[1]: ",
    );
    says(r#"ulr = "git@h:a""#, "\nulr: unknown field `ulr`");
    let error = try_parse("[identities]\n\"bad name\" = []\n").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("invalid identity name \"bad name\""),
        "{error}"
    );
}
