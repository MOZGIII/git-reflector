//! Tests of configuration checking.

/// A client key.
const K1: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl vm1";

/// Another client key.
const K2: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf vm2";

/// A SHA-256 key fingerprint.
const FP: &str = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";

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
agent = "pageant"

[identities]
vm1 = ["{K1}"]
vm2 = ["{K2}"]
spare = []

[upstream_credentials]
me = [{{ agent = "{FP}" }}, {{ agent = "*" }}]
dep = [{{ key_file = "/nonexistent/key", passphrase_env = "DEP_PASS" }}]
idle = [{{ agent = "*" }}]

[hosts."GitHub.com"]
case = "insensitive"
leading_slash = "ignored"

[hosts."git.example"]
keys = ["{K1}"]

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
identities = ["vm1"]
url = "git@github.com:myorg/backend"
allow = "rw"
upstream_credential = "me"
push_refs = ["refs/heads/agent/*"]

[[repositories]]
identities = ["vm1", "vm2"]
url = "git@github.com:myorg/*"
allow = "ro"
upstream_credential = "dep"
"#
    )
}

/// Parses `text`, which the test expects to be valid.
fn parse(text: &str) -> crate::Config {
    crate::Config::parse(text, base()).unwrap()
}

/// Parses `s`, which the test expects to be valid.
fn id(s: &str) -> git_reflector_policy::IdentityName {
    s.parse().unwrap()
}

#[test]
fn full_config() {
    let c = parse(&full());
    assert_eq!(c.listen, "0.0.0.0:2200".parse().unwrap());
    assert_eq!(c.host_key, base().join("host_ed25519_key"));
    assert_eq!(c.audit_log, Some(base().join("audit.jsonl")));
    assert_eq!(c.agent, Some(crate::AgentLocation::Pageant));
    assert_eq!(c.identities.len(), 3);
    assert_eq!(c.credentials.len(), 3);
    assert_eq!(c.policy.rewrites.len(), 3);
    assert_eq!(c.policy.access.len(), 2);

    let github: git_reflector_repo::Host = "github.com".parse().unwrap();
    assert_eq!(
        c.policy.match_options(&github).case,
        git_reflector_repo::glob::Case::Insensitive
    );
    let example: git_reflector_repo::Host = "git.example".parse().unwrap();
    assert_eq!(c.host_keys[&example].len(), 1);
    assert!(!c.host_keys.contains_key(&github));

    let backend = c.policy.resolve("/github/MyOrg/backend").unwrap();
    let grant = c.policy.authorize_write(&id("vm1"), &backend).unwrap();
    assert_eq!(grant.rule.upstream_credential.name.as_str(), "me");
    assert!(
        grant
            .push
            .check("refs/heads/main", git_reflector_policy::RefChange::Set)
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
        [crate::Credential::KeyFile(crate::KeyFile {
            path: "/nonexistent/key".into(),
            passphrase_env: Some("DEP_PASS".to_owned()),
        })]
    );
    let me = &c.credentials[&"me".parse().unwrap()].credentials;
    assert_eq!(me.len().get(), 2);
    assert_eq!(
        me[1],
        crate::Credential::Agent(crate::AgentKey::Any),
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
    assert!(warnings.contains(&crate::Warning::MissingKeyFile {
        name: "dep".parse().unwrap(),
        index: 0,
        path: "/nonexistent/key".into(),
    }));
    assert_eq!(warnings.len(), 4, "{warnings:?}");

    let no_rules = parse(&format!("[identities]\nvm1 = [\"{K1}\"]"));
    assert_eq!(no_rules.warnings(), [crate::Warning::NoAccessRules]);
}

#[test]
fn starter_config() {
    let c = parse(crate::STARTER);
    assert_eq!(c.warnings(), []);
    assert_eq!(c.host_keys.len(), 3);
    assert_eq!(c.policy.hosts.len(), 3);
    assert_eq!(c.policy.rewrites.len(), 2);
}

#[test]
fn home_paths() {
    let c = parse("known_hosts = \"~/.ssh/known_hosts\"");
    if let Some(home) = dirs::home_dir() {
        assert_eq!(c.known_hosts, Some(home.join(".ssh/known_hosts")));
    }
}

#[test]
fn rejects_bad_configs() {
    let rule = |extra: &str| {
        format!(
            "[identities]\na = [\"{K1}\"]\n[upstream_credentials]\nc = [{{ agent = \"*\" }}]\n\
             [[repositories]]\nidentities = [\"a\"]\nurl = \"git@h.example:x/y\"\n\
             upstream_credential = \"c\"\n{extra}"
        )
    };
    assert!(crate::Config::parse(&rule("allow = \"ro\""), base()).is_ok());
    let bad = [
        // Shape.
        "default_credential = \"x\"".to_owned(),
        "listen = \"localhost\"".to_owned(),
        // Identities.
        format!("[identities]\n\"-a\" = [\"{K1}\"]"),
        "[identities]\na = [\"ssh-ed25519 nope\"]".to_owned(),
        format!("[identities]\na = [\"{K1}\"]\nb = [\"{K1}\"]"),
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
        rule("allow = \"maybe\""),
        rule("allow = \"ro\"").replace("identities = [\"a\"]", "identities = []"),
        rule("allow = \"ro\"").replace("identities = [\"a\"]", "identities = [\"b\"]"),
        rule("allow = \"ro\"")
            .replace("upstream_credential = \"c\"", "upstream_credential = \"d\""),
        rule("allow = \"ro\"").replace("git@h.example:x/y", "git@h.example:x/**/y"),
    ];
    for text in bad {
        assert!(crate::Config::parse(&text, base()).is_err(), "{text}");
    }
}

#[test]
fn credential_errors_name_the_entry() {
    let text = "[upstream_credentials]\nx = [{ agent = \"*\" }, { agent = \"nope\" }]";
    let error = crate::Config::parse(text, base()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "upstream_credentials.x[1]: `agent` must be \"*\" or a \"SHA256:...\" fingerprint, not \"nope\""
    );
    let error = crate::Config::parse("[upstream_credentials]\nx = []", base()).unwrap_err();
    assert_eq!(error.to_string(), "upstream_credentials.x is empty");
}

#[test]
fn host_errors_name_the_entry() {
    let error =
        crate::Config::parse("[hosts.\"git.example\"]\nkeys = [\"nope\"]", base()).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("hosts.\"git.example\": invalid host key: "),
        "{error}"
    );
    let error = crate::Config::parse("[hosts.h]\n[hosts.H]", base()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "hosts.\"h\": h has another entry, spelled in another case"
    );
}

#[test]
fn error_messages_name_the_entry() {
    let text = "[[rewrites]]\npath = \"/a\"\nurl = \"git@h:x\"\n\
                [[rewrites]]\npath = \"/g/*\"\nurl = \"git@github.com:org\"";
    let error = crate::Config::parse(text, base()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "rewrites[1]: path ends in `*`, so url must too, as in `git@github.com:*`"
    );
}
