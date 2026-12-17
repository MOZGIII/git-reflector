//! Tests of finding and parsing configuration files.

/// A client key.
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice";

/// One configuration that uses every kind of value, in TOML.
fn toml_text() -> String {
    format!(
        r#"
listen = "127.0.0.1:2200"
audit_log = "audit.jsonl"

[identities]
alice = ["{KEY}"]

[upstream_credentials]
me = [{{ agent = "*" }}, {{ key_file = "deploy" }}]

[hosts."github.com"]
case = "insensitive"
leading_slash = "ignored"

[[rewrites]]
path = "/github/*"
url = "git@github.com:*"

[[repositories]]
identities = ["alice"]
url = "git@github.com:org/*"
allow = "rw"
push_refs = ["refs/heads/agent/*"]
allow_delete = true
upstream_credential = "me"
"#
    )
}

/// The same configuration in JSON.
fn json_text() -> String {
    format!(
        r#"{{
  "listen": "127.0.0.1:2200",
  "audit_log": "audit.jsonl",
  "identities": {{ "alice": ["{KEY}"] }},
  "upstream_credentials": {{ "me": [{{ "agent": "*" }}, {{ "key_file": "deploy" }}] }},
  "hosts": {{ "github.com": {{ "case": "insensitive", "leading_slash": "ignored" }} }},
  "rewrites": [{{ "path": "/github/*", "url": "git@github.com:*" }}],
  "repositories": [
    {{
      "identities": ["alice"],
      "url": "git@github.com:org/*",
      "allow": "rw",
      "push_refs": ["refs/heads/agent/*"],
      "allow_delete": true,
      "upstream_credential": "me"
    }}
  ]
}}"#
    )
}

/// The same configuration in JSONC, with comments and trailing commas.
fn jsonc_text() -> String {
    format!(
        r#"// The reflector's configuration.
{{
  "listen": "127.0.0.1:2200",
  "audit_log": "audit.jsonl", /* relative to this file */
  "identities": {{ "alice": ["{KEY}",], }},
  "upstream_credentials": {{
    // The agent first, then a key file.
    "me": [{{ "agent": "*" }}, {{ "key_file": "deploy" }},],
  }},
  "hosts": {{ "github.com": {{ "case": "insensitive", "leading_slash": "ignored", }}, }},
  "rewrites": [{{ "path": "/github/*", "url": "git@github.com:*" }},],
  "repositories": [
    {{
      "identities": ["alice"],
      "url": "git@github.com:org/*",
      "allow": "rw",
      "push_refs": ["refs/heads/agent/*"],
      "allow_delete": true,
      "upstream_credential": "me",
    }},
  ],
}}"#
    )
}

/// The same configuration in YAML.
fn yaml_text() -> String {
    format!(
        r#"# The reflector's configuration.
listen: "127.0.0.1:2200"
audit_log: audit.jsonl
identities:
  alice:
    - "{KEY}"
upstream_credentials:
  me:
    - agent: "*"
    - key_file: deploy
hosts:
  github.com:
    case: insensitive
    leading_slash: ignored
rewrites:
  - path: /github/*
    url: "git@github.com:*"
repositories:
  - identities: [alice]
    url: "git@github.com:org/*"
    allow: rw
    push_refs: ["refs/heads/agent/*"]
    allow_delete: true
    upstream_credential: me
"#
    )
}

/// Paths that resolve relative paths against `/etc/x`, with no home directory.
fn paths() -> git_reflector_config::Paths<'static> {
    git_reflector_config::Paths {
        dir: std::path::Path::new("/etc/x"),
        home: None,
    }
}

#[test]
fn every_format_reads_the_same_configuration() {
    let expected = super::Format::Toml.parse(&toml_text()).unwrap();
    for (format, text) in [
        (super::Format::Jsonc, json_text()),
        (super::Format::Jsonc, jsonc_text()),
        (super::Format::Yaml, yaml_text()),
    ] {
        let file = format
            .parse(&text)
            .unwrap_or_else(|e| panic!("{format:?}: {e}"));
        assert_eq!(file, expected, "{format:?}");
    }
    let config = git_reflector_config::Config::check(expected, paths()).unwrap();
    assert_eq!(config.policy.access.len(), 1);
}

#[test]
fn json_files_take_comments_too() {
    let text = format!("// a comment\n{}", json_text());
    assert!(super::Format::Jsonc.parse(&text).is_ok());
}

#[test]
fn jsonc_adds_only_comments_and_trailing_commas() {
    assert!(
        super::Format::Jsonc
            .parse(r#"{ "listen": "127.0.0.1:2200", }"#)
            .is_ok()
    );
    for text in [
        r#"{ listen: "127.0.0.1:2200" }"#,
        r#"{ 'listen': '127.0.0.1:2200' }"#,
        r#"{ "identities": { "a": [] } "listen": "127.0.0.1:2200" }"#,
    ] {
        assert!(super::Format::Jsonc.parse(text).is_err(), "{text}");
    }
}

#[test]
fn every_format_rejects_unknown_fields() {
    for (format, text) in [
        (super::Format::Jsonc, r#"{ "bogus": 1 }"#),
        (super::Format::Toml, "bogus = 1"),
        (super::Format::Yaml, "bogus: 1"),
    ] {
        assert!(format.parse(text).is_err(), "{format:?}");
    }
}

#[test]
fn formats_from_extensions() {
    let format = |name: &str| super::Format::from_path(std::path::Path::new(name));
    assert_eq!(format("a/config.json"), Some(super::Format::Jsonc));
    assert_eq!(format("config.jsonc"), Some(super::Format::Jsonc));
    assert_eq!(format("config.toml"), Some(super::Format::Toml));
    assert_eq!(format("config.yaml"), Some(super::Format::Yaml));
    assert_eq!(format("config.YML"), Some(super::Format::Yaml));
    assert_eq!(format("config.ini"), None);
    assert_eq!(format("config"), None);
}

/// An empty directory of its own for a test.
fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "git-reflector-config-loader-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn locates_files_in_order() {
    let dir = temp_dir("locate");
    assert_eq!(super::locate(&dir), None);

    // A directory with the right name isn't a configuration file.
    std::fs::create_dir(dir.join("config.json")).unwrap();
    for name in ["config.jsonc", "config.yml"] {
        std::fs::write(dir.join(name), "").unwrap();
    }
    assert_eq!(
        super::locate(&dir),
        Some(super::LocatedFile {
            path: dir.join("config.yml"),
            shadowed: vec![dir.join("config.jsonc")],
        })
    );

    for name in ["config.yaml", "config.toml"] {
        std::fs::write(dir.join(name), "").unwrap();
    }
    assert_eq!(
        super::locate(&dir),
        Some(super::LocatedFile {
            path: dir.join("config.toml"),
            shadowed: ["config.yaml", "config.yml", "config.jsonc"]
                .iter()
                .map(|name| dir.join(name))
                .collect(),
        })
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn loads_by_extension() {
    let dir = temp_dir("load");
    let yaml = dir.join("config.yaml");
    std::fs::write(&yaml, yaml_text()).unwrap();
    let config = super::load(&yaml).unwrap();
    assert_eq!(config.audit_log, Some(dir.join("audit.jsonl")));

    let unknown = dir.join("config.ini");
    std::fs::write(&unknown, toml_text()).unwrap();
    assert!(matches!(
        super::load(&unknown),
        Err(super::LoadError::Text(
            super::TextError::UnknownFormat { .. }
        ))
    ));

    // The extension decides the format, so TOML in a .json file is an error.
    let wrong = dir.join("config.json");
    std::fs::write(&wrong, toml_text()).unwrap();
    assert!(matches!(
        super::load(&wrong),
        Err(super::LoadError::Text(super::TextError::Parse { .. }))
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn starter_config() {
    let file = super::Format::Toml.parse(super::STARTER).unwrap();
    let config = git_reflector_config::Config::check(file, paths()).unwrap();
    assert_eq!(super::warnings(&config), []);
    assert_eq!(config.upstream_host_keys.len(), 3);
    assert_eq!(config.policy.hosts.len(), 3);
    assert_eq!(config.policy.rewrites.len(), 2);
    assert_eq!(
        super::Format::from_path(std::path::Path::new(super::STARTER_FILE_NAME)),
        Some(super::Format::Toml)
    );
}

#[test]
fn warns_about_missing_key_files() {
    let dir = temp_dir("warnings");
    std::fs::write(dir.join("present"), "").unwrap();
    let text = r#"
[upstream_credentials]
c = [{ key_file = "present" }, { key_file = "missing" }]

[[repositories]]
identities = ["alice"]
url = "git@h.example:x"
allow = "ro"
upstream_credential = "c"

[identities]
alice = []
"#;
    let path = dir.join("config.toml");
    std::fs::write(&path, text).unwrap();
    let config = super::load(&path).unwrap();
    assert_eq!(
        super::warnings(&config),
        [
            super::LoadWarning::Config(git_reflector_config::Warning::IdentityWithoutKeys(
                "alice".parse().unwrap()
            )),
            super::LoadWarning::MissingKeyFile {
                name: "c".parse().unwrap(),
                index: 1,
                path: dir.join("missing"),
            },
        ]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
