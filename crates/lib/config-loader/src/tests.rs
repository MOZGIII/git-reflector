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

[[upstream_paths]]
url = "git@github.com:**"
mode = "forge"

[[rewrites]]
path = "/github/*"
url = "git@github.com:*"

[[repositories]]
identities = ["alice"]
url = "git@github.com:org/*"
push = ["refs/heads/agent/*"]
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
  "upstream_paths": [{{ "url": "git@github.com:**", "mode": "forge" }}],
  "rewrites": [{{ "path": "/github/*", "url": "git@github.com:*" }}],
  "repositories": [
    {{
      "identities": ["alice"],
      "url": "git@github.com:org/*",
      "push": ["refs/heads/agent/*"],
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
  "upstream_paths": [{{ "url": "git@github.com:**", "mode": "forge", }},],
  "rewrites": [{{ "path": "/github/*", "url": "git@github.com:*" }},],
  "repositories": [
    {{
      "identities": ["alice"],
      "url": "git@github.com:org/*",
      "push": ["refs/heads/agent/*"],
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
upstream_paths:
  - url: "git@github.com:**"
    mode: forge
rewrites:
  - path: /github/*
    url: "git@github.com:*"
repositories:
  - identities: [alice]
    url: "git@github.com:org/*"
    push: ["refs/heads/agent/*"]
    upstream_credential: me
"#
    )
}

/// Loads the configuration at `path` as a command would: with what its rules name looked up.
fn load_checked(path: &std::path::Path) -> Result<super::Loaded, String> {
    let loaded = super::load(path).map_err(|error| error.to_string())?;
    gr_policy_bringup::policy(&loaded.config, gr_policy_bringup::by_name(&loaded.config))
        .map_err(|error| error.to_string())?;
    Ok(loaded)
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
    let build = gr_config_build::Build::start(expected, "config".into(), "config".into());
    let config = build.finish().unwrap().config;
    assert_eq!(config.repositories.len(), 1);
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
fn an_explicit_null_is_refused() {
    // An empty value in YAML, or `null` in JSONC, is no way to leave a field out: `push`
    // left without its list would otherwise allow every ref.
    let yaml = indoc::indoc! {"
        repositories:
          - identities: [a]
            url: git@h.example:x
            upstream_credential: c
            push:
              # - refs/heads/ci/*
    "};
    let jsonc = r#"{ "audit_log": null }"#;
    assert!(super::Format::Yaml.parse(yaml).is_err());
    assert!(super::Format::Jsonc.parse(jsonc).is_err());
    assert!(super::Format::Yaml.parse("audit_log:\n").is_err());
}

#[test]
fn jsonc_refuses_a_key_twice() {
    let text = r#"{ "hosts": { "github.com": { "keys": [] }, "github.com": {} } }"#;
    match super::Format::Jsonc.parse(text) {
        Err(super::ParseError::JsoncDuplicateKey(key)) => assert_eq!(key, "hosts.github.com"),
        other => panic!("{other:?}"),
    }
    let nested = r#"{ "repositories": [{ "url": "a", "url": "b" }] }"#;
    assert!(matches!(
        super::Format::Jsonc.parse(nested),
        Err(super::ParseError::JsoncDuplicateKey(key)) if key == "repositories[0].url"
    ));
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
    let dir = std::env::temp_dir().join(format!("gr-config-loader-{}-{name}", std::process::id()));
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
fn a_configuration_is_looked_for_in_the_home_directory_first() {
    let home = || Some(std::path::PathBuf::from("/home/me"));
    let platform = || Some(std::path::PathBuf::from("/platform"));
    assert_eq!(
        super::dirs_of(home(), platform()),
        ["/home/me/.git-reflector", "/platform/git-reflector"].map(std::path::PathBuf::from)
    );
    assert_eq!(
        super::dirs_of(None, platform()),
        [std::path::PathBuf::from("/platform/git-reflector")]
    );
    assert_eq!(super::dirs_of(None, None), Vec::<std::path::PathBuf>::new());

    // The first directory that has a configuration file is the one, and what a later one has
    // is ignored, and said to be.
    let dir = temp_dir("locate-among");
    let (first, second) = (dir.join("first"), dir.join("second"));
    let dirs = [first.clone(), second.clone()];
    assert_eq!(super::locate_among(&dirs), None);
    std::fs::create_dir_all(&second).unwrap();
    std::fs::write(second.join("config.toml"), "").unwrap();
    let found = super::locate_among(&dirs).unwrap();
    assert_eq!(
        (found.path, found.shadowed),
        (second.join("config.toml"), vec![])
    );
    std::fs::create_dir_all(&first).unwrap();
    for name in ["config.yaml", "config.jsonc"] {
        std::fs::write(first.join(name), "").unwrap();
    }
    let found = super::locate_among(&dirs).unwrap();
    assert_eq!(found.path, first.join("config.yaml"));
    assert_eq!(
        found.shadowed,
        [first.join("config.jsonc"), second.join("config.toml")]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rules_of_included_files_go_where_the_entry_that_names_them_is() {
    let dir = temp_dir("include");
    std::fs::create_dir_all(dir.join("teams")).unwrap();
    let rule = |repository: &str| {
        indoc::formatdoc! {r#"
            [[repositories]]
            identities = ["alice"]
            url = "git@github.com:org/{repository}"
            upstream_credential = "me"
        "#}
    };
    let config = |entries: &str| {
        indoc::formatdoc! {r#"
            [identities]
            alice = ["{KEY}"]
            [upstream_credentials]
            me = [{{ agent = "*" }}]
            [[upstream_paths]]
            url = "git@github.com:**"
            mode = "forge"
            {entries}"#}
    };
    // One file, and then two in a list, in the three formats, between rules of its own.
    let (first, middle, last) = (rule("first"), rule("middle"), rule("last"));
    let entries = indoc::formatdoc! {r#"
        {first}[[repositories]]
        include = "teams/a.toml"
        {middle}[[repositories]]
        include = ["teams/b.yaml", "c.jsonc"]
        {last}"#};
    let path = dir.join("config.toml");
    std::fs::write(&path, config(&entries)).unwrap();
    std::fs::write(
        dir.join("teams/a.toml"),
        format!("{}{}", rule("a1"), rule("a2")),
    )
    .unwrap();
    let yaml = indoc::indoc! {r#"
        repositories:
          - identities: [alice]
            url: "git@github.com:org/b1"
            upstream_credential: me
    "#};
    std::fs::write(dir.join("teams/b.yaml"), yaml).unwrap();
    let jsonc = r#"{ "repositories": [ // one rule
        { "identities": ["alice"], "url": "git@github.com:org/c1", "upstream_credential": "me" },
    ] }"#;
    std::fs::write(dir.join("c.jsonc"), jsonc).unwrap();

    let built = load_checked(&path).unwrap();
    let loaded = &built.config;
    let urls: Vec<String> = loaded
        .repositories
        .iter()
        .map(|rule| rule.value.urls.first().to_string())
        .collect();
    let names: Vec<&str> = urls
        .iter()
        .map(|url| url.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(names, ["first", "a1", "a2", "middle", "b1", "c1", "last"]);
    assert_eq!(
        built.included_files,
        [
            dir.join("teams/a.toml"),
            dir.join("teams/b.yaml"),
            dir.join("c.jsonc")
        ]
    );
    // Each rule is known by where it is written.
    let origins: Vec<String> = loaded
        .repositories
        .iter()
        .map(|rule| rule.origin.to_string())
        .collect();
    assert_eq!(origins[0], "repositories[0]");
    assert_eq!(
        origins[2],
        format!(
            "repositories[1] of {}, which repositories[1] includes",
            dir.join("teams/a.toml").display()
        )
    );
    assert_eq!(origins[6], "repositories[4]");
    // Read as it is written, the file has what it includes with it.
    assert!(load_checked(&path).is_ok());

    // An entry that includes `included`, written as TOML says the value, and `more` after it.
    let fails = |included: &str, more: &str, says: &str| {
        let entry = indoc::formatdoc! {"
            [[repositories]]
            include = {included}
            {more}"};
        std::fs::write(&path, config(&entry)).unwrap();
        let error = load_checked(&path).unwrap_err();
        assert!(error.contains(says), "{error}");
    };
    fails(r#""teams/none.toml""#, "", "teams/none.toml");
    fails(r#""""#, "", "the path is empty");
    fails("[]", "", "failed to construct non-empty value");
    fails(
        r#""c.jsonc""#,
        r#"identities = ["alice"]"#,
        "`include` is the only key of a table that has it",
    );
    fails(r#""teams/a.ini""#, "", "teams/a.ini");
    // A rule of an included file that is wrong is named by its file.
    std::fs::write(
        dir.join("teams/a.toml"),
        rule("a1").replace("\"me\"", "\"nope\""),
    )
    .unwrap();
    fails(
        r#""teams/a.toml""#,
        "",
        "a.toml, which repositories[0] includes: unknown upstream_credential \"nope\"",
    );
    // An included file holds rules and nothing else.
    let identities = indoc::indoc! {"
        [identities]
        bob = []
    "};
    std::fs::write(dir.join("teams/a.toml"), identities).unwrap();
    fails(r#""teams/a.toml""#, "", "unknown field `identities`");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn included_files_include_others_to_a_depth() {
    let dir = temp_dir("nested");
    std::fs::create_dir_all(dir.join("teams/more")).unwrap();
    let rule = |repository: &str| {
        indoc::formatdoc! {r#"
            [[repositories]]
            identities = ["alice"]
            url = "git@github.com:org/{repository}"
            upstream_credential = "me"
        "#}
    };
    let include = |file: &str| {
        indoc::formatdoc! {r#"
            [[repositories]]
            include = "{file}"
        "#}
    };
    let path = dir.join("config.toml");
    let head = indoc::formatdoc! {r#"
        [identities]
        alice = ["{KEY}"]
        [upstream_credentials]
        me = [{{ agent = "*" }}]
        [[upstream_paths]]
        url = "git@github.com:**"
        mode = "forge"
    "#};
    let config = [
        head.clone(),
        rule("first"),
        include("teams/a.toml"),
        rule("last"),
    ]
    .concat();
    std::fs::write(&path, config).unwrap();
    // A file's includes are relative to that file, and its rules stay where its entry is.
    let a = format!("{}{}{}", rule("a1"), include("more/b.toml"), rule("a2"));
    std::fs::write(dir.join("teams/a.toml"), a).unwrap();
    std::fs::write(dir.join("teams/more/b.toml"), rule("b1")).unwrap();
    let built = load_checked(&path).unwrap();
    let loaded = &built.config;
    let names: Vec<String> = loaded
        .repositories
        .iter()
        .map(|rule| rule.value.urls.first().to_string())
        .map(|url| url.rsplit('/').next().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["first", "a1", "b1", "a2", "last"]);
    assert_eq!(
        built.included_files,
        [dir.join("teams/a.toml"), dir.join("teams/more/b.toml")]
    );
    // A rule is known by the file it is written in, however far in that is.
    assert_eq!(
        loaded.repositories[2].origin.to_string(),
        format!(
            "repositories[0] of {}, which repositories[1] includes",
            dir.join("teams/more/b.toml").display()
        )
    );
    // And a rule that is wrong there is named so.
    std::fs::write(
        dir.join("teams/more/b.toml"),
        rule("b1").replace("\"me\"", "\"nope\""),
    )
    .unwrap();
    let error = load_checked(&path).unwrap_err();
    assert!(
        error.contains("b.toml, which repositories[1] includes: unknown upstream_credential"),
        "{error}"
    );

    // A file that includes itself, by whatever path and through whatever others, is refused,
    // and the files that lead there are named.
    std::fs::write(dir.join("teams/more/b.toml"), include("../a.toml")).unwrap();
    let error = super::load(&path).unwrap_err().to_string();
    assert!(error.contains("a file includes itself: "), "{error}");
    assert!(
        error.contains("a.toml includes ") && error.ends_with("teams/more/../a.toml"),
        "{error}"
    );
    std::fs::write(dir.join("teams/a.toml"), include("../config.toml")).unwrap();
    let error = super::load(&path).unwrap_err().to_string();
    assert!(error.contains("a file includes itself: "), "{error}");

    // Includes go so many files deep and no deeper.
    let chain = |files: usize| {
        for file in 1..=files {
            let next = if file == files {
                rule("deepest")
            } else {
                include(&format!("{}.toml", file + 1))
            };
            std::fs::write(dir.join(format!("{file}.toml")), next).unwrap();
        }
        let config = [head.clone(), include("1.toml")].concat();
        std::fs::write(&path, config).unwrap();
        super::load(&path)
    };
    let deepest = chain(gr_config_build::MAX_DEPTH).unwrap();
    assert_eq!(deepest.config.repositories.len(), 1);
    assert_eq!(deepest.included_files.len(), gr_config_build::MAX_DEPTH);
    let error = chain(gr_config_build::MAX_DEPTH + 1)
        .unwrap_err()
        .to_string();
    assert!(error.contains("and these go deeper: "), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn loads_by_extension() {
    let dir = temp_dir("load");
    let yaml = dir.join("config.yaml");
    std::fs::write(&yaml, yaml_text()).unwrap();
    let loaded = super::load(&yaml).unwrap();
    let audit_log = loaded.config.audit_log.as_ref();
    assert_eq!(
        audit_log.map(|path| loaded.bases.resolve(path)),
        Some(dir.join("audit.jsonl"))
    );

    let unknown = dir.join("config.ini");
    std::fs::write(&unknown, toml_text()).unwrap();
    assert!(matches!(
        super::load(&unknown),
        Err(super::LoadError::Text(super::TextError::Parse(
            super::ParseTextError::UnknownFormat { .. }
        )))
    ));

    // The extension decides the format, so TOML in a .json file is an error.
    let wrong = dir.join("config.json");
    std::fs::write(&wrong, toml_text()).unwrap();
    assert!(matches!(
        super::load(&wrong),
        Err(super::LoadError::Text(super::TextError::Parse(
            super::ParseTextError::Parse { .. }
        )))
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What is wrong with a value is said with the key it is at and with where that is in the
/// text, in each format.
#[test]
fn an_error_names_its_key_and_its_place_in_each_format() {
    let toml = indoc::indoc! {r#"
        [[rewrites]]
        path = "/a"
        url = "git@h:x"
        [[rewrites]]
        path = "/g/*"
        url = "git@github.com:org"
    "#};
    let yaml = indoc::indoc! {r#"
        rewrites:
          - path: /a
            url: git@h:x
          - path: /g/*
            url: git@github.com:org
    "#};
    let jsonc = indoc::indoc! {r#"
        {
          "rewrites": [
            { "path": "/a", "url": "git@h:x" },
            { "path": "/g/*", "url": "git@github.com:org" }
          ]
        }
    "#};
    for (name, text) in [("c.toml", toml), ("c.yaml", yaml), ("c.jsonc", jsonc)] {
        let error = super::load_text(std::path::Path::new(name), text).unwrap_err();
        let error = error.to_string();
        assert!(
            error.contains(": rewrites[1]: ") && error.contains("so url must too"),
            "{error}"
        );
        // Each parser says where in the text in its own words.
        assert!(error.contains("line "), "{error}");
    }
}

/// A new key, as a line in OpenSSH form.
fn key_line(comment: &str) -> String {
    let key = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
    let line = key.public_key().to_openssh().unwrap();
    format!("{line} {comment}")
}

/// Identities have their keys in the configuration file, in files of keys of either kind, and
/// in files of identities, which name files of their own; they come together as one.
#[test]
fn identities_come_from_files_of_identities_and_of_keys() {
    let dir = temp_dir("identity-sources");
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    std::fs::create_dir_all(dir.join("teams")).unwrap();
    let keys: Vec<String> = (1..=8).map(|n| key_line(&format!("k{n}"))).collect();
    let k = |n: usize| keys[n - 1].as_str();
    let path = dir.join("config.toml");
    let config = indoc::formatdoc! {r#"
        identities_from = ["teams/ids.yaml"]
        [identities]
        alice = ["{k1}", {{ keys_from = ["keys/alice.pub", "keys/alice.json"] }}]
        carol = [{{ keys_from = "keys/carol.toml" }}]
    "#, k1 = k(1)};
    std::fs::write(&path, &config).unwrap();
    // A file as `authorized_keys` is one: a key to a line, with comments and empty lines.
    let listed = format!("# alice's laptop\n\n{}\n", k(2));
    std::fs::write(dir.join("keys/alice.pub"), listed).unwrap();
    // A list, in a format that has one at the top, and a table with `keys`, in any.
    std::fs::write(dir.join("keys/alice.json"), format!("[\"{}\"]", k(3))).unwrap();
    std::fs::write(
        dir.join("keys/carol.toml"),
        format!("keys = [\"{}\"]\n", k(4)),
    )
    .unwrap();
    // A file of identities, in another format, names files relative to itself, and has more
    // keys for an identity the configuration file has too.
    let ids = indoc::formatdoc! {r#"
        identities_from: more.toml
        identities:
          bob: ["{k5}", {{ keys_from: bob.yml }}]
          alice: ["{k6}", "{k1}"]
    "#, k5 = k(5), k6 = k(6), k1 = k(1)};
    std::fs::write(dir.join("teams/ids.yaml"), ids).unwrap();
    std::fs::write(dir.join("teams/bob.yml"), format!("keys: [\"{}\"]\n", k(7))).unwrap();
    let more = |key: &str| format!("[identities]\ndave = [\"{key}\"]\n");
    std::fs::write(dir.join("teams/more.toml"), more(k(8))).unwrap();

    let loaded = super::load(&path).unwrap();
    let of = |name: &str| -> Vec<String> {
        let keys = &loaded.config.identities[&name.parse::<gr_policy::IdentityName>().unwrap()];
        keys.iter().map(|key| key.comment().to_string()).collect()
    };
    // In the order they are named, and a key that is an identity's twice is its key once.
    assert_eq!(of("alice"), ["k1", "k2", "k3", "k6"]);
    assert_eq!(of("bob"), ["k5", "k7"]);
    assert_eq!(of("carol"), ["k4"]);
    assert_eq!(of("dave"), ["k8"]);
    assert_eq!(loaded.config.identities.len(), 4);
    // Every file is one whose change is a change to the configuration.
    let mut files: Vec<_> = loaded.included_files.iter().collect();
    files.sort();
    let mut expected: Vec<_> = [
        "keys/alice.json",
        "keys/alice.pub",
        "keys/carol.toml",
        "teams/bob.yml",
        "teams/ids.yaml",
        "teams/more.toml",
    ]
    .map(|file| dir.join(file))
    .into();
    expected.sort();
    assert_eq!(files, expected.iter().collect::<Vec<_>>());

    let fails = |says: &str| {
        let error = super::load(&path).unwrap_err().to_string();
        assert!(error.contains(says), "{says}: {error}");
    };
    // A key is of one identity, whichever files say it.
    std::fs::write(dir.join("teams/more.toml"), more(k(4))).unwrap();
    let error = super::load(&path).unwrap_err().to_string();
    let carol = format!(
        "is listed for carol in {}",
        dir.join("keys/carol.toml").display()
    );
    let dave = format!("and for dave in {}", dir.join("teams/more.toml").display());
    assert!(
        error.contains("the key SHA256:") && error.contains(&carol) && error.contains(&dave),
        "{error}"
    );
    // A file of identities holds identities and files of more, and nothing else.
    std::fs::write(dir.join("teams/more.toml"), "listen = \"127.0.0.1:1\"\n").unwrap();
    fails("unknown field `listen`");
    // One that leads back to itself is refused, unread.
    std::fs::write(
        dir.join("teams/more.toml"),
        "identities_from = \"ids.yaml\"\n",
    )
    .unwrap();
    fails("a file of identities names itself");
    std::fs::write(dir.join("teams/more.toml"), more(k(8))).unwrap();
    // A line with options before its key is no key here, and is said by its file and line.
    let with_options = format!("{}\ncommand=\"true\" {}\n", k(2), k(3));
    std::fs::write(dir.join("keys/alice.pub"), with_options).unwrap();
    let error = super::load(&path).unwrap_err().to_string();
    assert!(
        error.contains("alice.pub: line 2: ") && error.contains("no options before them"),
        "{error}"
    );
    // A file that is named and isn't there is said with the file that names it.
    std::fs::remove_file(dir.join("keys/alice.pub")).unwrap();
    let error = super::load(&path).unwrap_err().to_string();
    assert!(
        error.contains("alice.pub") && error.contains("config.toml names"),
        "{error}"
    );
    // A list of keys in a format with no list at the top is a table with `keys`.
    std::fs::write(dir.join("keys/alice.pub"), format!("{}\n", k(2))).unwrap();
    std::fs::write(dir.join("keys/carol.toml"), "key = []\n").unwrap();
    fails("unknown field `key`");
    std::fs::remove_dir_all(&dir).unwrap();
}
