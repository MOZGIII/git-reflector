//! Tests of editing the `repositories` of a file.

/// A rule for `identity` at the repository `name`, as JSON writes one.
fn rule(identity: &str, name: &str) -> serde_json::Map<String, serde_json::Value> {
    let rule = serde_json::json!({
        "identities": [identity],
        "url": format!("git@github.com:org/{name}"),
        "upstream_credential": "me",
    });
    match rule {
        serde_json::Value::Object(rule) => rule,
        _ => unreachable!("a rule is an object"),
    }
}

/// The repositories the rules of `text` are for, in the order it writes them, with `include`
/// for an entry that includes files.
fn names(format: crate::Format, text: &str) -> Vec<String> {
    let entries = super::entries(format, text).unwrap();
    let name = |entry: &serde_json::Value| match entry["url"].as_str() {
        Some(url) => url.rsplit('/').next().unwrap().to_owned(),
        None => "include".to_owned(),
    };
    entries.iter().map(name).collect()
}

/// A TOML file with rules under headers of their own, other tables between and after them,
/// and comments.
const TOML: &str = indoc::indoc! {r#"
    # The reflector.
    listen = "127.0.0.1:2222"

    # the first
    [[repositories]]
    identities = ["alice"]
    url = "git@github.com:org/one"  # one
    upstream_credential = "me"

    [limits]
    connections = 2

    # the files
    [[repositories]]
    include = "more.toml"

    [[repositories]]
    identities = ["alice"]
    url = "git@github.com:org/three"
    upstream_credential = "me"
    push = [{ refs = ["refs/heads/*"], delete = false }]

    [identities]
    alice = []
"#};

/// The same rules as JSONC writes them.
const JSONC: &str = indoc::indoc! {r#"
    // The reflector.
    {
      "listen": "127.0.0.1:2222",
      "repositories": [
        // the first
        { "identities": ["alice"], "url": "git@github.com:org/one", "upstream_credential": "me" }, // one
        // the files
        { "include": "more.toml" },
        {
          "identities": ["alice"],
          "url": "git@github.com:org/three",
          "upstream_credential": "me",
          "push": [{ "refs": ["refs/heads/*"], "delete": false }],
        },
      ],
      "limits": { "connections": 2 },
      "identities": { "alice": [] },
    }
"#};

/// The texts the tests edit, each in its format.
const TEXTS: [(crate::Format, &str); 2] =
    [(crate::Format::Toml, TOML), (crate::Format::Jsonc, JSONC)];

#[test]
fn entries_are_as_the_file_writes_them() {
    for (format, text) in TEXTS {
        let entries = super::entries(format, text).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0], serde_json::Value::Object(rule("alice", "one")));
        assert_eq!(entries[1], serde_json::json!({ "include": "more.toml" }));
        assert_eq!(entries[2]["push"][0]["delete"], false);
    }
    assert!(
        super::entries(crate::Format::Toml, "listen = \"x\"\n")
            .unwrap()
            .is_empty()
    );
    let yaml = "repositories:\n  - include: more.toml\n";
    assert_eq!(super::entries(crate::Format::Yaml, yaml).unwrap().len(), 1);
    for (format, text) in [
        (crate::Format::Toml, "repositories = 1\n"),
        (crate::Format::Jsonc, "[]"),
        (crate::Format::Toml, "repositories = \n"),
    ] {
        assert!(super::entries(format, text).is_err(), "{text}");
    }
}

#[test]
fn an_entry_is_put_in_at_any_place() {
    for (format, text) in TEXTS {
        for (index, order) in [
            (0, ["new", "one", "include", "three"]),
            (1, ["one", "new", "include", "three"]),
            (2, ["one", "include", "new", "three"]),
            (3, ["one", "include", "three", "new"]),
        ] {
            let insert = super::Change::Insert {
                index,
                entry: rule("bob", "new"),
            };
            let new = super::change_text(format, text, &insert).unwrap();
            assert_eq!(names(format, &new), order, "{new}");
            // The rest is as it was, comments included.
            for kept in ["The reflector.", "the first", " one", "the files", "limits"] {
                assert!(new.contains(kept), "{kept} is gone from:\n{new}");
            }
            let whole = format.parse(&new).unwrap();
            assert_eq!(whole.identities.0.len(), 1, "{new}");
        }
        let past = super::Change::Insert {
            index: 4,
            entry: rule("bob", "new"),
        };
        assert!(matches!(
            super::change_text(format, text, &past),
            Err(super::ChangeError::NoPlace { index: 4, len: 3 })
        ));
    }
}

#[test]
fn an_entry_is_written_in_the_order_one_is_by_hand() {
    let mut entry = rule("bob", "new");
    entry.insert("push".to_owned(), serde_json::json!(true));
    entry.insert("confirm".to_owned(), serde_json::json!(true));
    let insert = super::Change::Insert { index: 0, entry };
    for (format, text) in TEXTS {
        let new = super::change_text(format, text, &insert).unwrap();
        let places = [
            "identities",
            "url",
            "upstream_credential",
            "push",
            "confirm",
        ]
        .map(|key| new.find(key).unwrap());
        assert!(places.is_sorted(), "{new}");
    }
}

#[test]
fn an_entry_is_put_in_where_there_were_none() {
    let insert = super::Change::Insert {
        index: 0,
        entry: rule("bob", "new"),
    };
    for (format, text) in [
        (crate::Format::Toml, "listen = \"127.0.0.1:2222\"\n"),
        (crate::Format::Toml, ""),
        (crate::Format::Jsonc, "{ \"listen\": \"127.0.0.1:2222\" }\n"),
        (crate::Format::Jsonc, "{}"),
    ] {
        let new = super::change_text(format, text, &insert).unwrap();
        assert_eq!(names(format, &new), ["new"], "{new}");
    }
}

#[test]
fn an_entry_takes_the_place_of_another_or_is_taken_out() {
    for (format, text) in TEXTS {
        for (index, order, gone) in [
            (0, ["new", "include", "three"], " one"),
            (1, ["one", "new", "three"], "more.toml"),
            (2, ["one", "include", "new"], "refs/heads"),
        ] {
            let replace = super::Change::Replace {
                index,
                entry: rule("bob", "new"),
            };
            let new = super::change_text(format, text, &replace).unwrap();
            assert_eq!(names(format, &new), order, "{new}");
            assert!(new.contains("The reflector.") && new.contains("limits"));
            assert!(!new.contains(gone), "{gone} stayed in:\n{new}");

            let remove = super::Change::Remove { index };
            let new = super::change_text(format, text, &remove).unwrap();
            let left: Vec<_> = order.into_iter().filter(|name| *name != "new").collect();
            assert_eq!(names(format, &new), left, "{new}");
            assert!(new.contains("The reflector.") && new.contains("limits"));
        }
        for change in [
            super::Change::Remove { index: 3 },
            super::Change::Replace {
                index: 3,
                entry: rule("bob", "new"),
            },
        ] {
            assert!(matches!(
                super::change_text(format, text, &change),
                Err(super::ChangeError::NoPlace { index: 3, len: 3 })
            ));
        }
    }
}

#[test]
fn a_list_in_one_value_is_edited_as_one() {
    let text = indoc::indoc! {r#"
        repositories = [
          { include = "more.toml" }, # the files
          { identities = ["alice"], url = "git@github.com:org/two", upstream_credential = "me" },
        ]
    "#};
    let toml = crate::Format::Toml;
    let insert = super::Change::Insert {
        index: 1,
        entry: rule("bob", "new"),
    };
    let new = super::change_text(toml, text, &insert).unwrap();
    assert_eq!(names(toml, &new), ["include", "new", "two"], "{new}");
    assert!(new.contains("# the files"), "{new}");
    let replace = super::Change::Replace {
        index: 1,
        entry: rule("bob", "new"),
    };
    let new = super::change_text(toml, text, &replace).unwrap();
    assert_eq!(names(toml, &new), ["include", "new"], "{new}");
    let new = super::change_text(toml, text, &super::Change::Remove { index: 0 }).unwrap();
    assert_eq!(names(toml, &new), ["two"], "{new}");
}

#[test]
fn a_rule_with_a_table_under_a_header_of_its_own_keeps_it() {
    let text = indoc::indoc! {r#"
        [[repositories]]
        identities = ["alice"]
        url = "git@github.com:org/one"
        upstream_credential = "me"

        # what one may be pushed
        [repositories.push]
        preset = "branches-only"

        [[repositories]]
        identities = ["alice"]
        url = "git@github.com:org/two"
        upstream_credential = "me"

        [repositories.push]
        preset = "tags-only"

        [limits]
        connections = 2
    "#};
    let toml = crate::Format::Toml;
    let presets = |text: &str| -> Vec<String> {
        let entries = super::entries(toml, text).unwrap();
        let preset = |entry: &serde_json::Value| match entry["push"]["preset"].as_str() {
            Some(preset) => preset.to_owned(),
            None => "none".to_owned(),
        };
        entries.iter().map(preset).collect()
    };
    for (index, order, pushes) in [
        (
            0,
            ["new", "one", "two"],
            ["none", "branches-only", "tags-only"],
        ),
        (
            1,
            ["one", "new", "two"],
            ["branches-only", "none", "tags-only"],
        ),
        (
            2,
            ["one", "two", "new"],
            ["branches-only", "tags-only", "none"],
        ),
    ] {
        let insert = super::Change::Insert {
            index,
            entry: rule("bob", "new"),
        };
        let new = super::change_text(toml, text, &insert).unwrap();
        assert_eq!(names(toml, &new), order, "{new}");
        // Each table is still its own rule's.
        assert_eq!(presets(&new), pushes, "{new}");
        assert!(new.contains("# what one may be pushed") && new.contains("[limits]"));
    }
    // Put in another's place, or taken out, a rule goes with what was under it.
    let replace = super::Change::Replace {
        index: 0,
        entry: rule("bob", "new"),
    };
    let new = super::change_text(toml, text, &replace).unwrap();
    assert_eq!(names(toml, &new), ["new", "two"], "{new}");
    assert_eq!(presets(&new), ["none", "tags-only"], "{new}");
    let new = super::change_text(toml, text, &super::Change::Remove { index: 0 }).unwrap();
    assert_eq!(names(toml, &new), ["two"], "{new}");
    assert_eq!(presets(&new), ["tags-only"], "{new}");
}

#[test]
fn what_a_format_cant_say_or_be_edited_in_is_refused() {
    let mut with_null = rule("bob", "new");
    with_null.insert("confirm".to_owned(), serde_json::Value::Null);
    let insert = super::Change::Insert {
        index: 0,
        entry: with_null,
    };
    let refused = super::change_text(crate::Format::Toml, TOML, &insert);
    assert!(
        matches!(&refused, Err(super::ChangeError::Null { at }) if at == "confirm"),
        "{refused:?}"
    );
    // JSON has a null, and what it means there is the configuration's to say.
    super::change_text(crate::Format::Jsonc, JSONC, &insert).unwrap();
    let yaml = "repositories: []\n";
    let remove = super::Change::Insert {
        index: 0,
        entry: rule("bob", "new"),
    };
    assert!(matches!(
        super::change_text(crate::Format::Yaml, yaml, &remove),
        Err(super::ChangeError::Edit(crate::edit::Error::Yaml))
    ));
}

#[test]
fn a_target_means_one_entry() {
    let entries = super::entries(crate::Format::Toml, TOML).unwrap();
    let at = |index, expect| super::Target::Index { index, expect };
    assert_eq!(at(2, None).resolve(&entries), Ok(2));
    assert_eq!(
        at(3, None).resolve(&entries),
        Err(super::TargetError::NoEntry { index: 3, len: 3 })
    );
    // Held to what it is to be, a place means the entry or none.
    let one = serde_json::Value::Object(rule("alice", "one"));
    assert_eq!(at(0, Some(one.clone())).resolve(&entries), Ok(0));
    assert_eq!(
        at(1, Some(one)).resolve(&entries),
        Err(super::TargetError::Unexpected {
            index: 1,
            found: serde_json::json!({ "include": "more.toml" }),
        })
    );

    let says = |says: serde_json::Value| match says {
        serde_json::Value::Object(says) => super::Target::Match(says),
        _ => unreachable!("what an entry says is an object"),
    };
    let three = says(serde_json::json!({ "url": "git@github.com:org/three" }));
    assert_eq!(three.resolve(&entries), Ok(2));
    let included = says(serde_json::json!({ "include": "more.toml" }));
    assert_eq!(included.resolve(&entries), Ok(1));
    let alices = says(serde_json::json!({ "identities": ["alice"] }));
    assert_eq!(
        alices.resolve(&entries),
        Err(super::TargetError::SeveralMatch {
            indices: vec![0, 2]
        })
    );
    let bobs = says(serde_json::json!({ "identities": ["bob"] }));
    assert_eq!(bobs.resolve(&entries), Err(super::TargetError::NoMatch));
}
