//! Tests of the `repositories` commands, each run as its command line on files of its own.

/// A directory of its own for a test, with a configuration in it: a rule for `dev` at the
/// backend, and then a file of rules, in another format, with one for `ci` at everything.
fn config_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "git-reflector-repositories-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = indoc::indoc! {r#"
        [identities]
        dev = []
        ci = []

        [upstream_credentials]
        me = [{ agent = "*" }]

        [[upstream_paths]]
        url = "git@github.com:**"
        mode = "forge"

        # the backend
        [[repositories]]
        identities = ["dev"]
        url = "git@github.com:org/backend"
        upstream_credential = "me"

        [[repositories]]
        include = "team.json"

        [limits]
        connections = 5
    "#};
    std::fs::write(dir.join("config.toml"), config).unwrap();
    let team = indoc::indoc! {r#"
        {
          // everything, for the CI
          "repositories": [
            { "identities": ["ci"], "url": "git@github.com:org/*", "upstream_credential": "me" }
          ]
        }
    "#};
    std::fs::write(dir.join("team.json"), team).unwrap();
    dir
}

/// The command line `args` is, with the configuration of `dir`, as it is read.
fn cli(dir: &std::path::Path, args: &[&str]) -> crate::Cli {
    let config = dir.join("config.toml");
    let config = config.to_str().unwrap();
    let args = ["git-reflector", "--config", config, "repositories"]
        .into_iter()
        .chain(args.iter().copied());
    <crate::Cli as clap::Parser>::try_parse_from(args).unwrap()
}

/// Runs `repositories` with `args` on the configuration of `dir`, with nothing on its
/// standard input: what it failed with, as it says it, if it failed.
fn run(dir: &std::path::Path, args: &[&str]) -> Result<(), String> {
    run_with(dir, args, "")
}

/// Runs `repositories` with `args` on the configuration of `dir`, with `stdin` on its
/// standard input: what it failed with, as it says it, if it failed.
fn run_with(dir: &std::path::Path, args: &[&str], stdin: &str) -> Result<(), String> {
    crate::run(cli(dir, args), &mut stdin.as_bytes())
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// What `repositories show` with `args` prints of the configuration of `dir`: each entry's
/// file, by its name, its place, and the entry.
fn show(
    dir: &std::path::Path,
    args: &[&str],
) -> Result<Vec<(String, u64, serde_json::Value)>, String> {
    let args = [&["show"], args].concat();
    let Some(crate::Subcommand::Repositories {
        command: super::Command::Show { target, file },
    }) = cli(dir, &args).command
    else {
        panic!("{args:?} isn't `repositories show`");
    };
    let wanted = target.wanted().map_err(|error| error.to_string())?;
    let listed = super::listed(&dir.join("config.toml"), file.file, wanted.as_ref())
        .map_err(|error| error.to_string())?;
    let shown = listed.into_iter().map(|shown| {
        let file = std::path::Path::new(shown["file"].as_str().unwrap());
        let file = file.file_name().unwrap().to_str().unwrap().to_owned();
        (
            file,
            shown["index"].as_u64().unwrap(),
            shown["entry"].clone(),
        )
    });
    Ok(shown.collect())
}

/// What the entries of the file `name` in `dir` are for: the last part of a rule's URL, or
/// `include`.
fn names(dir: &std::path::Path, name: &str) -> Vec<String> {
    let entries = super::entries_of(&dir.join(name)).unwrap();
    let name = |entry: &serde_json::Value| match entry["url"].as_str() {
        Some(url) => url.rsplit('/').next().unwrap().to_owned(),
        None => "include".to_owned(),
    };
    entries.iter().map(name).collect()
}

/// A rule for `identity` at the repository `name`, as JSON.
fn rule(identity: &str, name: &str) -> String {
    format!(
        r#"{{"identities":["{identity}"],"url":"git@github.com:org/{name}","upstream_credential":"me"}}"#
    )
}

#[test]
fn show_prints_entries_with_their_files_and_places() {
    let dir = config_dir("show");
    // With nothing named, the rules there are, in the order they are looked at.
    let all = show(&dir, &[]).unwrap();
    let places: Vec<_> = all
        .iter()
        .map(|(file, index, _)| (file.as_str(), *index))
        .collect();
    assert_eq!(places, [("config.toml", 0), ("team.json", 0)]);
    assert_eq!(all[1].2["url"], "git@github.com:org/*");
    // A file's entries are as it writes them, what it includes among them.
    let team = dir.join("team.json");
    let of_team = show(&dir, &["--file", team.to_str().unwrap()]).unwrap();
    assert_eq!(of_team.len(), 1);
    let config = dir.join("config.toml");
    let of_config = show(&dir, &["--file", config.to_str().unwrap()]).unwrap();
    assert_eq!(of_config.len(), 2);
    assert_eq!(
        of_config[1].2,
        serde_json::json!({ "include": "team.json" })
    );
    let included = show(&dir, &["--index", "1"]).unwrap();
    assert_eq!(included[0].1, 1);
    assert_eq!(included[0].2, serde_json::json!({ "include": "team.json" }));
    let says = show(&dir, &["--match", r#"{"identities":["dev"]}"#]).unwrap();
    assert_eq!((says[0].0.as_str(), says[0].1), ("config.toml", 0));

    // The rule that decides is found in whichever file it is.
    let decides = show(&dir, &["--deciding", "ci", "git@github.com:org/tools"]).unwrap();
    assert_eq!((decides[0].0.as_str(), decides[0].1), ("team.json", 0));
    let decides = show(&dir, &["--deciding", "dev", "git@github.com:org/backend"]).unwrap();
    assert_eq!((decides[0].0.as_str(), decides[0].1), ("config.toml", 0));
    // And is in no other file than that.
    let elsewhere = show(
        &dir,
        &[
            "--deciding",
            "ci",
            "git@github.com:org/tools",
            "--file",
            config.to_str().unwrap(),
        ],
    );
    assert!(elsewhere.unwrap_err().contains("--file names"));
    let none = show(&dir, &["--deciding", "dev", "git@github.com:org/tools"]);
    assert!(none.unwrap_err().contains("no rule decides"));
    let nobody = show(&dir, &["--deciding", "no body", "git@github.com:org/tools"]);
    assert!(nobody.unwrap_err().contains("no identity's name"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn insert_puts_an_entry_where_it_is_told() {
    let dir = config_dir("insert");
    run(&dir, &["insert", "--json", &rule("dev", "last")]).unwrap();
    run(
        &dir,
        &["insert", "--json", &rule("dev", "first"), "--first"],
    )
    .unwrap();
    run(
        &dir,
        &[
            "insert",
            "--json",
            &rule("dev", "after"),
            "--after",
            "--index",
            "1",
        ],
    )
    .unwrap();
    // From a file, and before what an entry says.
    let file = dir.join("rule.json");
    std::fs::write(&file, rule("dev", "before")).unwrap();
    let says = r#"{"include":"team.json"}"#;
    run(
        &dir,
        &[
            "insert",
            "--json-file",
            file.to_str().unwrap(),
            "--before",
            "--match",
            says,
        ],
    )
    .unwrap();
    assert_eq!(
        names(&dir, "config.toml"),
        ["first", "backend", "after", "before", "include", "last"]
    );
    let text = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(
        text.contains("# the backend") && text.contains("[limits]"),
        "{text}"
    );

    // Ahead of the rule that decides, which is in the file of rules: that file is edited.
    run(
        &dir,
        &[
            "insert",
            "--json",
            &rule("ci", "secret"),
            "--before",
            "--deciding",
            "ci",
            "git@github.com:org/secret",
        ],
    )
    .unwrap();
    assert_eq!(names(&dir, "team.json"), ["secret", "*"]);
    let team = dir.join("team.json");
    let text = std::fs::read_to_string(&team).unwrap();
    assert!(text.contains("// everything, for the CI"), "{text}");
    // Into a file that is named.
    run(
        &dir,
        &[
            "insert",
            "--json",
            &rule("ci", "named"),
            "--file",
            team.to_str().unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(names(&dir, "team.json"), ["secret", "*", "named"]);

    // An entry that is named says on which side of it the new one goes.
    let no_side = run(
        &dir,
        &["insert", "--json", &rule("dev", "x"), "--index", "0"],
    );
    assert!(no_side.unwrap_err().contains("--before or --after"));
    // What isn't an entry is none, and what names what isn't there leaves the file alone.
    std::fs::write(&file, "[1]").unwrap();
    let no_entry = run(&dir, &["insert", "--json-file", file.to_str().unwrap()]);
    assert!(no_entry.unwrap_err().contains("not an entry as JSON"));
    let before = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    let unknown = run(&dir, &["insert", "--json", &rule("nobody", "x"), "--first"]);
    assert!(unknown.unwrap_err().contains("unknown identity"));
    assert_eq!(
        std::fs::read_to_string(dir.join("config.toml")).unwrap(),
        before
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn replace_and_remove_are_about_the_entry_that_is_named() {
    let dir = config_dir("replace");
    run(&dir, &["insert", "--json", &rule("dev", "docs")]).unwrap();
    assert_eq!(names(&dir, "config.toml"), ["backend", "include", "docs"]);

    // A place that is held to what is there means that entry or none.
    let stale = run(
        &dir,
        &[
            "replace",
            "--index",
            "2",
            "--expect",
            &rule("dev", "backend"),
            "--json",
            &rule("dev", "x"),
        ],
    );
    assert!(stale.unwrap_err().contains("isn't as expected"));
    assert_eq!(names(&dir, "config.toml"), ["backend", "include", "docs"]);
    run(
        &dir,
        &[
            "replace",
            "--index",
            "2",
            "--expect",
            &rule("dev", "docs"),
            "--json",
            &rule("dev", "wiki"),
        ],
    )
    .unwrap();
    assert_eq!(names(&dir, "config.toml"), ["backend", "include", "wiki"]);
    // By whom it decides for, in the file it is in.
    run(
        &dir,
        &[
            "replace",
            "--deciding",
            "ci",
            "git@github.com:org/tools",
            "--json",
            &rule("ci", "tools"),
        ],
    )
    .unwrap();
    assert_eq!(names(&dir, "team.json"), ["tools"]);
    let text = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(
        text.contains("# the backend") && text.contains("[limits]"),
        "{text}"
    );

    run(
        &dir,
        &["remove", "--match", r#"{"url":"git@github.com:org/wiki"}"#],
    )
    .unwrap();
    assert_eq!(names(&dir, "config.toml"), ["backend", "include"]);
    let team = dir.join("team.json");
    run(
        &dir,
        &["remove", "--index", "0", "--file", team.to_str().unwrap()],
    )
    .unwrap();
    assert!(names(&dir, "team.json").is_empty());
    run(
        &dir,
        &["remove", "--deciding", "dev", "git@github.com:org/backend"],
    )
    .unwrap();
    assert_eq!(names(&dir, "config.toml"), ["include"]);

    // Each is about one entry, which is named, and is there.
    for args in [&["remove"][..], &["replace", "--json", "{}"]] {
        assert!(run(&dir, args).unwrap_err().contains("name the entry"));
    }
    let past = run(&dir, &["remove", "--index", "7"]);
    assert!(past.unwrap_err().contains("there is no repositories[7]"));
    let stray = dir.join("stray.toml");
    std::fs::write(&stray, "").unwrap();
    let not_ours = run(
        &dir,
        &["remove", "--index", "0", "--file", stray.to_str().unwrap()],
    );
    assert!(not_ours.unwrap_err().contains("nor a file it includes"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_entry_is_read_from_standard_input() {
    let dir = config_dir("stdin");
    let wiki = format!("{}\n", rule("dev", "wiki"));
    run_with(&dir, &["insert", "--json-file", "-", "--first"], &wiki).unwrap();
    assert_eq!(names(&dir, "config.toml"), ["wiki", "backend", "include"]);
    let docs = rule("dev", "docs");
    run_with(
        &dir,
        &["replace", "--index", "0", "--json-file", "-"],
        &docs,
    )
    .unwrap();
    assert_eq!(names(&dir, "config.toml"), ["docs", "backend", "include"]);

    // What comes in is an entry, or nothing is done, and it is said where it came from.
    for (stdin, says) in [("", "stdin: not an entry"), ("[]", "stdin: not an entry")] {
        let refused = run_with(&dir, &["insert", "--json-file", "-"], stdin);
        assert!(refused.unwrap_err().contains(says), "{stdin:?}");
    }
    // An entry is given one way.
    let both = [
        "git-reflector",
        "repositories",
        "insert",
        "--json",
        "{}",
        "--json-file",
        "-",
    ];
    assert!(<crate::Cli as clap::Parser>::try_parse_from(both).is_err());
    let neither = ["git-reflector", "repositories", "insert"];
    assert!(<crate::Cli as clap::Parser>::try_parse_from(neither).is_err());
    assert_eq!(names(&dir, "config.toml"), ["docs", "backend", "include"]);
    std::fs::remove_dir_all(&dir).unwrap();
}
