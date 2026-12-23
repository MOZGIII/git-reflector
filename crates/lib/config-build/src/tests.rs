//! Tests of putting included files into a configuration.

/// The entries of `repositories` that `text` holds, a file of them written as TOML.
fn entries_of(text: &str) -> Vec<gr_config::repositories::Entry> {
    let file: gr_config::repositories::File = toml::from_str(text).unwrap();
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
                gr_config::repositories::Entry::Rule(rule) => {
                    urls.push(rule.urls.first().to_string())
                }
                gr_config::repositories::Entry::Include(included) => {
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
        Err(crate::include_repositories::UnfinishedError(
            std::num::NonZeroUsize::new(3).unwrap()
        ))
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
