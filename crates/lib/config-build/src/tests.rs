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
    let entries = entries_of(&config);
    let start = || {
        crate::include_repositories::Walk::start(entries.clone(), "config".into(), "config".into())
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
    let finished = walk.finish().unwrap();
    let mut urls = Vec::new();
    let mut left = vec![finished];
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
        Err(crate::UnfinishedError(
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
    assert_eq!(depth, crate::MAX_DEPTH + 1);
    assert!(
        matches!(error, crate::include_repositories::Error::TooDeep(_)),
        "{error}"
    );
}

#[test]
fn files_of_identities_and_of_keys_are_taken_in_any_order() {
    let key = |text: &str| text.parse::<gr_config::Key>().unwrap().0;
    let a =
        key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a");
    let b =
        key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIJ0MpLr0Uc1jd4+ALBbMFlxfDkvGaURg1Q2hAcsmSO7 b");
    let held = |text: &str| toml::from_str::<gr_config::identities::File>(text).unwrap();
    let start = || {
        let file = held(indoc::indoc! {r#"
            identities_from = "more"
            [identities]
            alice = [{ keys_from = "alice.keys" }]
        "#});
        crate::include_identities::Walk::start(
            file.identities,
            file.identities_from,
            "config".into(),
            "config".into(),
        )
    };
    let more = || crate::include_identities::Read::Identities {
        path: "more".into(),
        identity: "more".into(),
        held: held("[identities]\nalice = []\nbob = []\n"),
    };
    let keys = |of: &ssh_key::PublicKey| crate::include_identities::Read::Keys {
        path: "alice.keys".into(),
        keys: vec![of.clone()],
    };

    // Both files are wanted at once, each as what it is, and the later is taken first.
    let mut walk = start();
    let mut wanted = walk.wanted();
    let kinds: Vec<_> = wanted.iter().map(|wanted| wanted.kind).collect();
    assert_eq!(
        kinds,
        [
            crate::include_identities::Kind::Keys,
            crate::include_identities::Kind::Identities
        ]
    );
    let identities = wanted.pop().unwrap();
    let alice = wanted.pop().unwrap();
    walk.supply(identities.ticket, more()).unwrap();
    walk.supply(alice.ticket, keys(&a)).unwrap();
    let finished = walk.finish().unwrap();
    let names: Vec<_> = finished
        .listed
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    // The configuration file's identities first, then those of the file it names.
    assert_eq!(names, ["alice", "alice", "bob"]);
    let listed = gr_config::identities::Listed {
        key: a.clone(),
        file: "alice.keys".into(),
    };
    assert_eq!(finished.listed[0].1, [listed]);
    assert_eq!(finished.files.len(), 2);

    // A file is taken as what it is wanted as, and not as the other kind.
    let mut walk = start();
    let identities = walk.wanted().pop().unwrap();
    assert_eq!(
        walk.supply(identities.ticket, keys(&b)),
        Err(crate::include_identities::Error::NotWanted)
    );

    // A walk that is ended early says how much it still wants.
    let mut walk = start();
    walk.wanted();
    let unfinished = crate::UnfinishedError(std::num::NonZeroUsize::new(2).unwrap());
    assert_eq!(walk.finish().err(), Some(unfinished));

    // A file of identities that leads back to one on the way to it is refused.
    let mut walk = start();
    let identities = walk.wanted().pop().unwrap();
    let again = crate::include_identities::Read::Identities {
        path: "elsewhere".into(),
        identity: "config".into(),
        held: held(""),
    };
    assert!(matches!(
        walk.supply(identities.ticket, again),
        Err(crate::include_identities::Error::Cycle(_))
    ));
}
