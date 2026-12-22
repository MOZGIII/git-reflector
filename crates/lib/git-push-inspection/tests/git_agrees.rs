//! The push inspector against git itself: of whatever command list the inspector lets through,
//! a real `git receive-pack` reads no ref update that the inspector didn't read and check too.
//!
//! Each list goes to `git receive-pack` on a scratch repository whose `pre-receive` hook
//! records the updates git parsed and then refuses them, so no ref ever moves. The rules allow
//! every update, so the inspector refuses only lists it can't read, and the comparison is of
//! what each one reads. git runs without the user's and the system's configuration, which could
//! turn the hook off. Without `git` on the PATH, the tests say so and pass.

/// Rules that allow every update.
fn rules() -> gr_policy::access::PushRules {
    gr_policy::access::PushRules::anything()
}

/// A pkt-line holding `payload`.
fn pkt(payload: &[u8]) -> Vec<u8> {
    let mut line = format!("{:04x}", payload.len() + 4).into_bytes();
    line.extend_from_slice(payload);
    line
}

/// The pack of a push that sends no objects: the header for no objects, then its SHA-1.
fn empty_pack() -> Vec<u8> {
    use sha1::Digest as _;
    let mut pack = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
    let sum = sha1::Sha1::digest(&pack);
    pack.extend_from_slice(&sum);
    pack
}

/// A scratch bare repository with one commit, and a `pre-receive` hook that writes the updates
/// it gets to a file and refuses them.
struct Upstream {
    /// The repository's directory.
    repo: std::path::PathBuf,

    /// The file the hook writes.
    parsed: std::path::PathBuf,

    /// An empty file, which git gets as the user's configuration.
    config: std::path::PathBuf,

    /// The commit the updates point at.
    commit: String,
}

impl Upstream {
    /// Makes the repository, or returns `None` without `git`.
    fn new(name: &str) -> Option<Self> {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("no git on the PATH: skipping the comparison with git");
            return None;
        }
        let dir = std::env::temp_dir().join(format!(
            "gr-git-push-inspection-git-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let repo = dir.join("repo.git");
        let config = dir.join("gitconfig");
        std::fs::write(&config, "").unwrap();
        let git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .args(args)
                .env("GIT_CONFIG_GLOBAL", &config)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
                .unwrap();
            assert!(output.status.success(), "git {args:?}: {output:?}");
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q", "--bare", repo.to_str().unwrap()]);
        let repo_arg = format!("--git-dir={}", repo.display());
        let tree = git(&[&repo_arg, "hash-object", "-t", "tree", "-w", "--stdin"]);
        let commit = git(&[&repo_arg, "commit-tree", &tree, "-m", "c"]);
        let parsed = dir.join("parsed");
        let hook = repo.join("hooks/pre-receive");
        let parsed_path = parsed.display();
        let script = indoc::formatdoc! {"
            #!/bin/sh
            cat > '{parsed_path}'
            exit 1
        "};
        std::fs::write(&hook, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Some(Self {
            repo,
            parsed,
            config,
            commit,
        })
    }

    /// The ref updates `git receive-pack` reads from `input`, by ref name.
    fn parse(&self, input: &[u8]) -> Vec<String> {
        use std::io::Write as _;
        let _ = std::fs::remove_file(&self.parsed);
        let mut child = std::process::Command::new("git")
            .arg("receive-pack")
            .arg(&self.repo)
            .env("GIT_CONFIG_GLOBAL", &self.config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // git may stop reading early, at a list it can't read: then it hasn't parsed the rest.
        let _ = child.stdin.take().unwrap().write_all(input);
        child.wait().unwrap();
        std::fs::read_to_string(&self.parsed)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.split(' ').nth(2).map(str::to_owned))
            .collect()
    }
}

/// One piece of a command list.
#[derive(Debug, Clone)]
enum Piece {
    /// A pkt-line with this payload.
    Line(Vec<u8>),

    /// An empty pkt-line, `0004`.
    Empty,
}

/// The pieces command lists are made of, for a commit `commit`. Some are fine on their own,
/// some only in a certificate, some never.
fn vocabulary(commit: &str) -> Vec<Piece> {
    let zero = "0".repeat(40);
    let create = |refname: &str| format!("{zero} {commit} {refname}");
    let line = |text: String| Piece::Line(text.into_bytes());
    vec![
        line(format!("{}\n", create("refs/heads/agent/x"))),
        line(format!("{}\n", create("refs/heads/main"))),
        line(format!("{}\0report-status\n", create("refs/heads/agent/y"))),
        line(format!("{}\0report-status\n", create("refs/heads/main"))),
        line(create("refs/heads/main")),
        line(format!("{} \n", create("refs/heads/main"))),
        line(format!("{commit} {zero} refs/heads/agent/x\n")),
        line("push-cert\n".to_owned()),
        line("push-cert\0report-status\n".to_owned()),
        line("push-cert".to_owned()),
        line("push-cert-end\n".to_owned()),
        line("push-cert-end".to_owned()),
        line("push-cert-end\n\0x".to_owned()),
        line("certificate version 0.1\n".to_owned()),
        line("nonce 1-ab\n".to_owned()),
        line("\n".to_owned()),
        line("\0".to_owned()),
        line("\0\n\n".to_owned()),
        line("\n\n".to_owned()),
        line("-----BEGIN PGP SIGNATURE-----\n".to_owned()),
        line("-----BEGIN SSH SIGNATURE-----\n".to_owned()),
        line("-----BEGIN SIGNED MESSAGE-----\n".to_owned()),
        line("-----BEGIN PGP SIGNATURE-----".to_owned()),
        line("U1NIU0lH\n".to_owned()),
        line("-----END SSH SIGNATURE-----\n".to_owned()),
        line(format!("shallow {commit}\n")),
        Piece::Empty,
    ]
}

/// The command list made of `pieces`, ended by a flush and an empty pack.
fn list(pieces: &[Piece]) -> Vec<u8> {
    let mut list = Vec::new();
    for piece in pieces {
        match piece {
            Piece::Line(payload) => list.extend(pkt(payload)),
            Piece::Empty => list.extend_from_slice(b"0004"),
        }
    }
    list.extend_from_slice(b"0000");
    list.extend(empty_pack());
    list
}

/// What the inspector lets go upstream of `input`, and the refs it read and checked, if it lets
/// anything go.
fn forwarded(input: &[u8]) -> Option<(Vec<u8>, Vec<String>)> {
    let mut inspector = gr_git_push_inspection::Inspector::default();
    let out = inspector.feed(input, &rules()).ok()?;
    let checked = inspector.refs().iter().map(ToString::to_string).collect();
    // Nothing yet means the list never finished: on EOF, the checked part goes.
    let sent = if out.is_empty() {
        inspector.finish()
    } else {
        out
    };
    Some((sent, checked))
}

/// Checks that git reads, from what the inspector forwards of `pieces`, only updates the
/// inspector read and checked too. Returns whether the inspector let the list through.
fn check(upstream: &Upstream, pieces: &[Piece]) -> bool {
    let input = list(pieces);
    let Some((sent, checked)) = forwarded(&input) else {
        return false;
    };
    for refname in upstream.parse(&sent) {
        assert!(
            checked.contains(&refname),
            "git would update {refname}, which the inspector didn't check, from {:?}",
            String::from_utf8_lossy(&input)
        );
    }
    true
}

#[test]
fn known_tricks() {
    let Some(upstream) = Upstream::new("tricks") else {
        return;
    };
    let v = vocabulary(&upstream.commit);
    // By index into the vocabulary: tricks with NUL, and friends.
    let cases: &[&[usize]] = &[
        &[2],
        &[3],
        &[8, 13, 16, 15, 1, 17, 0, 20, 23, 24, 10],
        &[8, 13, 15, 0, 20, 23, 24, 12, 1, 7, 10],
        &[8, 13, 15, 0, 19, 1, 20, 23, 24, 10],
        &[8, 13, 15, 0, 22, 1, 20, 23, 24, 10],
        &[8, 13, 15, 0, 20, 23, 24],
        &[25, 2, 0],
        &[2, 26, 1],
    ];
    for case in cases {
        let pieces: Vec<Piece> = case.iter().map(|&i| v[i].clone()).collect();
        check(&upstream, &pieces);
    }
    // The comparison itself works: git reads an update the inspector let through.
    let allowed = list(&[v[2].clone()]);
    let (sent, checked) = forwarded(&allowed).unwrap();
    assert_eq!(checked, ["refs/heads/agent/y"]);
    assert_eq!(upstream.parse(&sent), checked);
}

/// How a generated list starts, by index into the vocabulary: plainly, or as a certificate up
/// to the end of its header, with or without a NUL first.
const STARTS: [&[usize]; 3] = [&[], &[8, 13, 15], &[8, 13, 16, 15]];

/// How a generated list ends: plainly, or with a signature and the end of a certificate, which
/// may carry bytes after a NUL.
const ENDS: [&[usize]; 3] = [&[], &[20, 23, 24, 10], &[20, 23, 24, 12]];

/// The pieces a generated list's body is drawn from, for each start: for a plain list, mostly
/// commands; in a certificate, commands and the lines that shape one. Each pool has a few
/// pieces that don't belong, so lists that are wrong in small ways come up too.
const POOLS: [&[usize]; 3] = [
    &[0, 0, 1, 1, 2, 3, 4, 5, 6, 25, 26, 15, 7],
    &[
        0, 0, 1, 1, 4, 5, 6, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 10, 12, 2,
    ],
    &[
        0, 0, 1, 1, 4, 5, 6, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 10, 12, 2,
    ],
];

/// The lists the generated cases try: a start, up to seven pieces from its pool, and an end
/// that fits the start.
fn lists() -> impl proptest::strategy::Strategy<Value = (usize, Vec<usize>, usize)> {
    proptest::strategy::Strategy::prop_flat_map(0..STARTS.len(), |start| {
        (
            proptest::strategy::Just(start),
            proptest::collection::vec(proptest::sample::select(POOLS[start]), 0..8),
            // A plain list ends plainly, a certificate with a signature and its end.
            if start == 0 { 0..1 } else { 1..ENDS.len() },
        )
    })
}

/// The pieces of the generated list `(start, body, end)`.
fn pieces(v: &[Piece], (start, body, end): &(usize, Vec<usize>, usize)) -> Vec<Piece> {
    STARTS[*start]
        .iter()
        .chain(body)
        .chain(ENDS[*end])
        .map(|&i| v[i].clone())
        .collect()
}

#[test]
fn generated_lists() {
    let Some(upstream) = Upstream::new("generated") else {
        return;
    };
    let v = vocabulary(&upstream.commit);
    let config = proptest::test_runner::Config::with_cases(8192);
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let through = std::cell::Cell::new(0);
    runner
        .run(&lists(), |list| {
            if check(&upstream, &pieces(&v, &list)) {
                through.set(through.get() + 1);
            }
            Ok(())
        })
        .unwrap();
    // Without a fair share of lists getting past the inspector, the comparison says nothing.
    assert!(
        through.get() >= 800,
        "only {} of 8192 lists got past the inspector",
        through.get()
    );
}
