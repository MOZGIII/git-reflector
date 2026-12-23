//! What clients may and may not do: reading, writing, and what isn't git at all.

/// The URL of the request path `path` on `reflector`.
fn url(reflector: &gr_e2e::Reflector<'_>, path: &str) -> String {
    format!("{}{path}", reflector.url())
}

#[test]
fn check_policy_says_what_the_policy_decides() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    world.write_config(&world.config());
    world.bin(&["validate"]).ok("validating the configuration");
    // The path of the file in use is printed whole, and nothing else with it.
    let path = world
        .bin(&["config-path"])
        .ok("printing the configuration's path");
    assert_eq!(path.trim_end(), world.config_path());
    // Where a new one goes is another question, with an answer whatever file is in use.
    let default = world
        .bin(&["config-path", "--default"])
        .ok("printing where a new configuration goes");
    assert!(
        default.trim_end().ends_with("/.git-reflector/config.toml"),
        "{default}"
    );
    let check = |args: &[&str]| world.bin(&[&["check-policy"], args].concat());
    let backend = "/up/myorg/backend";
    let hers = "refs/heads/agent/x";
    check(&["alice", backend, "read"]).ok("alice's fetch");
    check(&["alice", backend, "write"]).ok("alice's push");
    check(&["alice", backend, "write", "--ref", hers]).ok("a push to a ref of hers");
    check(&[
        "alice", backend, "write", "--ref", hers, "--change", "create",
    ])
    .ok("creating it");
    check(&[
        "alice", backend, "write", "--ref", hers, "--change", "update",
    ])
    .ok("moving it");
    check(&[
        "alice", backend, "write", "--ref", hers, "--change", "delete",
    ])
    .denied("deleting it", "deleting refs/heads/agent/x is not allowed");
    let frozen = [
        "alice",
        backend,
        "write",
        "--ref",
        "refs/heads/agent/frozen",
    ];
    check(&frozen).denied(
        "a push to a read-only ref of hers",
        "pushing to refs/heads/agent/frozen is not allowed",
    );
    check(&["alice", backend, "write", "--ref", "refs/heads/main"])
        .denied("a push to main", "refs/heads/main");
    check(&["alice", "/up/myorg/docs", "write"]).denied("a push to the docs", "read-only access");
    let delete_main = ["--ref", "refs/heads/main", "--change", "delete"];
    check(&[&["bob", "/up/myorg/docs", "write"], &delete_main[..]].concat())
        .ok("bob deleting a ref of the docs");
    check(&["bob", backend, "read"]).denied("bob's fetch", "no access rule allows bob");
    check(&["alice", backend, "write", "--change", "delete"]).denied("a change of no ref", "ref");
}

#[test]
fn reads_go_by_the_rules() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let git = |who: &str, args: &[&str]| world.git(who, args);
    let backend = url(&reflector, "/up/myorg/backend");
    let docs = url(&reflector, "/up/myorg/docs");
    git(
        "alice",
        &["clone", "-q", &format!("{backend}.git"), &world.at("c1")],
    )
    .ok("alice's clone, with the agent's key by its fingerprint");
    git(
        "alice",
        &[
            "-c",
            "protocol.version=2",
            "clone",
            "-q",
            &docs,
            &world.at("c2"),
        ],
    )
    .ok("alice's clone with protocol v2, with any key of the agent's");
    git(
        "alice",
        &[
            "-c",
            "protocol.version=0",
            "clone",
            "-q",
            &docs,
            &world.at("c2b"),
        ],
    )
    .ok("alice's clone with protocol v0");
    git("alice", &["ls-remote", &url(&reflector, "/backend")])
        .ok("a fetch through a rewrite of one repository");
    git(
        "alice",
        &["clone", "-q", "--depth", "1", &backend, &world.at("c1s")],
    )
    .ok("a shallow clone");
    git(
        "alice",
        &["ls-remote", &url(&reflector, "/up/otherorg/secret")],
    )
    .denied(
        "alice reading a repository she has no rule for",
        "no access rule allows alice",
    );
    git("bob", &["ls-remote", &backend]).denied(
        "bob reading alice's repository",
        "no access rule allows bob",
    );
    // Nothing is said of how this upstream treats paths, so another case is the same
    // repository to the rules: it goes by the rule for it, and it is the upstream that knows
    // no such path.
    let other_case = git(
        "alice",
        &["ls-remote", &url(&reflector, "/up/MyOrg/backend")],
    );
    // Where the upstream's file system takes names in any case, as that of a Mac does, it
    // knows the path after all.
    if world.test(&format!("-d {}", world.in_repository("MyOrg/backend", ""))) {
        other_case.ok("a path in another case, on a file system that takes any");
    } else {
        other_case.denied(
            "a path in another case",
            "does not appear to be a git repository",
        );
    }
    git(
        "bob",
        &["ls-remote", &url(&reflector, "/up/MyOrg/Backend.GIT")],
    )
    .denied(
        "another case getting bob past the rule",
        "no access rule allows bob",
    );
    git("alice", &["ls-remote", &url(&reflector, "/elsewhere/a/b")])
        .denied("a path without a rewrite", "not a known repository path");
    git("rogue", &["ls-remote", &backend]).denied("an unknown key", "Permission denied");
    reflector.upstream_refused(
        &git(
            "bob",
            &["ls-remote", &url(&reflector, "/up/otherorg/secret")],
        ),
        "an agent key the upstream doesn't know",
        "rejected the SSH agent key",
    );
}

/// A client whose key is in a file of keys that its identity names is that identity, for as
/// long as the key is in the file: the file is read again when it changes.
#[test]
fn a_key_in_a_file_of_keys_is_its_identitys() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    // The configuration the tests start from, with alice's key in a file as
    // `authorized_keys` is one, and no longer written out.
    let alice = world.public_key("alice");
    let written = format!("alice = [\"{alice}\"]");
    let config = world.config();
    assert!(config.contains(&written), "{config}");
    let named = "alice = [{ keys_from = \"keys/alice.keys\" }]";
    world.write_config(&config.replace(&written, named));
    let keys = world.at("reflector/keys/alice.keys");
    world
        .program("mkdir")
        .args(["-p", &world.at("reflector/keys")])
        .ok("making the directory of the keys");
    world.write(&keys, &format!("# alice's key\n\n{alice} alice\n"));
    world.bin(&["validate"]).ok("validating the configuration");

    let reflector = world.serve(&world.config_path());
    let backend = url(&reflector, "/up/myorg/backend");
    let fetch = || world.git("alice", &["ls-remote", &backend]);
    fetch().ok("alice's fetch, with her key in a file of keys");
    // With the key taken out of the file, the client is nobody the reflector knows.
    world.write(&keys, "# alice's key is gone\n");
    assert!(
        gr_e2e::wait_for(|| !fetch().run().success),
        "a key that left its file went on logging in"
    );
}

#[test]
fn the_upstreams_host_key_is_checked() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let fetch = world.git("alice", &["ls-remote", &url(&reflector, "/backend")]);
    fetch.ok("a fetch from an upstream whose key is known");
    reflector.reload_after(|| world.write_known_hosts("alice"));
    reflector.upstream_refused(
        &fetch,
        "an upstream with another key than the known one",
        "host key",
    );
    reflector.reload_after(|| world.write_known_hosts("up_hostkey"));

    // A key pinned under [hosts] decides on its own: known_hosts no longer counts for the host.
    let pinned = |key: &str| {
        let host = "[hosts.\"127.0.0.1\"]\n";
        let keys = format!("{host}keys = [\"{}\"]\n", world.public_key(key));
        world.config().replace(host, &keys)
    };
    reflector.reconfigure(&pinned("up_hostkey"));
    fetch.ok("a fetch from an upstream whose key is pinned");
    reflector.reconfigure(&pinned("alice"));
    reflector.upstream_refused(
        &fetch,
        "an upstream with another key than the pinned one",
        "not one pinned",
    );
}

#[test]
fn the_client_git_config_sends_upstream_urls_through_the_reflector() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    // The first reflector of a world is on the port its configuration names, which is the one
    // the rules it prints send clients to.
    let _reflector = world.reflector();
    let script = world
        .bin(&["client-git-config"])
        .ok("printing the client's git config");
    world.write(&world.at("client.sh"), &script);
    world
        .program("sh")
        .arg(world.at("client.sh"))
        .env("HOME", &world.at("home-alice"))
        .ok("applying the client's git config");
    // alice's key can't log in upstream, so only the reflector can answer for the upstream URL.
    let upstream = format!("{}/myorg/backend.git", world.upstream());
    world
        .git("alice", &["ls-remote", &upstream])
        .ok("a fetch of an upstream URL");
}

#[test]
fn writes_go_by_the_rules_and_are_recorded() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let (c1, c2, c3) = (world.at("c1"), world.at("c2"), world.at("c3"));
    let git = |who: &str, args: &[&str]| world.git(who, args);
    let backend = url(&reflector, "/up/myorg/backend.git");
    let docs = url(&reflector, "/up/myorg/docs");
    git("alice", &["clone", "-q", &backend, &c1]).ok("alice's clone");
    git("alice", &["clone", "-q", &docs, &c2]).ok("alice's clone of the docs");
    git(
        "alice",
        &[
            "-C",
            &c1,
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "agent work",
        ],
    )
    .ok("a commit");
    let upstream_has = |name: &str| {
        let verify = ["rev-parse", "-q", "--verify", name];
        world.upstream_git("myorg/backend", &verify).run().success
    };
    let push = |args: &[&str]| git("alice", &[&["-C", &c1, "push"], args].concat());
    push(&["-q", "origin", "HEAD:refs/heads/agent/x"]).ok("alice's push to a branch of hers");
    assert!(
        upstream_has("refs/heads/agent/x"),
        "the push didn't land upstream"
    );
    push(&["origin", "HEAD:main"]).denied("a push to main", "refs/heads/main is not allowed");
    push(&["origin", ":agent/x"]).denied("deleting a ref", "deleting refs/heads/agent/x");
    // A ref that an entry keeps read-only, though the entry after it is for it too.
    push(&["origin", "HEAD:agent/frozen"]).denied(
        "a push to a read-only ref",
        "refs/heads/agent/frozen is not allowed",
    );
    push(&["origin", "HEAD:agent/y", "HEAD:main"]).denied(
        "a push with one refused ref",
        "refs/heads/main is not allowed",
    );
    assert!(
        !upstream_has("refs/heads/agent/y"),
        "a refused push partly landed"
    );
    git(
        "alice",
        &["-C", &c2, "push", "origin", "HEAD:refs/heads/agent/z"],
    )
    .denied("a push to a read-only repository", "read-only access");
    git("bob", &["clone", "-q", &docs, &c3]).ok("bob's clone");
    git(
        "bob",
        &["-C", &c3, "commit", "-q", "--allow-empty", "-m", "docs"],
    )
    .ok("a commit");
    git("bob", &["-C", &c3, "push", "-q", "origin", "HEAD:main"])
        .ok("bob's push to main, falling back to a key file");
    git("bob", &["-C", &c3, "push", "-q", "origin", "HEAD:tmp"]).ok("bob creating a branch");
    git("bob", &["-C", &c3, "push", "-q", "origin", ":tmp"]).ok("bob deleting it");
    push(&["-q", "origin", "HEAD:refs/heads/agent/x"]).ok("a push of nothing new");

    let audit = reflector.audit();
    let has = |part: &str| audit.iter().any(|entry| entry.contains(part));
    assert!(has(r#""decision":"deny""#), "{audit:#?}");
    assert!(has(r#""refs":["refs/heads/agent/x"]"#), "{audit:#?}");
    let fallback = r#""upstream_credential":"fallback","upstream_credential_index":1"#;
    assert!(has(fallback), "{audit:#?}");
    // bob's rule for the docs allows any ref, and the refs he pushed are recorded all the same.
    let bobs = |entry: &&String| entry.contains(r#""identity":"bob""#);
    assert!(
        audit
            .iter()
            .filter(bobs)
            .any(|entry| entry.contains(r#""refs":["refs/heads/tmp"]"#)),
        "{audit:#?}"
    );
}

#[test]
fn a_request_whose_client_leaves_is_ended() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    // The client reads the ref advertisement and then disappears; the relay ends the request
    // and doesn't keep the upstream session open for it.
    let mut leaver = world.hold_fetch("alice", &reflector, "/up/myorg/backend");
    let before = reflector.audit().len();
    leaver.kill();
    assert!(
        gr_e2e::wait_for(|| reflector.audit().len() > before),
        "the relay kept a request whose client left"
    );
}

#[test]
fn a_signed_push_goes_by_the_rules_too() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let c1 = world.at("c1");
    world.make_key("signer");
    let backend = url(&reflector, "/up/myorg/backend.git");
    world
        .git("alice", &["clone", "-q", &backend, &c1])
        .ok("alice's clone");
    world
        .git(
            "alice",
            &[
                "-C",
                &c1,
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "signed work",
            ],
        )
        .ok("a commit");
    let signer = format!("user.signingkey={}", world.at("signer"));
    let signed = |refspec: &str| {
        let push = [
            "-C",
            &c1,
            "-c",
            "gpg.format=ssh",
            "-c",
            &signer,
            "push",
            "-q",
            "--signed",
        ];
        world.git("alice", &[&push[..], &["origin", refspec]].concat())
    };
    signed("HEAD:refs/heads/agent/signed").ok("a signed push to an allowed ref");
    let certificate = world.read(&world.in_repository("myorg/backend", "last-push-cert"));
    assert!(
        certificate.contains("refs/heads/agent/signed"),
        "the upstream got no push certificate: {certificate}"
    );
    signed("HEAD:main").denied(
        "a signed push to a refused ref",
        "refs/heads/main is not allowed",
    );
}

#[test]
fn on_the_host_the_upstreams_keys_reach_the_worlds_repositories_and_nothing_else() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    if !world.is_host() {
        eprintln!(
            "skipped: in a container the upstream has a user of its own, with nothing but the \
             world's repositories to reach"
        );
        return;
    }
    // On the host the upstream logs its keys in as the user who runs the tests, so what the
    // keys get is held to git, for the repositories of this world.
    let backend = world.in_repository("myorg/backend", "");
    let backend = backend.trim_end_matches('/');
    let refs = world
        .upstream_ssh("deploy", &[&format!("git-upload-pack '{backend}'")])
        .run();
    assert!(refs.stdout.contains("refs/heads/main"), "{}", refs.text());
    let refused = "only git, for the repositories of this test";
    let elsewhere = format!("git-upload-pack '{}'", world.at("seed"));
    let climbing = format!("git-upload-pack '{backend}/../../../seed'");
    for (what, command) in [
        ("a repository that isn't the world's", elsewhere.as_str()),
        ("a path that climbs out of the world's", climbing.as_str()),
        (
            "a repository somewhere else on the host",
            "git-upload-pack '/tmp'",
        ),
        ("another command", "cat /etc/hostname"),
        ("a command after git's", "git-upload-pack '/tmp'; id"),
    ] {
        world
            .upstream_ssh("deploy", &[command])
            .denied(what, refused);
    }
    world.upstream_ssh("deploy", &[]).denied("a shell", refused);
    world
        .upstream_ssh("alice", &["git-upload-pack '/tmp'"])
        .denied("a key the upstream doesn't let in", "Permission denied");
}

#[test]
fn nothing_but_git_is_served() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let ssh = |args: &[&str]| world.ssh("alice", &reflector, args);
    ssh(&[]).denied("a shell", "no shell access");
    ssh(&["cat /etc/passwd"]).denied("another command", "only git fetch");
    ssh(&["git-upload-pack '/up/../../etc/x'"]).denied("a path that climbs out", "invalid");
    ssh(&["git-upload-pack '/up/--upload-pack=touch /tmp/pwn'"])
        .denied("an option in the path's place", "invalid");
    ssh(&["git-upload-pack '/up/a/b'\\''; id'"]).denied("a quote in the path", "invalid");
    // Each of these fails in one of two ways, by the version of the client.
    let fails_saying = |ran: gr_e2e::process::Output, what: &str, either: [&str; 2]| {
        let text = ran.text();
        assert!(!ran.success, "{what} succeeded, and wasn't to:\n{text}");
        assert!(
            either.iter().any(|pattern| text.contains(pattern)),
            "{what} failed without saying one of {either:?}:\n{text}"
        );
    };
    let forward = format!("-W127.0.0.1:{}", world.upstream_port);
    fails_saying(
        ssh(&[&forward]).run(),
        "port forwarding",
        ["prohibited", "failed"],
    );
    // With the same options as every other client, so with nothing of the user's.
    let sftp = format!(
        "echo ls | sftp -b - {options} -P {port} git@127.0.0.1",
        options = world.ssh_options("alice").join(" "),
        port = reflector.port,
    );
    fails_saying(
        world.sh(&sftp).run(),
        "sftp",
        ["subsystem request failed", "Connection closed"],
    );
}
