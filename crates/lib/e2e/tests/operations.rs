//! What the reflector's operator has: limits, metrics and the control API.

/// The script that asks the metrics listener for a path.
const METRICS_GET: &str = include_str!("operations-metrics-get.sh");

/// How long a script that asks a listener one thing may take, in seconds.
const SHORT_LIMIT: std::num::NonZeroU32 = std::num::NonZeroU32::new(5).expect("not 0");

/// How long the client that never sends an SSH banner may take, in seconds: longer than a
/// login gets.
const SILENT_LIMIT: std::num::NonZeroU32 = std::num::NonZeroU32::new(10).expect("not 0");

/// The configuration these tests run under: the one the tests start from, with the metrics
/// listener and the control API on, tight limits, and a rule that has what bob asks of the
/// backend confirmed through the control API.
fn config(world: &gr_e2e::World) -> String {
    indoc::formatdoc!(
        r#"
        metrics_listen = "127.0.0.1:{metrics}"
        control_socket = "control.sock"
        {base}
        [limits]
        connections = 2
        connections_per_identity = 1
        login_timeout_seconds = 2

        [[repositories]]
        identities = ["bob"]
        url = "{up}/myorg/backend"
        upstream_credential = "fallback"
        confirm = true
        "#,
        base = world.config(),
        metrics = world.metrics_port,
        up = world.upstream(),
    )
}

/// Starts a reflector of `world` under [`config`].
fn start(world: &gr_e2e::World) -> gr_e2e::Reflector<'_> {
    world.write_config(&config(world));
    world.serve(&world.config_path())
}

/// The response to a GET of `path` from the metrics listener, headers and all.
fn metrics_get(world: &gr_e2e::World, path: &str) -> String {
    let ran = world
        .sh_within(SHORT_LIMIT, METRICS_GET)
        .args(["bash", &world.metrics_port.to_string(), path])
        .run();
    ran.stdout.replace('\r', "")
}

/// The value of the series `series` in `page`, if it is there.
fn metric(page: &str, series: &str) -> Option<f64> {
    let line = page.lines().find(|line| line.starts_with(series))?;
    line.rsplit(' ').next()?.parse().ok()
}

/// Checks that `series` in `page` counts at least one, for `what` it counts.
#[track_caller]
fn at_least_one(page: &str, what: &str, series: &str) {
    let value = metric(page, series);
    assert!(
        value.is_some_and(|value| value >= 1.0),
        "{what} isn't counted ({value:?}):\n{page}"
    );
}

/// The name of the first entry under `key` in `state`, the control API's state as JSON.
fn first_name(state: &str, key: &str) -> Option<String> {
    let (_, after) = state.split_once(&format!("\"{key}\":{{\""))?;
    let (name, _) = after.split_once('"')?;
    Some(name.to_owned())
}

#[test]
fn connections_and_logins_are_limited() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = start(&world);
    let port = reflector.port;
    // A client that connects and never sends an SSH banner is hung up on.
    let silent = format!("exec 3<>/dev/tcp/127.0.0.1/{port}; cat <&3 >/dev/null");
    let started = std::time::Instant::now();
    let hung_up_on = world.sh_within(SILENT_LIMIT, &silent).run();
    let waited = started.elapsed();
    // It connected, was kept for the time a login gets, which is two seconds here, and no
    // longer than that.
    assert!(
        hung_up_on.success,
        "the silent client: {}",
        hung_up_on.text()
    );
    assert!(
        (std::time::Duration::from_secs(1)..=std::time::Duration::from_secs(5)).contains(&waited),
        "a silent client kept its connection for {waited:?}"
    );

    let mut alices = world.hold_fetch("alice", &reflector, "/up/myorg/backend.git");
    world
        .upload_pack("alice", &reflector, "/up/myorg/backend.git")
        .denied("a second connection of one identity", "Permission denied");
    let mut bobs = world.hold_fetch("bob", &reflector, "/up/myorg/docs");
    // Two connections are open, so the third is closed before the SSH banner.
    let banner = format!("exec 3<>/dev/tcp/127.0.0.1/{port}; head -c 3 <&3");
    let third = world.sh_within(SHORT_LIMIT, &banner).run();
    assert!(
        !third.stdout.contains("SSH"),
        "a connection over the limit was served"
    );
    for held in [&mut alices, &mut bobs] {
        held.close_input();
        assert!(held.ends_within(gr_e2e::WAIT), "a held fetch didn't end");
    }
    let freed = |reflector: &gr_e2e::Reflector<'_>| {
        let ran = world
            .upload_pack("alice", reflector, "/up/myorg/backend.git")
            .run();
        ran.stdout.contains("refs/heads/main")
    };
    assert!(
        gr_e2e::wait_for(|| freed(&reflector)),
        "a freed slot was still taken:\n{}",
        reflector.log()
    );

    let page = metrics_get(&world, "/metrics");
    at_least_one(
        &page,
        "the connection over the limit",
        r#"git_reflector_connections_total{result="refused"}"#,
    );
    at_least_one(
        &page,
        "the login over the identity's limit",
        r#"git_reflector_logins_total{result="identity_over_limit"}"#,
    );
    at_least_one(
        &page,
        "the client that never logged in",
        r#"git_reflector_logins_total{result="timed_out"}"#,
    );
}

#[test]
fn metrics_are_served() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = start(&world);
    let fetched = world
        .upload_pack("alice", &reflector, "/up/myorg/backend.git")
        .run();
    assert!(
        fetched.stdout.contains("refs/heads/main"),
        "{}",
        fetched.text()
    );
    let allowed = r#"git_reflector_requests_total{service="git-upload-pack",decision="allow",identity="alice"}"#;
    // The request is counted once it has ended, which is a moment after its client has.
    let mut page = String::new();
    gr_e2e::wait_for(|| {
        page = metrics_get(&world, "/metrics");
        metric(&page, allowed).is_some()
    });
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(
        page.contains("\ncontent-type: text/plain; version=0.0.4"),
        "{page}"
    );
    at_least_one(&page, "a fetch that went through", allowed);
    at_least_one(
        &page,
        "what was relayed to the client",
        r#"git_reflector_relayed_bytes_total{direction="to_client"}"#,
    );
    let build = page
        .lines()
        .find(|line| line.starts_with("git_reflector_build_info{version=\""));
    assert!(
        build.is_some_and(|line| line.ends_with("\"} 1")),
        "no build info:\n{page}"
    );
    assert!(
        metrics_get(&world, "/other").starts_with("HTTP/1.1 404"),
        "another path was served"
    );
    let over_control = world
        .bin(&["control", "metrics"])
        .ok("the metrics over the control API");
    at_least_one(&over_control, "a fetch, over the control API", allowed);
}

#[test]
fn the_state_has_transfers_which_can_be_terminated() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let mut reflector = start(&world);
    let control = |args: &[&str]| world.bin(&[&["control"], args].concat());
    let socket = world.at("reflector/control.sock");
    assert!(
        world.test(&format!("-S {socket}")),
        "there is no control socket"
    );
    let mode = world.mode(&socket);
    assert_eq!(
        mode.trim(),
        "600",
        "the control socket isn't its user's alone"
    );
    let state = control(&["state"]).ok("the state at rest");
    assert!(state.starts_with(r#"{"type":"snapshot","#), "{state}");
    assert!(state.contains(r#""transfers":{}"#), "{state}");

    let mut follower = control(&["follow"]).hold();
    let held = world.hold_fetch("alice", &reflector, "/up/myorg/backend.git");
    let state = control(&["state"]).ok("the state with a fetch in progress");
    let transfer = first_name(&state, "transfers").expect("a transfer in the state");
    for part in [
        r#""identity":"alice""#,
        r#""service":"git-upload-pack""#,
        "myorg/backend",
    ] {
        assert!(state.contains(part), "the state has no {part}:\n{state}");
    }
    let started = std::time::Instant::now();
    control(&["terminate", &transfer]).ok("terminating the transfer by its name");
    // The client is told at once; its process stays for as long as its input is open.
    assert!(
        gr_e2e::wait_up_to(std::time::Duration::from_secs(3), || {
            held.stderr().contains("the request was terminated")
        }),
        "the client wasn't told within {:?}: {}",
        started.elapsed(),
        held.stderr()
    );
    let at_rest = || {
        control(&["state"])
            .run()
            .stdout
            .contains(r#""transfers":{}"#)
    };
    assert!(gr_e2e::wait_for(at_rest), "the state kept the transfer");
    control(&["terminate", "999"]).denied(
        "terminating a transfer that isn't there",
        "there is no transfer 999",
    );
    // The API shows the settings and changes none.
    control(&["reset"]).denied(
        "a command that changes the settings",
        "unrecognized subcommand",
    );
    let terminated = r#""reason":"the request was terminated""#;
    assert!(
        gr_e2e::wait_for(|| reflector
            .audit()
            .iter()
            .any(|entry| entry.contains(terminated))),
        "the audit log has no termination"
    );
    let ended = r#""ending":{"outcome":"terminated"}"#;
    assert!(
        gr_e2e::wait_for(|| follower.stdout().contains(ended)),
        "the follower didn't see the terminated end:\n{}",
        follower.stdout()
    );
    let followed = follower.stdout();
    assert!(followed.starts_with(r#"{"type":"snapshot","#), "{followed}");
    assert!(
        followed.contains(r#""type":"transfer_started""#),
        "{followed}"
    );

    drop(held);
    reflector.signal("TERM");
    assert!(
        reflector.ends_within(gr_e2e::WAIT),
        "the reflector didn't stop"
    );
    assert!(
        follower.ends_within(std::time::Duration::from_secs(5)),
        "the follower outlived the reflector"
    );
    assert!(
        !world.test(&format!("-e {socket}")),
        "the control socket outlived the reflector"
    );
    control(&["state"]).denied(
        "asking a reflector that isn't running",
        "is the reflector running",
    );
    assert!(
        !world.listens(world.metrics_port),
        "the metrics listener outlived the reflector"
    );
}

#[test]
fn what_the_access_rules_refuse_is_kept_for_someone_to_decide() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = start(&world);
    let control = |args: &[&str]| world.bin(&[&["control"], args].concat());
    let state = || control(&["state"]).run().stdout;
    // No rule names alice for a repository outside her organization.
    let ask = || {
        world
            .upload_pack("alice", &reflector, "/up/elsewhere/tools.git")
            .denied("a fetch no rule allows", "no access rule allows alice");
    };
    ask();
    let kept = state();
    let repository = format!(r#""repository":"{}/elsewhere/tools.git""#, world.upstream());
    for part in [
        r#""identity":"alice""#,
        repository.as_str(),
        r#""reason":"unknown_repository""#,
        r#""read":true,"write":false"#,
    ] {
        assert!(kept.contains(part), "the state has no {part}:\n{kept}");
    }
    let name = first_name(&kept, "access_refusals").expect("an access refusal in the state");
    control(&["forget-refusal", &name]).ok("dismissing the access refusal");
    assert!(
        state().contains(r#""access_refusals":{}"#),
        "the refusal stayed"
    );
    // Refused again, it is kept again; and once the file has a rule that allows it, it is
    // refused no more.
    ask();
    assert!(
        state().contains(&repository),
        "the refusal wasn't kept again"
    );
    // A rule for it goes into the file, as a script would put one there for what the state
    // shows.
    let up = world.upstream();
    let rules = |args: &[&str]| world.bin(&[&["repositories"], args].concat());
    let elsewhere = format!(
        r#"{{"identities":["alice"],"url":"{up}/elsewhere/*","upstream_credential":"any-agent"}}"#
    );
    rules(&["insert", "--json", &elsewhere]).ok("putting in a rule for what was refused");
    assert!(
        gr_e2e::wait_for(|| state().contains(r#""access_refusals":{}"#)),
        "the refusal outlived the rule that allows it:\n{}",
        state()
    );

    // Alice may fetch from the docs and not push to them: a rule decides, and doesn't allow
    // it.
    world
        .ssh(
            "alice",
            &reflector,
            &["git-receive-pack '/up/myorg/docs.git'"],
        )
        .denied("a push a rule doesn't allow", "read-only access");
    let kept = state();
    for part in [r#""reason":"not_allowed""#, r#""read":false,"write":true"#] {
        assert!(kept.contains(part), "the state has no {part}:\n{kept}");
    }
    // The rule that decides is found by who asked for what, and one that allows the push
    // goes in ahead of it.
    let docs = format!("{up}/myorg/docs.git");
    let deciding = rules(&["show", "--deciding", "alice", &docs]).run().stdout;
    assert!(
        deciding.contains(&format!(r#""url": "{up}/myorg/*""#))
            && deciding.contains(r#""index": "#),
        "{deciding}"
    );
    let pushing = format!(
        r#"{{"identities":["alice"],"url":"{up}/myorg/docs","upstream_credential":"any-agent","push":true}}"#
    );
    rules(&[
        "insert",
        "--json",
        &pushing,
        "--before",
        "--deciding",
        "alice",
        &docs,
    ])
    .ok("putting a rule in ahead of the one that decides");
    assert!(
        gr_e2e::wait_for(|| state().contains(r#""access_refusals":{}"#)),
        "the refusal outlived the rule that allows the push:\n{}",
        state()
    );
    // It decides now, and is taken out again by what it says; a rule that names what the
    // configuration doesn't have is not put in.
    let now = rules(&["show", "--deciding", "alice", &docs]).run().stdout;
    assert!(now.contains(r#""push": true"#), "{now}");
    // Bob has a rule that says the same of the docs, so that much names no one rule.
    let says = format!(r#"{{"url":"{up}/myorg/docs","push":true}}"#);
    rules(&["remove", "--match", &says]).denied(
        "what two rules say",
        "more than one entry of repositories matches",
    );
    let says = says.replace('{', r#"{"identities":["alice"],"#);
    rules(&["remove", "--match", &says]).ok("taking the rule out by what it says");
    let again = rules(&["show", "--deciding", "alice", &docs]).run().stdout;
    assert!(!again.contains(r#""push": true"#), "{again}");
    let nobodys = elsewhere.replace("alice", "nobody");
    rules(&["insert", "--json", &nobodys, "--first"])
        .denied("a rule for an identity there isn't", "unknown identity");
}

#[test]
fn keys_of_no_identity_are_kept_for_someone_to_decide() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = start(&world);
    let control = |args: &[&str]| world.bin(&[&["control"], args].concat());
    let state = || control(&["state"]).run().stdout;
    world.make_key("stranger");
    let knock = || {
        world
            .upload_pack("stranger", &reflector, "/up/myorg/backend.git")
            .denied("a key that belongs to no identity", "Permission denied");
    };
    knock();
    let offered = format!(
        r#""unknown_keys":{{"1":{{"key":"{}""#,
        world.public_key("stranger")
    );
    let kept = state();
    assert!(
        kept.contains(&offered),
        "the key isn't in the state:\n{kept}"
    );
    assert!(kept.contains(r#""last_user":"git""#), "{kept}");
    let name = first_name(&kept, "unknown_keys").expect("an unknown key in the state");
    control(&["forget-key", &name]).ok("dismissing the unknown key");
    assert!(state().contains(r#""unknown_keys":{}"#), "the key stayed");
    // Offered again, it is kept again; and once the file gives it to an identity, it is
    // unknown no more.
    knock();
    assert!(
        state().contains(r#""last_user":"git""#),
        "the key wasn't kept again"
    );
    world
        .bin(&[
            "identities",
            "add",
            "guest",
            "--key-file",
            &world.at("stranger.pub"),
        ])
        .ok("adding the key to an identity in the configuration file");
    let guest_known = || {
        let state = state();
        state.contains(r#""unknown_keys":{}"#) && state.contains(r#""guest":["ssh-ed25519 "#)
    };
    assert!(
        gr_e2e::wait_for(guest_known),
        "the settings don't have the guest:\n{}",
        state()
    );
    // Another key is put in the place of the guest's, by the line itself: the first is a
    // stranger's again.
    world.make_key("visitor");
    let visitor = format!("{} visitor", world.public_key("visitor"));
    world
        .bin(&["identities", "set", "guest", "--key", &visitor])
        .ok("putting another key in the place of the guest's");
    assert!(
        gr_e2e::wait_for(|| state().contains(&world.public_key("visitor"))),
        "the settings don't have the guest's new key:\n{}",
        state()
    );
    knock();
    assert!(
        !state().contains(r#""unknown_keys":{}"#),
        "the guest's first key isn't a stranger's again"
    );
    // An identity no rule names is taken out whole.
    world
        .bin(&["identities", "remove", "guest"])
        .ok("taking the guest out of the configuration file");
    assert!(
        gr_e2e::wait_for(|| !state().contains(r#""guest":["#)),
        "the settings still have the guest:\n{}",
        state()
    );
    world
        .bin(&["identities", "remove", "alice"])
        .denied("taking out an identity that rules name", "unknown identity");
}

#[test]
fn the_published_api_description_is_the_one_served() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let _reflector = start(&world);
    let served = world
        .bin(&["control", "openapi"])
        .ok("the served description");
    let published =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../api/control.openapi.json");
    let published = std::fs::read_to_string(published).expect("the published description");
    // Whatever order the two have their keys in.
    let served: serde_json::Value = serde_json::from_str(&served).expect("JSON from the reflector");
    let published: serde_json::Value = serde_json::from_str(&published).expect("JSON in the file");
    assert!(
        served == published,
        "api/control.openapi.json is not what the reflector serves; run \
         `GR_UPDATE_OPENAPI=true cargo test --workspace` to write it anew"
    );
}

#[test]
fn requests_to_be_confirmed_wait_for_an_answer() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = start(&world);
    let control = |args: &[&str]| world.bin(&[&["control"], args].concat());
    let fetch = || world.upload_pack("bob", &reflector, "/up/myorg/backend.git");
    fetch().denied(
        "a request to be confirmed with nobody to ask",
        "nobody is there to ask",
    );
    let answering = control(&["follow", "--prompts"]).hold();
    assert!(
        gr_e2e::wait_for(|| answering.stdout().contains(r#""type":"snapshot""#)),
        "the client that answers didn't get its snapshot"
    );
    // Runs bob's fetch and answers its prompt with `answer`. Returns what the fetch wrote.
    let confirmed_fetch = |answer: &str| {
        let mut asking = fetch().hold();
        let mut prompt = None;
        gr_e2e::wait_for(|| {
            prompt = first_name(&control(&["state"]).run().stdout, "prompts");
            prompt.is_some()
        });
        let prompt = prompt.expect("a prompt in the state");
        control(&["answer", &prompt, answer]).ok("answering the prompt");
        asking.close_input();
        assert!(
            asking.ends_within(gr_e2e::WAIT),
            "the asked fetch didn't end"
        );
        (asking.stdout(), asking.stderr())
    };
    let (out, err) = confirmed_fetch("allow");
    assert!(
        out.contains("refs/heads/main"),
        "the allowed request: {err}"
    );
    let (out, err) = confirmed_fetch("deny");
    assert!(
        err.contains("was denied") && !out.contains("refs/heads/main"),
        "the denied request: {err}"
    );
    let followed = answering.stdout();
    for part in [
        r#""type":"prompt_opened""#,
        r#""outcome":"allowed""#,
        r#""outcome":"denied""#,
    ] {
        assert!(
            followed.contains(part),
            "the stream has no {part}:\n{followed}"
        );
    }

    // A client that answers prompts and has stalled: its stream stays open, and it takes
    // nothing in.
    answering.signal("STOP");
    let stalled = std::time::Instant::now();
    fetch().denied(
        "a request to be confirmed while the client that answers has stalled",
        "nobody is there to ask",
    );
    let waited = stalled.elapsed().as_secs();
    assert!(
        (4..20).contains(&waited),
        "the request waited {waited}s for a stalled client, and is to wait for the client's \
         word, not for the minute an answer gets"
    );
    answering.signal("CONT");
    let (out, err) = confirmed_fetch("allow");
    assert!(
        out.contains("refs/heads/main"),
        "the request after the client came back: {err}"
    );
}
