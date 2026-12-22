//! A reflector over its life: its settings changing under it, and its stopping.

/// The URL of the request path `path` on `reflector`.
fn url(reflector: &gr_e2e::Reflector<'_>, path: &str) -> String {
    format!("{}{path}", reflector.url())
}

/// A little while, for a signal to be taken or a connection to settle.
fn pause(millis: u64) {
    std::thread::sleep(std::time::Duration::from_millis(millis));
}

#[test]
fn key_exchange_can_be_post_quantum_only() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let classic = "-oKexAlgorithms=curve25519-sha256";
    reflector.reconfigure(&format!(
        "key_exchange = \"post-quantum-only\"\n{}",
        world.config()
    ));
    world
        .git(
            "alice",
            &["ls-remote", &url(&reflector, "/up/myorg/backend")],
        )
        .ok("stock ssh getting in, and the reflector reaching the upstream");
    world.ssh("alice", &reflector, &[classic]).denied(
        "a client without a post-quantum key exchange",
        "no matching key exchange",
    );
    reflector.reconfigure(&world.config());
    world.ssh("alice", &reflector, &[classic]).denied(
        "the same client with post-quantum only first",
        "no shell access",
    );
}

#[test]
fn the_configuration_is_loaded_again_when_told_and_when_it_changes() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let reflector = world.reflector();
    let docs = url(&reflector, "/up/myorg/docs");
    reflector.reload_after(|| reflector.signal("HUP"));
    reflector.reconfigure(&format!("{}this is not toml\n", world.config()));
    assert!(
        reflector.log().contains("keeping the one in use"),
        "a broken configuration wasn't reported:\n{}",
        reflector.log()
    );
    world
        .git("bob", &["ls-remote", &docs])
        .ok("a fetch under the configuration that stays in use");
    let bobs_key = format!("bob = [\"{}\"]", world.public_key("bob"));
    reflector.reconfigure(&world.config().replace(&bobs_key, "bob = []"));
    world.git("bob", &["ls-remote", &docs]).denied(
        "a fetch with a key the file no longer has",
        "Permission denied",
    );
}

#[test]
fn a_stop_waits_for_the_transfer_in_progress() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let mut reflector = world.reflector();
    let mut held = world.hold_fetch("alice", &reflector, "/up/myorg/backend.git");
    reflector.signal("TERM");
    pause(1000);
    assert!(!reflector.ended(), "the reflector stopped mid-transfer");
    assert!(
        !world.listens(reflector.port),
        "a stopping reflector still takes connections"
    );
    held.close_input();
    assert!(held.ends_within(gr_e2e::WAIT), "the transfer didn't end");
    assert!(
        reflector.ends_within(gr_e2e::WAIT),
        "the reflector didn't stop after the transfer:\n{}",
        reflector.log()
    );
    assert!(
        held.stdout().contains("refs/heads/main"),
        "the transfer was cut short: {}",
        held.stderr()
    );
}

#[test]
fn an_idle_connection_doesnt_hold_a_stop_up() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let mut reflector = world.reflector();
    let mut idle = world.ssh("alice", &reflector, &["-N"]).hold(&world);
    pause(1000);
    reflector.signal("TERM");
    let prompt = std::time::Duration::from_secs(5);
    assert!(
        reflector.ends_within(prompt),
        "an idle connection held the stop up"
    );
    assert!(
        idle.ends_within(prompt) && idle.stderr().contains("shutting down"),
        "the idle client wasn't disconnected with a reason: {}",
        idle.stderr()
    );
}

#[test]
fn a_second_stop_cuts_the_transfer_off() {
    let Some(world) = gr_e2e::World::start() else {
        return;
    };
    let mut reflector = world.reflector();
    let held = world.hold_fetch("alice", &reflector, "/up/myorg/backend.git");
    reflector.signal("TERM");
    pause(500);
    reflector.signal("TERM");
    assert!(
        reflector.ends_within(std::time::Duration::from_secs(5)),
        "the reflector didn't stop on a second signal:\n{}",
        reflector.log()
    );
    assert!(
        gr_e2e::wait_for(|| held.stderr().contains("cut off")),
        "the client wasn't told why: {}",
        held.stderr()
    );
}
