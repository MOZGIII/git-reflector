//! Regression tests of the reflector in one process: a fake upstream, the real server, and a
//! client that sends what stock `ssh` won't.

/// An upstream `git-receive-pack`: it advertises, reads the push to EOF, and exits 0.
async fn receive_pack(mut running: gr_testkit::fake_upstream::RunningCommand) {
    running
        .send(gr_testkit::pkt::receive_pack_advertisement())
        .await;
    running.read_to_eof().await;
    running.exit(0).await;
}

/// An upstream `git-upload-pack` that advertises its refs and then ignores everything,
/// EOF included.
async fn stubborn_upload_pack(running: gr_testkit::fake_upstream::RunningCommand) {
    running
        .send(gr_testkit::pkt::upload_pack_advertisement())
        .await;
    running.hang().await;
}

/// A scenario whose upstream runs `receive_pack` for every command.
async fn pushing(rules: &str) -> gr_testkit::Scenario {
    gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        rules,
        receive_pack,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_recorded_before_its_connection_is_wound_down() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let started = std::time::Instant::now();
    let output = alice
        .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
        .await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    // The client keeps its connection, as one that sends more requests does. Winding the
    // request down then takes the relay its whole grace period, of two seconds.
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Allow { .. }),
        "{entry:?}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_request_frees_its_place_on_the_connection_at_once() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    // As many requests at once as one connection may have open.
    let push = || alice.run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH);
    let outputs = futures::future::join_all((0..16).map(|_| push())).await;
    for output in outputs {
        assert_eq!(output.exit_status, Some(0), "{output:?}");
    }
    // Each one's place is free again once it is over, not after the relay's grace period: the
    // connection takes as many channels again right away.
    let channels = futures::future::join_all((0..16).map(|_| alice.try_channel())).await;
    for channel in &channels {
        assert!(channel.is_ok(), "{:?}", channel.as_ref().err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_does_not_wait_on_delayed_acknowledgements() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    // A connection to the upstream that leaves its small packets to wait for acknowledgements
    // loses some forty milliseconds to each wait, and a request has a few: every request
    // then takes well over that. The fastest of many is what a busy machine slows least, so
    // it tells the two apart where the sum of them wouldn't.
    let mut fastest = std::time::Duration::MAX;
    for _ in 0..20 {
        let started = std::time::Instant::now();
        let output = alice
            .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
            .await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        fastest = fastest.min(started.elapsed());
    }
    assert!(
        fastest < std::time::Duration::from_millis(40),
        "the fastest request took {fastest:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_metrics_count_connections_logins_and_requests() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let push = alice
        .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
        .await;
    assert_eq!(push.exit_status, Some(0), "{push:?}");
    let nowhere = alice.run("git-upload-pack '/nowhere/x'", b"").await;
    assert_eq!(nowhere.exit_status, Some(1), "{nowhere:?}");
    let no_command = alice.run("ls", b"").await;
    assert_eq!(no_command.exit_status, Some(1), "{no_command:?}");
    scenario.reflector.audit.wait_for(2).await;

    let text = scenario.reflector.metrics.render();
    let has = |line: &str| text.lines().any(|have| have == line);
    for line in [
        "git_reflector_connections_open 1",
        "git_reflector_connections_total{result=\"accepted\"} 1",
        "git_reflector_logins_total{result=\"accepted\"} 1",
        "git_reflector_logins_total{result=\"unknown_key\"} 0",
        "git_reflector_requests_total{service=\"git-receive-pack\",decision=\"allow\",identity=\"alice\"} 1",
        "git_reflector_requests_total{service=\"git-upload-pack\",decision=\"deny\",identity=\"alice\"} 1",
        "git_reflector_requests_total{service=\"none\",decision=\"deny\",identity=\"alice\"} 1",
        "git_reflector_request_duration_seconds_count{service=\"git-receive-pack\"} 1",
        // Only the allowed request reached the upstream.
        "git_reflector_upstream_connect_duration_seconds_count 1",
        "git_reflector_upstream_failures_total{reason=\"vanished\"} 0",
        // The push's flush packet went up, and the upstream's advertisement came down.
        "git_reflector_relayed_bytes_total{direction=\"to_upstream\"} 4",
    ] {
        assert!(has(line), "no line {line:?} in\n{text}");
    }
    let advertisement = gr_testkit::pkt::receive_pack_advertisement().len();
    assert!(
        has(&format!(
            "git_reflector_relayed_bytes_total{{direction=\"to_client\"}} {advertisement}"
        )),
        "{text}"
    );

    // A connection that ends is no longer open.
    alice.vanish().await;
    let closed = async {
        loop {
            let text = scenario.reflector.metrics.render();
            if text
                .lines()
                .any(|have| have == "git_reflector_connections_open 0")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), closed)
        .await
        .expect("the connection never counted as closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_metrics_count_a_login_with_an_unknown_key() {
    let scenario = pushing("").await;
    let stranger = gr_testkit::keys::generate();
    assert!(!gr_testkit::Client::logs_in(scenario.reflector.addr, &stranger).await);
    let text = scenario.reflector.metrics.render();
    for line in [
        "git_reflector_logins_total{result=\"unknown_key\"} 1",
        "git_reflector_logins_total{result=\"accepted\"} 0",
    ] {
        assert!(text.lines().any(|have| have == line), "{line}\n{text}");
    }
}

/// Waits until the reflector's state has `count` transfers, and returns their names.
async fn wait_for_transfers(
    reflector: &gr_testkit::Reflector,
    count: usize,
) -> Vec<gr_control_state::TransferId> {
    let reached = async {
        loop {
            let state = reflector.state.snapshot().state;
            if state.transfers.len() == count {
                return state.transfers.keys().copied().collect();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), reached)
        .await
        .unwrap_or_else(|_| panic!("the state never had {count} transfer(s)"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_is_in_the_state_and_one_is_terminated_alone() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        stubborn_upload_pack,
    )
    .await;
    let reflector = &scenario.reflector;
    let alice = scenario.alice().await;
    let mut following = reflector.state.follow();
    assert!(following.snapshot.state.transfers.is_empty());

    // Two fetches that never end by themselves.
    let mut first = alice.channel().await;
    first
        .exec(true, "git-upload-pack '/up/repo'")
        .await
        .unwrap();
    let first_id = wait_for_transfers(reflector, 1).await[0];
    let mut second = alice.channel().await;
    second
        .exec(true, "git-upload-pack '/up/other'")
        .await
        .unwrap();
    let ids = wait_for_transfers(reflector, 2).await;
    let second_id = ids.into_iter().find(|id| *id != first_id).unwrap();
    let state = reflector.state.snapshot().state;
    let transfer = &state.transfers[&first_id];
    assert_eq!(transfer.identity, "alice");
    assert_eq!(transfer.service, gr_control_state::GitService::UploadPack);
    assert!(transfer.repository.ends_with("/srv/repo"), "{transfer:?}");
    // A request the policy refuses is no transfer.
    let refused = alice.run("git-upload-pack '/nowhere/x'", b"").await;
    assert_eq!(refused.exit_status, Some(1));
    assert_eq!(reflector.state.snapshot().state.transfers.len(), 2);

    // The first one is terminated: its client is told, and it is recorded as an error.
    reflector.transfers.terminate(first_id).unwrap();
    let output = gr_testkit::client::collect_output(&mut first).await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("the request was terminated"), "{stderr}");
    assert_eq!(wait_for_transfers(reflector, 1).await, [second_id]);
    let entry = reflector.audit.wait_for(1).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason == "the request was terminated"),
        "{entry:?}"
    );
    assert_eq!(
        reflector.transfers.terminate(first_id),
        Err(gr_control_transfers::TerminateError(first_id))
    );

    // The second one goes on, and still gets what its upstream sends.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), second.wait())
            .await
            .is_ok(),
        "the other transfer got nothing"
    );
    assert_eq!(reflector.state.snapshot().state.transfers.len(), 1);

    // What a follower saw, applied in order, is the state: two starts and the terminated end,
    // with progress between.
    let mut state = following.snapshot.state.clone();
    let mut revision = following.snapshot.revision;
    let mut endings = Vec::new();
    while let Ok(revised) = following.changes.try_recv() {
        assert_eq!(revised.revision, revision.next());
        state.apply(&revised.change).unwrap();
        revision = revised.revision;
        if let gr_control_state::Change::TransferEnded { id, ending, .. } = &revised.change {
            endings.push((*id, ending.clone()));
        }
    }
    assert_eq!(endings, [(first_id, gr_control_state::Ending::Terminated)]);
    assert_eq!(state, reflector.state.snapshot().state);
    drop(second);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_that_finishes_leaves_the_state_with_its_count() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let mut following = scenario.reflector.state.follow();
    let push = alice
        .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
        .await;
    assert_eq!(push.exit_status, Some(0), "{push:?}");
    wait_for_transfers(&scenario.reflector, 0).await;
    let mut ended = None;
    while let Ok(revised) = following.changes.try_recv() {
        if let gr_control_state::Change::TransferEnded {
            relayed, ending, ..
        } = &revised.change
        {
            ended = Some((*relayed, ending.clone()));
        }
    }
    let (relayed, ending) = ended.expect("the transfer never ended in the state");
    assert_eq!(
        ending,
        gr_control_state::Ending::Finished { exit_status: 0 }
    );
    assert_eq!(relayed.bytes_to_upstream, 4);
    assert_eq!(
        usize::try_from(relayed.bytes_to_client).unwrap(),
        gr_testkit::pkt::receive_pack_advertisement().len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_belongs_to_no_identity_is_in_the_state() {
    let scenario = pushing("").await;
    let stranger = gr_testkit::keys::generate();
    assert!(!gr_testkit::Client::logs_in(scenario.reflector.addr, &stranger).await);
    // A key that does belong to one is none to decide about.
    let alice = scenario.alice().await;
    let state = scenario.reflector.state.snapshot().state;
    assert_eq!(state.unknown_keys.len(), 1, "{:?}", state.unknown_keys);
    let kept = state.unknown_keys.values().next().unwrap();
    assert_eq!(kept.key, gr_testkit::keys::line(stranger.public_key()));
    assert_eq!(
        kept.fingerprint,
        stranger
            .public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    );
    assert_eq!(kept.last_user, "git");
    assert!(kept.last_peer.ip().is_loopback());
    // Offered again, it is the same key.
    assert!(!gr_testkit::Client::logs_in(scenario.reflector.addr, &stranger).await);
    assert_eq!(
        scenario.reflector.state.snapshot().state.unknown_keys.len(),
        1
    );
    alice.vanish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_access_rules_refuse_is_in_the_state() {
    // Alice may fetch from one repository under `/other/` and no more of them.
    let scenario = pushing(
        r#"
        [[rewrites]]
        path = "/other/*"
        url = "{upstream}/other/*"
        [[repositories]]
        identities = ["alice"]
        url = "{upstream}/other/fetched"
        upstream_credential = "up"
        "#,
    )
    .await;
    let alice = scenario.alice().await;
    let refused = |command: &'static str| {
        let alice = &alice;
        async move {
            let output = alice.run(command, gr_testkit::pkt::FLUSH).await;
            assert_ne!(output.exit_status, Some(0), "{command}: {output:?}");
        }
    };
    refused("git-upload-pack '/other/unknown'").await;
    refused("git-receive-pack '/other/unknown'").await;
    refused("git-receive-pack '/other/fetched'").await;
    // A path that names no repository leaves no rule to write, and what is allowed none.
    refused("git-upload-pack '/nowhere/repo'").await;
    let output = alice
        .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
        .await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");

    let state = scenario.reflector.state.snapshot().state;
    let kept: Vec<_> = state.access_refusals.values().collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
    let unknown = kept[0];
    assert_eq!(unknown.identity, "alice");
    assert!(
        unknown.repository.ends_with("/other/unknown"),
        "{unknown:?}"
    );
    assert_eq!(
        unknown.reason,
        gr_control_state::AccessRefusalReason::UnknownRepository
    );
    assert!(unknown.read && unknown.write);
    assert_eq!(unknown.attempts, 2);
    assert!(unknown.last_peer.ip().is_loopback());
    let not_allowed = kept[1];
    assert!(
        not_allowed.repository.ends_with("/other/fetched"),
        "{not_allowed:?}"
    );
    assert_eq!(
        not_allowed.reason,
        gr_control_state::AccessRefusalReason::NotAllowed
    );
    assert!(!not_allowed.read && not_allowed.write);
    alice.vanish().await;
}

/// A rule for alice that wants every request for `/srv/confirmed` confirmed.
const CONFIRMED_RULE: &str = r#"
[[repositories]]
identities = ["alice"]
url = "{upstream}/srv/confirmed"
upstream_credential = "up"
push = [{ refs = ["*"], delete = false }]
confirm = true
"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_is_to_be_confirmed_is_refused_with_nobody_to_ask() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let alice = scenario.alice().await;
    let output = alice
        .run("git-receive-pack '/up/confirmed'", gr_testkit::pkt::FLUSH)
        .await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nobody is there to ask"), "{stderr}");
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Deny { reason, .. } if reason.contains("nobody is there to ask")),
        "{entry:?}"
    );
    // The upstream never heard of it, and nothing was a transfer or a prompt.
    assert_eq!(scenario.reflector.state.snapshot().revision.0, 0);
    // A repository the rule isn't for needs no confirming.
    let other = alice
        .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
        .await;
    assert_eq!(other.exit_status, Some(0), "{other:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_is_to_be_confirmed_waits_for_its_answer() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let reflector = &scenario.reflector;
    let alice = scenario.alice().await;
    let _answerer = reflector.prompts.answerer();
    for (allow, exit_status, told) in [(true, 0, ""), (false, 1, "was denied")] {
        let pushing = alice.run("git-receive-pack '/up/confirmed'", gr_testkit::pkt::FLUSH);
        let answering = async {
            let asked = async {
                loop {
                    let state = reflector.state.snapshot().state;
                    if let Some((id, prompt)) = state.prompts.into_iter().next() {
                        return (id, prompt);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            };
            let (id, prompt) = tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), asked)
                .await
                .expect("the request never asked");
            assert_eq!(prompt.identity, "alice");
            assert_eq!(prompt.service, gr_control_state::GitService::ReceivePack);
            assert!(prompt.repository.ends_with("/srv/confirmed"), "{prompt:?}");
            // While it waits, it is no transfer, and the upstream hasn't heard of it.
            assert!(reflector.state.snapshot().state.transfers.is_empty());
            reflector.prompts.answer(id, allow).unwrap();
        };
        let (output, ()) = tokio::join!(pushing, answering);
        assert_eq!(output.exit_status, Some(exit_status), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(told), "{stderr}");
        assert!(reflector.state.snapshot().state.prompts.is_empty());
    }
    let allowed = reflector.audit.wait_for(0).await;
    assert!(
        matches!(&allowed.outcome, gr_audit_log::Outcome::Allow { .. }),
        "{allowed:?}"
    );
    let denied = reflector.audit.wait_for(1).await;
    assert!(
        matches!(&denied.outcome, gr_audit_log::Outcome::Deny { reason, .. } if reason.contains("was denied")),
        "{denied:?}"
    );
}

/// Starts alice's push to `/up/confirmed` on a channel of its own and waits until it asks,
/// returning the channel and the prompt's name.
async fn ask_to_push(
    scenario: &gr_testkit::Scenario,
    alice: &gr_testkit::Client,
) -> (
    russh::Channel<russh::client::Msg>,
    gr_control_state::PromptId,
) {
    let channel = alice.channel().await;
    channel
        .exec(true, "git-receive-pack '/up/confirmed'")
        .await
        .unwrap();
    let asked = async {
        loop {
            let state = scenario.reflector.state.snapshot().state;
            if let Some(id) = state.prompts.keys().next() {
                return *id;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let id = tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), asked)
        .await
        .expect("the request never asked");
    (channel, id)
}

/// Waits until the reflector's state has no prompt.
async fn wait_for_no_prompt(reflector: &gr_testkit::Reflector) {
    let closed = async {
        while !reflector.state.snapshot().state.prompts.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), closed)
        .await
        .expect("the prompt never closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_waits_to_be_confirmed_stops_waiting_when_its_client_goes() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let alice = scenario.alice().await;
    let _answerer = scenario.reflector.prompts.answerer();
    let (channel, id) = ask_to_push(&scenario, &alice).await;
    channel.close().await.unwrap();
    wait_for_no_prompt(&scenario.reflector).await;
    // Its question is withdrawn: there is nothing left to answer.
    assert!(scenario.reflector.prompts.answer(id, true).is_err());
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Deny { reason, .. } if reason.contains("its client went away")),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_waits_to_be_confirmed_is_refused_when_the_reflector_stops() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let alice = scenario.alice().await;
    let _answerer = scenario.reflector.prompts.answerer();
    let (mut channel, _id) = ask_to_push(&scenario, &alice).await;
    // A graceful stop: transfers in progress finish, and what only waits doesn't start.
    scenario.reflector.shutdown.drain.cancel();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("shutting down"), "{stderr}");
    assert!(scenario.reflector.state.snapshot().state.prompts.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_request_is_held_to_the_settings_as_they_are_when_it_is_allowed() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let alice = scenario.alice().await;
    let _answerer = scenario.reflector.prompts.answerer();
    let (mut channel, id) = ask_to_push(&scenario, &alice).await;
    // While the request waits, alice's key is taken away from her.
    let other = gr_testkit::keys::generate();
    let config = gr_testkit::Scenario::config(&scenario.upstream, &other, CONFIRMED_RULE);
    let key_files = gr_testkit::reflector::key_files([("upstream_key", &scenario.upstream_key)]);
    scenario.reflector.reload(&config, key_files);
    scenario.reflector.prompts.answer(id, true).unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no longer logs in"), "{stderr}");
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Deny { .. }),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_a_bad_path_is_recorded_under_its_service() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    // Neither path is one a repository can be asked for by, and neither reaches the policy;
    // the service each command names is still what the request is recorded under.
    for (index, command) in ["git-upload-pack '~/up/repo'", "git-receive-pack 'a b'"]
        .into_iter()
        .enumerate()
    {
        let output = alice.run(command, b"").await;
        assert_eq!(output.exit_status, Some(1), "{output:?}");
        let entry = scenario.reflector.audit.wait_for(index).await;
        let service = command.split(' ').next().unwrap();
        assert!(
            matches!(
                &entry.outcome,
                gr_audit_log::Outcome::Deny {
                    reached: gr_audit_log::Reached::Service(reached),
                    ..
                } if reached == service
            ),
            "{entry:?}"
        );
    }
    // A command that names no service has none.
    let output = alice.run("ls /", b"").await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    let entry = scenario.reflector.audit.wait_for(2).await;
    assert!(
        matches!(
            &entry.outcome,
            gr_audit_log::Outcome::Deny {
                reached: gr_audit_log::Reached::Command,
                ..
            }
        ),
        "{entry:?}"
    );
    assert!(scenario.upstream.commands().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_git_protocol_set_after_the_command_is_refused() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let mut channel = alice.channel().await;
    // The two go out back to back, so the second is there before the command is under way.
    channel
        .exec(true, "git-receive-pack '/up/repo'")
        .await
        .unwrap();
    channel
        .set_env(true, "GIT_PROTOCOL", "version=2")
        .await
        .unwrap();
    let mut replies = Vec::new();
    while replies.len() < 2 {
        let reply = tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), channel.wait())
            .await
            .unwrap();
        match reply {
            Some(reply @ (russh::ChannelMsg::Success | russh::ChannelMsg::Failure)) => {
                replies.push(reply);
            }
            Some(_) => {}
            None => break,
        }
    }
    // The command is taken, and what came after it isn't.
    assert!(
        matches!(
            replies.as_slice(),
            [russh::ChannelMsg::Success, russh::ChannelMsg::Failure]
        ),
        "{replies:?}"
    );
    channel
        .data_bytes(gr_testkit::pkt::FLUSH.to_vec())
        .await
        .unwrap();
    channel.eof().await.unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    assert!(scenario.upstream.variables().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_git_protocol_is_refused() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let mut channel = alice.channel().await;
    channel.set_env(true, "GIT_PROTOCOL", "").await.unwrap();
    let reply = tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), channel.wait())
        .await
        .unwrap();
    assert!(
        matches!(reply, Some(russh::ChannelMsg::Failure)),
        "{reply:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_git_protocol_a_client_set_reaches_the_upstream() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    // What the client set last is what the command runs under.
    let mut channel = alice.channel().await;
    for value in ["version=1", "version=2"] {
        channel.set_env(false, "GIT_PROTOCOL", value).await.unwrap();
    }
    channel
        .exec(true, "git-receive-pack '/up/repo'")
        .await
        .unwrap();
    channel
        .data_bytes(gr_testkit::pkt::FLUSH.to_vec())
        .await
        .unwrap();
    channel.eof().await.unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    let version_2 = ("GIT_PROTOCOL".to_owned(), "version=2".to_owned());
    assert_eq!(
        scenario.upstream.variables(),
        std::slice::from_ref(&version_2)
    );

    // A value that is refused takes the place of one set before it, and other variables are
    // never passed on.
    let mut channel = alice.channel().await;
    channel
        .set_env(false, "GIT_PROTOCOL", "version=2")
        .await
        .unwrap();
    channel.set_env(false, "GIT_PROTOCOL", "a b").await.unwrap();
    channel.set_env(false, "LANG", "C").await.unwrap();
    channel
        .exec(true, "git-receive-pack '/up/repo'")
        .await
        .unwrap();
    channel
        .data_bytes(gr_testkit::pkt::FLUSH.to_vec())
        .await
        .unwrap();
    channel.eof().await.unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    assert_eq!(scenario.upstream.variables(), [version_2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn data_and_requests_before_a_command_dont_freeze_the_session() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let channel = alice.channel().await;
    // russh queues 100 messages per channel; these would fill a queue nobody reads.
    for _ in 0..150 {
        let _ = channel.set_env(false, "GIT_PROTOCOL", "version=2").await;
    }
    for _ in 0..150 {
        let _ = channel.data_bytes(&b"x"[..]).await;
    }
    // The session still answers.
    let output = alice.run("ls /", b"").await;
    assert!(
        output.stderr_text().contains("only git fetch"),
        "{output:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn data_before_a_command_ends_the_channel() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let mut channel = alice.channel().await;
    channel.data_bytes(&b"hello"[..]).await.unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert!(
        output.stderr_text().contains("before any command"),
        "{output:?}"
    );
    assert_eq!(output.exit_status, Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_has_a_limit_of_channels_running_commands() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        stubborn_upload_pack,
    )
    .await;
    let alice = scenario.alice().await;
    let mut running = Vec::new();
    for _ in 0..16 {
        let channel = alice.channel().await;
        channel
            .exec(true, "git-upload-pack '/up/repo'")
            .await
            .unwrap();
        running.push(channel);
    }
    // The commands are running, each on an upstream connection of its own, when a seventeenth
    // channel is turned down.
    assert!(alice.try_channel().await.is_err());
    assert!(scenario.upstream.commands().len() <= 16);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_has_a_limit_of_channels_waiting_for_a_command() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    let mut waiting = Vec::new();
    for _ in 0..16 {
        waiting.push(alice.channel().await);
    }
    assert!(alice.try_channel().await.is_err());
    // A channel that closes makes room again.
    waiting.pop().unwrap().close().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(alice.try_channel().await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_ends_the_relay_even_when_the_upstream_ignores_eof() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        stubborn_upload_pack,
    )
    .await;
    let alice = scenario.alice().await;
    let mut channel = alice.channel().await;
    channel
        .exec(true, "git-upload-pack '/up/repo'")
        .await
        .unwrap();
    // Waits for the advertisement, then goes without a word.
    while let Some(message) = channel.wait().await {
        if matches!(message, russh::ChannelMsg::Data { .. }) {
            break;
        }
    }
    alice.vanish().await;
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason == "the client went away"),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_closes_without_an_exit_status_is_a_failure() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        |running: gr_testkit::fake_upstream::RunningCommand| async move {
            running
                .send(gr_testkit::pkt::upload_pack_advertisement())
                .await;
            running.close_without_status().await;
        },
    )
    .await;
    let output = scenario
        .alice()
        .await
        .run("git-upload-pack '/up/repo'", b"")
        .await;
    assert_eq!(output.exit_status, Some(1));
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("without an exit status")),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_refuses_the_command_is_a_failure() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Refuse,
        "",
        receive_pack,
    )
    .await;
    let output = scenario
        .alice()
        .await
        .run("git-upload-pack '/up/repo'", b"")
        .await;
    assert_eq!(output.exit_status, Some(1));
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("refused")),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_errors_stay_with_the_reflector() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Reject,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        receive_pack,
    )
    .await;
    let output = scenario
        .alice()
        .await
        .run("git-upload-pack '/up/repo'", b"")
        .await;
    let shown = output.stderr_text();
    assert!(shown.contains("couldn't reach the upstream"), "{shown}");
    assert!(
        !shown.contains("upstream_key") && !shown.contains("rejected"),
        "{shown}"
    );
    // The reason is in the audit entry.
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("rejected")),
        "{entry:?}"
    );
}

/// Rules that let alice push only to `refs/heads/agent/*` of `/srv/guarded`.
const GUARDED: &str = indoc::indoc! {r#"
    [[repositories]]
    identities = ["alice"]
    url = "ssh://git@127.0.0.1:PORT/srv/guarded"
    push = [{ refs = ["refs/heads/agent/*"], delete = false }]
    upstream_credential = "up"
"#};

/// A scenario with [`GUARDED`] ahead of the standard rules, so it decides for /srv/guarded.
async fn guarded() -> gr_testkit::Scenario {
    let scenario = pushing("").await;
    let rules = GUARDED.replace("PORT", &scenario.upstream.addr.port().to_string());
    let config = gr_testkit::Scenario::config(&scenario.upstream, &scenario.alice_key, "")
        .replacen("[[repositories]]", &format!("{rules}\n[[repositories]]"), 1);
    let key_files = gr_testkit::reflector::key_files([("upstream_key", &scenario.upstream_key)]);
    scenario.reflector.reload(&config, key_files);
    scenario
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nul_in_a_push_certificate_moves_nothing() {
    let scenario = guarded().await;
    // git reads certificate lines only up to a NUL, so it would see `main` here.
    let mut push = gr_testkit::pkt::certificate_start();
    push.truncate(push.len() - gr_testkit::pkt::line("\n").len());
    push.extend(gr_testkit::pkt::line("\0"));
    push.extend(gr_testkit::pkt::line("\n"));
    push.extend(gr_testkit::pkt::line(format!(
        "{}\n",
        gr_testkit::pkt::create_command("refs/heads/main")
    )));
    push.extend(gr_testkit::pkt::line("\0\n\n"));
    push.extend(gr_testkit::pkt::line(format!(
        "{}\n",
        gr_testkit::pkt::create_command("refs/heads/agent/x")
    )));
    for line in gr_testkit::pkt::SIGNATURE.lines() {
        push.extend(gr_testkit::pkt::line(format!("{line}\n")));
    }
    push.extend(gr_testkit::pkt::line("push-cert-end\n"));
    push.extend_from_slice(gr_testkit::pkt::FLUSH);
    let output = scenario
        .alice()
        .await
        .run("git-receive-pack '/up/guarded'", &push)
        .await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    assert!(scenario.upstream.received().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_cut_off_inside_its_certificate_sends_nothing() {
    let scenario = guarded().await;
    let mut push = gr_testkit::pkt::certificate_start();
    push.extend(gr_testkit::pkt::line(format!(
        "{}\n",
        gr_testkit::pkt::create_command("refs/heads/main")
    )));
    scenario
        .alice()
        .await
        .run("git-receive-pack '/up/guarded'", &push)
        .await;
    scenario.reflector.audit.wait_for(0).await;
    assert!(scenario.upstream.received().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forbidden_ref_update_sends_nothing() {
    let scenario = guarded().await;
    let push = gr_testkit::pkt::command_list(&[
        gr_testkit::pkt::create_command("refs/heads/agent/x"),
        gr_testkit::pkt::create_command("refs/heads/main"),
    ]);
    let output = scenario
        .alice()
        .await
        .run("git-receive-pack '/up/guarded'", &push)
        .await;
    assert!(
        output
            .stderr_text()
            .contains("refs/heads/main is not allowed"),
        "{output:?}"
    );
    assert!(scenario.upstream.received().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unrestricted_push_records_its_refs() {
    let scenario = pushing("").await;
    let push =
        gr_testkit::pkt::command_list(&[gr_testkit::pkt::create_command("refs/heads/feature")]);
    let output = scenario
        .alice()
        .await
        .run("git-receive-pack '/up/repo'", &push)
        .await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert_eq!(entry.relayed().unwrap().refs, ["refs/heads/feature"]);
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Allow { .. }),
        "{entry:?}"
    );
    assert_eq!(entry.relayed().unwrap().upstream_credential_index, 0);
    assert_eq!(entry.exit_status(), 0);
    assert_eq!(scenario.upstream.received(), push);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_key_runs_no_more_commands_on_an_open_connection() {
    let scenario = pushing("").await;
    let alice = scenario.alice().await;
    // A configuration in which alice has no key any more.
    let config = gr_testkit::Scenario::config(&scenario.upstream, &scenario.alice_key, "").replace(
        &format!(
            "alice = [\"{}\"]",
            gr_testkit::keys::line(scenario.alice_key.public_key())
        ),
        "alice = []",
    );
    let key_files = gr_testkit::reflector::key_files([("upstream_key", &scenario.upstream_key)]);
    scenario.reflector.reload(&config, key_files);
    let output = alice.run("git-upload-pack '/up/repo'", b"").await;
    assert!(
        output.stderr_text().contains("no longer logs in"),
        "{output:?}"
    );
    assert!(scenario.upstream.commands().is_empty());
    // It is a request like any other, with its line in the audit log.
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Deny { reason, .. } if reason.contains("no longer logs in")),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_graceful_stop_waits_for_a_transfer_and_then_finishes() {
    let scenario = pushing("").await;
    let output = scenario
        .alice()
        .await
        .run(
            "git-receive-pack '/up/repo'",
            &gr_testkit::pkt::command_list(&[]),
        )
        .await;
    assert_eq!(output.exit_status, Some(0));
    let mut reflector = scenario.reflector;
    assert!(reflector.stop_within(gr_testkit::WAIT_TIMEOUT.get()).await);
}

/// A limit of one second for the upstream, so the timeout tests take a second.
const QUICK_UPSTREAM: &str = indoc::indoc! {"
    [limits]
    upstream_timeout_seconds = 1
"};

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_never_answers_the_login_times_out() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Never,
        gr_testkit::fake_upstream::ExecReply::Run,
        QUICK_UPSTREAM,
        receive_pack,
    )
    .await;
    let output = scenario
        .alice()
        .await
        .run("git-upload-pack '/up/repo'", b"")
        .await;
    assert_eq!(output.exit_status, Some(1));
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("timed out")),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_never_starts_the_command_times_out() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Never,
        QUICK_UPSTREAM,
        receive_pack,
    )
    .await;
    let output = scenario
        .alice()
        .await
        .run("git-upload-pack '/up/repo'", b"")
        .await;
    assert_eq!(output.exit_status, Some(1));
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("timed out")),
        "{entry:?}"
    );
}

/// A reflector in front of `upstream` that logs in with the keys of the agent at `agent`.
#[cfg(unix)]
async fn through_agent(
    upstream: &gr_testkit::FakeUpstream,
    agent: &gr_testkit::FakeAgent,
    alice_key: &ssh_key::PrivateKey,
) -> gr_testkit::Reflector {
    let config = format!(
        "agent = \"{}\"\n{}",
        agent.socket.display(),
        gr_testkit::Scenario::config(upstream, alice_key, "").replace(
            "up = [{ key_file = \"upstream_key\" }]",
            "up = [{ agent = \"*\" }]"
        )
    );
    gr_testkit::Reflector::start(&config, gr_ssh_client::KeyFiles::new()).await
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_key_that_wont_sign_leaves_the_others_to_try() {
    let good = gr_testkit::keys::generate();
    let refusing: Vec<_> = (0..9).map(|_| gr_testkit::keys::generate()).collect();
    let upstream = gr_testkit::FakeUpstream::start(
        gr_testkit::fake_upstream::LoginReply::Only(good.public_key().key_data().clone()),
        gr_testkit::fake_upstream::ExecReply::Run,
        receive_pack,
    )
    .await;
    let agent = gr_testkit::FakeAgent::start(&refusing, std::slice::from_ref(&good)).await;
    let alice_key = gr_testkit::keys::generate();
    let reflector = through_agent(&upstream, &agent, &alice_key).await;
    let output = gr_testkit::Client::connect(reflector.addr, &alice_key)
        .await
        .run(
            "git-receive-pack '/up/repo'",
            &gr_testkit::pkt::command_list(&[]),
        )
        .await;
    assert_eq!(
        output.exit_status,
        Some(0),
        "{output:?} {:?}",
        reflector.audit.entries()
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_signs_with_no_key_is_reported() {
    let refusing: Vec<_> = (0..2).map(|_| gr_testkit::keys::generate()).collect();
    let upstream = gr_testkit::FakeUpstream::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        receive_pack,
    )
    .await;
    let agent = gr_testkit::FakeAgent::start(&refusing, &[]).await;
    let alice_key = gr_testkit::keys::generate();
    let reflector = through_agent(&upstream, &agent, &alice_key).await;
    let output = gr_testkit::Client::connect(reflector.addr, &alice_key)
        .await
        .run("git-upload-pack '/up/repo'", b"")
        .await;
    assert_eq!(output.exit_status, Some(1));
    let entry = reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("refused to sign")),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hard_stop_ends_a_transfer_whose_client_stopped_reading() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        |running: gr_testkit::fake_upstream::RunningCommand| async move {
            // Far more than any window holds: the reflector blocks writing it to the client.
            let chunk = vec![b'x'; 32 * 1024];
            loop {
                running.send(&chunk).await;
            }
        },
    )
    .await;
    let alice = scenario.alice().await;
    let channel = alice.channel().await;
    channel
        .exec(true, "git-upload-pack '/up/repo'")
        .await
        .unwrap();
    // The client reads nothing from here on.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let mut reflector = scenario.reflector;
    let started = std::time::Instant::now();
    assert!(
        reflector.abort_within(gr_testkit::WAIT_TIMEOUT.get()).await,
        "the reflector didn't stop"
    );
    // The request and the session it is on wind down within one grace period, of two
    // seconds, and not one after the other.
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    let entry = reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Error { reason, .. } if reason.contains("cut off")),
        "{entry:?}"
    );
    drop(channel);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_push_in_small_pieces_goes_through_promptly() {
    let scenario = pushing("").await;
    let refs: Vec<String> = (0..35_000)
        .map(|n| gr_testkit::pkt::create_command(&format!("refs/heads/b{n}")))
        .collect();
    let list = gr_testkit::pkt::command_list(&refs);
    let alice = scenario.alice().await;
    let mut channel = alice.channel().await;
    channel
        .exec(true, "git-receive-pack '/up/repo'")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    // One command to a message, then the flush, then the pack in small messages too.
    let mut rest = list.as_slice();
    while rest != gr_testkit::pkt::FLUSH {
        let len = usize::from_str_radix(std::str::from_utf8(&rest[..4]).unwrap(), 16).unwrap();
        let (line, after) = rest.split_at(len);
        channel.data_bytes(line.to_vec()).await.unwrap();
        rest = after;
    }
    channel.data_bytes(rest.to_vec()).await.unwrap();
    for _ in 0..1_000 {
        channel.data_bytes(&b"pack"[..]).await.unwrap();
    }
    channel.eof().await.unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert_eq!(entry.relayed().unwrap().refs.len(), 35_000);
    assert!(started.elapsed() < gr_testkit::WAIT_TIMEOUT.get());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_entry_names_a_repository_with_its_git_suffix() {
    let scenario = pushing("").await;
    // On this host `x` and `x.git` are different repositories, the default.
    let config = gr_testkit::Scenario::config(&scenario.upstream, &scenario.alice_key, "")
        .replace("git_suffix = \"ignored\"\n", "");
    let key_files = gr_testkit::reflector::key_files([("upstream_key", &scenario.upstream_key)]);
    scenario.reflector.reload(&config, key_files);
    let alice = scenario.alice().await;
    for (index, (path, suffix)) in [("/up/repo.git", "/srv/repo.git"), ("/up/repo", "/srv/repo")]
        .into_iter()
        .enumerate()
    {
        let command = format!("git-upload-pack '{path}'");
        let output = alice.run(&command, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        let entry = scenario.reflector.audit.wait_for(index).await;
        assert!(entry.asked().unwrap().url.ends_with(suffix), "{entry:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_request_goes_nowhere_but_where_it_was_confirmed_for() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let alice = scenario.alice().await;
    let _answerer = scenario.reflector.prompts.answerer();
    let (mut channel, id) = ask_to_push(&scenario, &alice).await;
    let shown = scenario.reflector.state.snapshot().state.prompts[&id].clone();
    assert!(shown.repository.ends_with("/srv/confirmed"), "{shown:?}");
    // While the request waits, the path it asked for comes to lead to another repository,
    // one that alice may push to without anybody being asked.
    let elsewhere = indoc::indoc! {r#"
        [[repositories]]
        identities = ["alice"]
        url = "{upstream}/srv/elsewhere/*"
        push = true
        upstream_credential = "up"
    "#};
    let config = gr_testkit::Scenario::config(&scenario.upstream, &scenario.alice_key, elsewhere)
        .replacen("/srv/*", "/srv/elsewhere/*", 1);
    let key_files = gr_testkit::reflector::key_files([("upstream_key", &scenario.upstream_key)]);
    scenario.reflector.reload(&config, key_files);
    scenario.reflector.prompts.answer(id, true).unwrap();
    // The answer was about the repository the prompt showed, and is none for this one.
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no longer lead it to"), "{stderr}");
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Deny { .. }),
        "{entry:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_client_sends_while_it_waits_that_the_relay_has_no_use_for_is_dropped() {
    let scenario = pushing(CONFIRMED_RULE).await;
    let alice = scenario.alice().await;
    let _answerer = scenario.reflector.prompts.answerer();
    let (mut channel, id) = ask_to_push(&scenario, &alice).await;
    // More than the server keeps of a waiting client's data, sent as what it keeps none of.
    let chunk = vec![0_u8; 32 * 1024];
    for _ in 0..64 {
        channel.extended_data(1, &chunk[..]).await.unwrap();
    }
    // The request is still read from: what it sends for the relay arrives, and it goes ahead.
    channel.data(gr_testkit::pkt::FLUSH).await.unwrap();
    channel.eof().await.unwrap();
    scenario.reflector.prompts.answer(id, true).unwrap();
    let output = gr_testkit::client::collect_output(&mut channel).await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
}

/// An upstream `git-receive-pack` that takes a push, exits 0, and closes its channel late.
async fn receive_pack_that_closes_late(mut running: gr_testkit::fake_upstream::RunningCommand) {
    running
        .send(gr_testkit::pkt::receive_pack_advertisement())
        .await;
    running.read_to_eof().await;
    running
        .exit_and_close_after(0, std::time::Duration::from_millis(500))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_hears_how_its_request_exited_before_it_hears_that_nothing_more_comes() {
    let scenario = gr_testkit::Scenario::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        "",
        receive_pack_that_closes_late,
    )
    .await;
    let alice = scenario.alice().await;
    let mut channel = alice.channel().await;
    channel
        .exec(true, "git-receive-pack '/up/repo'")
        .await
        .unwrap();
    channel.data(gr_testkit::pkt::FLUSH).await.unwrap();
    channel.eof().await.unwrap();
    // A client that has sent all it had closes its channel once it hears that nothing more
    // comes, as OpenSSH's does, whatever it has heard by then.
    let mut exit_status = None;
    let heard = async {
        while let Some(message) = channel.wait().await {
            match message {
                russh::ChannelMsg::ExitStatus {
                    exit_status: status,
                } => exit_status = Some(status),
                russh::ChannelMsg::Eof => {
                    let _ = channel.close().await;
                    break;
                }
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), heard)
        .await
        .expect("the request never ended");
    // By then it knows the push went through, and the audit log says the same.
    assert_eq!(exit_status, Some(0));
    let entry = scenario.reflector.audit.wait_for(0).await;
    assert!(
        matches!(&entry.outcome, gr_audit_log::Outcome::Allow { .. }),
        "{entry:?}"
    );
}

/// An upstream has host keys of more than one type, and each of them is the one it is known
/// by for someone: the reflector asks for the type it knows, and not for the one it likes
/// best or the one the SSH library lists first, which it would turn down for not being known.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_is_known_by_either_of_its_host_keys() {
    for post_quantum in [false, true] {
        let upstream_key = gr_testkit::keys::generate();
        let upstream = gr_testkit::FakeUpstream::start(
            gr_testkit::fake_upstream::LoginReply::Accept,
            gr_testkit::fake_upstream::ExecReply::Run,
            receive_pack,
        )
        .await;
        let alice_key = gr_testkit::keys::generate();
        // The standard configuration pins the Ed25519 key.
        let mut config = gr_testkit::Scenario::config(&upstream, &alice_key, "");
        if post_quantum {
            let pinned = gr_testkit::keys::line(&upstream.host_key);
            let other = gr_testkit::keys::line(&upstream.post_quantum_host_key);
            assert!(config.contains(&pinned));
            config = config.replace(&pinned, &other);
        }
        let key_files = gr_testkit::reflector::key_files([("upstream_key", &upstream_key)]);
        let reflector = gr_testkit::Reflector::start(&config, key_files).await;
        let alice = gr_testkit::Client::connect(reflector.addr, &alice_key).await;
        let output = alice
            .run("git-receive-pack '/up/repo'", gr_testkit::pkt::FLUSH)
            .await;
        assert_eq!(output.exit_status, Some(0), "{post_quantum}: {output:?}");
    }
}
