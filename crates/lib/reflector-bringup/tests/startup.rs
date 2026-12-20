//! A whole reflector brought up from real files, used, reloaded and stopped.

/// An upstream `git-upload-pack`: it advertises its refs, reads what the client sends to EOF,
/// and exits 0.
async fn upload_pack(mut running: gr_testkit::fake_upstream::RunningCommand) {
    running
        .send(gr_testkit::pkt::upload_pack_advertisement())
        .await;
    running.read_to_eof().await;
    running.exit(0).await;
}

/// An empty directory of its own for a test.
fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "gr-reflector-bringup-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Waits until the file at `path` holds `needle`, and returns its text.
///
/// # Panics
///
/// If it doesn't within the test kit's wait.
async fn wait_for_text(path: &std::path::Path, needle: &str) -> String {
    let found = async {
        loop {
            match std::fs::read_to_string(path) {
                Ok(text) if text.contains(needle) => return text,
                _ => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), found)
        .await
        .unwrap_or_else(|_| panic!("{} never held {needle}", path.display()))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reflector_starts_from_its_files_serves_reloads_and_stops() {
    let dir = temp_dir("startup");
    let upstream = gr_testkit::FakeUpstream::start(
        gr_testkit::fake_upstream::LoginReply::Accept,
        gr_testkit::fake_upstream::ExecReply::Run,
        upload_pack,
    )
    .await;
    let alice_key = gr_testkit::keys::generate();
    let upstream_key = gr_testkit::keys::generate();
    std::fs::write(
        dir.join("upstream_key"),
        upstream_key
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    // The test kit's standard configuration, with the files a real one names before it.
    let rules = gr_testkit::Scenario::config(&upstream, &alice_key, "");
    let config = |audit_log: &str| {
        format!("host_keys = [\"host_ed25519_key\"]\naudit_log = \"{audit_log}\"\n{rules}")
    };
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config("audit.jsonl")).unwrap();

    let (loaded, warnings) = gr_reflector_bringup::load(&config_path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let shutdown = gr_ssh_server::ShutdownTokens::default();
    let listen = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let started =
        gr_reflector_bringup::start(config_path.clone(), loaded, listen, shutdown.clone())
            .await
            .unwrap();
    assert_ne!(started.addr.port(), 0);
    // The host key the configuration names didn't exist, and was generated.
    assert!(dir.join("host_ed25519_key").is_file());
    assert!(dir.join("host_ed25519_key.pub").is_file());

    let fetch = "git-upload-pack '/up/repo'";
    let alice = gr_testkit::Client::connect(started.addr, &alice_key).await;
    let output = alice.run(fetch, b"").await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    let log = wait_for_text(&dir.join("audit.jsonl"), "\"decision\":\"allow\"").await;
    assert!(log.contains("\"identity\":\"alice\""), "{log}");

    // A change to the configuration file is picked up: the audit log moves.
    std::fs::write(&config_path, config("audit-2.jsonl")).unwrap();
    let moved = async {
        loop {
            let output = alice.run(fetch, b"").await;
            assert_eq!(output.exit_status, Some(0), "{output:?}");
            if dir.join("audit-2.jsonl").is_file() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), moved)
        .await
        .expect("the reload never moved the audit log");
    wait_for_text(&dir.join("audit-2.jsonl"), "\"decision\":\"allow\"").await;

    alice.vanish().await;
    shutdown.drain.cancel();
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), started.ended())
        .await
        .expect("the reflector never ended")
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
