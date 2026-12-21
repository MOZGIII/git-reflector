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
    let dir = std::env::temp_dir().join(format!("gr-bringup-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Waits until the file at `path` holds `needle`, and returns its text.
///
/// # Panics
///
/// If it doesn't within the test kit's wait.
/// The whole response to a `GET` of `path` at `addr`.
async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

/// The whole response to a `GET` of `path` on the Unix socket at `socket`.
#[cfg(unix)]
async fn unix_http_get(socket: &std::path::Path, path: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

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
        // The control API has a socket on Unix only, so far.
        let control = if cfg!(unix) {
            "control_socket = \"control.sock\"\n"
        } else {
            ""
        };
        format!(
            "host_keys = [\"host_ed25519_key\"]\naudit_log = \"{audit_log}\"\n\
             metrics_listen = \"127.0.0.1:0\"\n{control}{rules}"
        )
    };
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config("audit.jsonl")).unwrap();

    let (loaded, warnings) = gr_bringup::load(&config_path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let shutdown = gr_ssh_server::ShutdownTokens::default();
    let listen = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let started = gr_bringup::start(
        config_path.clone(),
        loaded,
        listen,
        "0.0.0-test",
        shutdown.clone(),
    )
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

    // The metrics the configuration asks for are served, with what happened so far.
    let metrics_addr = started.metrics_listener.as_ref().unwrap().addr;
    assert_ne!(metrics_addr.port(), 0);
    let metrics = http_get(metrics_addr, "/metrics").await;
    assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"), "{metrics}");
    for line in [
        "git_reflector_build_info{version=\"0.0.0-test\"} 1",
        "git_reflector_connections_open 1",
        "git_reflector_logins_total{result=\"accepted\"} 1",
        "git_reflector_config_reloads_total{result=\"failed\"} 0",
    ] {
        assert!(
            metrics.lines().any(|have| have == line),
            "{line}\n{metrics}"
        );
    }
    let count = |name: &str| -> u64 {
        let line = metrics.lines().find(|line| line.starts_with(name));
        let value = line.and_then(|line| line.rsplit(' ').next());
        value.and_then(|value| value.parse().ok()).unwrap_or(0)
    };
    let fetches = "git_reflector_requests_total{service=\"git-upload-pack\",decision=\"allow\",identity=\"alice\"}";
    assert!(count(fetches) >= 2, "{metrics}");
    assert!(
        count("git_reflector_config_reloads_total{result=\"applied\"}") >= 1,
        "{metrics}"
    );

    // The control API the configuration asks for is served on its socket.
    #[cfg(unix)]
    {
        let socket = dir.join("control.sock");
        assert_eq!(started.control.as_ref().unwrap().socket, socket);
        let state = unix_http_get(&socket, "/state").await;
        assert!(state.starts_with("HTTP/1.1 200 OK\r\n"), "{state}");
        let body = state.split_once("\r\n\r\n").unwrap().1;
        let snapshot: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(snapshot["type"], "snapshot");
        assert_eq!(snapshot["instance"].as_str().unwrap().len(), 16);
        // The fetches are over, each having come and gone.
        assert_eq!(snapshot["state"]["transfers"], serde_json::json!({}));
        assert!(snapshot["revision"].as_u64().unwrap() >= 4, "{snapshot}");
        let description = unix_http_get(&socket, "/openapi.json").await;
        assert!(
            description.contains("\"version\":\"0.0.0-test\""),
            "{description}"
        );
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    alice.vanish().await;
    shutdown.drain.cancel();
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), started.ended())
        .await
        .expect("the reflector never ended")
        .unwrap();
    // The metrics listener goes with the reflector.
    let gone = async {
        while tokio::net::TcpStream::connect(metrics_addr).await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), gone)
        .await
        .expect("the metrics listener outlived the reflector");
    // The control socket goes with the reflector too.
    assert!(!dir.join("control.sock").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}
