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
    let (status, body) = unix_http(socket, "GET", path, None).await;
    format!("HTTP/1.1 {status}\r\n\r\n{body}")
}

/// Sends `method` for `path` on the Unix socket at `socket`, with `body` as JSON if there is
/// one, and returns the answer's status and its body as JSON.
#[cfg(unix)]
async fn unix_http(
    socket: &std::path::Path,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (String, String) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let body = body.map(|body| body.to_string());
    let entity = body.as_ref().map_or_else(String::new, |body| {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    });
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{entity}\r\n{}",
        body.unwrap_or_default()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap().trim_start_matches("HTTP/1.1 ");
    (status.to_owned(), body.to_owned())
}

/// The settings in the state the control API on `socket` serves.
#[cfg(unix)]
async fn settings(socket: &std::path::Path) -> serde_json::Value {
    let (status, body) = unix_http(socket, "GET", "/state", None).await;
    assert_eq!(status, "200 OK", "{body}");
    serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"]["settings"].take()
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
    // What alice asks of `/up/confirmed` is to be confirmed; the rest isn't.
    // Before both comes what another file holds, in another format: nothing at first.
    let confirmed = indoc::indoc! {r#"
        [[repositories]]
        include = "more.yaml"
        [[repositories]]
        identities = ["alice"]
        url = "{upstream}/srv/confirmed"
        upstream_credential = "up"
        confirm = true
    "#};
    let rules = gr_testkit::Scenario::config(&upstream, &alice_key, confirmed);
    std::fs::write(dir.join("more.yaml"), "repositories: []\n").unwrap();
    let config = |audit_log: &str| {
        // The test talks to the control API over a Unix socket, so it asks for one only there.
        let control = if cfg!(unix) {
            "control_socket = \"control.sock\"\n"
        } else {
            ""
        };
        indoc::formatdoc! {r#"
            host_keys = ["host_ed25519_key"]
            audit_log = "{audit_log}"
            metrics_listen = "127.0.0.1:0"
            {control}{rules}"#}
    };
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config("audit.jsonl")).unwrap();

    let (loaded, warnings) = gr_bringup::load(&config_path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let shutdown = gr_ssh_server::ShutdownTokens::default();
    let listen = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let started = gr_bringup::start(
        config_path.clone().try_into().unwrap(),
        loaded,
        listen,
        "0.0.0-test",
        gr_socket_activation::Sockets::default(),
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

    // A change to a file the configuration includes is picked up too: the rule it now holds
    // comes before the one that let alice fetch, and takes fetching from one repository.
    let held_back = "git-upload-pack '/up/held-back'";
    let output = alice.run(held_back, b"").await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    let port = upstream.addr.port();
    let more = indoc::formatdoc! {r#"
        repositories:
          - identities: [alice]
            url: "ssh://git@127.0.0.1:{port}/srv/held-back"
            upstream_credential: up
            fetch: false
            push: true
    "#};
    std::fs::write(dir.join("more.yaml"), more).unwrap();
    let refused = async {
        loop {
            let output = alice.run(held_back, b"").await;
            if output.stderr_text().contains("write-only access") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), refused)
        .await
        .expect("the change to the included file was never picked up");
    let output = alice.run(fetch, b"").await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");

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
        assert_eq!(
            started.control.as_ref().unwrap().socket,
            Some(socket.clone())
        );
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

        // The metrics are on the socket too, the same ones the listener serves.
        let (status, page) = unix_http(&socket, "GET", "/metrics", None).await;
        assert_eq!(status, "200 OK");
        assert!(
            page.contains("git_reflector_logins_total{result=\"accepted\"} 1"),
            "{page}"
        );

        // The settings in the state are the configuration file's.
        let at_first = settings(&socket).await;
        assert_eq!(at_first["config_file"], config_path.display().to_string());
        assert_eq!(at_first["identities"]["alice"].as_array().unwrap().len(), 1);
        // The rule the included file came to hold is among them, where it is included: first.
        assert_eq!(at_first["repositories"].as_array().unwrap().len(), 3);
        assert_eq!(at_first["repositories"][0]["fetch"], false);
        assert_eq!(at_first["repositories"][1]["confirm"], true);
        assert!(at_first["repositories"][2].get("confirm").is_none());
        assert_eq!(at_first["rewrites"].as_array().unwrap().len(), 1);
        assert_eq!(
            at_first["upstream_credentials"]["up"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // A request that is to be confirmed is refused while no client answers prompts.
        let confirmed_fetch = "git-upload-pack '/up/confirmed'";
        let unasked = alice.run(confirmed_fetch, b"").await;
        assert_eq!(unasked.exit_status, Some(1), "{unasked:?}");
        assert!(String::from_utf8_lossy(&unasked.stderr).contains("nobody is there to ask"));
        // With a stream open that says it answers them, the request waits, and goes ahead
        // once it is allowed.
        let mut answering = tokio::net::UnixStream::connect(&socket).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(
            &mut answering,
            b"GET /state/stream?prompts=true HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await
        .unwrap();
        let mut head = [0_u8; 16];
        tokio::io::AsyncReadExt::read_exact(&mut answering, &mut head)
            .await
            .unwrap();
        let asking = alice.run(confirmed_fetch, b"");
        let allowing = async {
            let prompt = loop {
                let (_, state) = unix_http(&socket, "GET", "/state", None).await;
                let state: serde_json::Value = serde_json::from_str(&state).unwrap();
                let prompts = state["state"]["prompts"].as_object().unwrap();
                if let Some((id, prompt)) = prompts.iter().next() {
                    assert_eq!(prompt["identity"], "alice");
                    assert_eq!(prompt["service"], "git-upload-pack");
                    break id.clone();
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            let answer = Some(serde_json::json!({"answer": "allow"}));
            let path = format!("/prompts/{prompt}");
            let (status, body) = unix_http(&socket, "POST", &path, answer).await;
            assert_eq!(status, "204 No Content", "{body}");
        };
        let (asked, ()) = tokio::join!(asking, allowing);
        assert_eq!(asked.exit_status, Some(0), "{asked:?}");
        drop(answering);

        // A guest the file doesn't know can't log in.
        let guest_key = gr_testkit::keys::generate();
        let guest_line = gr_testkit::keys::line(guest_key.public_key());
        assert!(!gr_testkit::Client::logs_in(started.addr, &guest_key).await);
        // The key it offered is in the state, for someone to decide about.
        let (_, state) = unix_http(&socket, "GET", "/state", None).await;
        let state: serde_json::Value = serde_json::from_str(&state).unwrap();
        let unknown = state["state"]["unknown_keys"].as_object().unwrap();
        assert_eq!(unknown.len(), 1, "{unknown:?}");
        assert_eq!(unknown.values().next().unwrap()["key"], guest_line);
        // The API changes no settings: there is nothing to ask that of.
        for (method, path) in [
            ("POST", "/layers/runtime/identities/guest/keys"),
            ("DELETE", "/layers/runtime"),
            ("POST", "/reset"),
        ] {
            let (status, body) = unix_http(&socket, method, path, None).await;
            assert_eq!(status, "404 Not Found", "{method} {path}: {body}");
        }
        // The key goes into the file, as `identities add` puts it there, and the file is
        // read again: the guest logs in, the key is no longer kept as unknown, and the state
        // shows the file's settings as they are now.
        let guest = "guest".parse().unwrap();
        let added = gr_config_bringup::edit::edit(&config_path, None, |editing| {
            let keys = [guest_key.public_key().clone()];
            gr_config_loader::edit::add_identity_keys(editing, &guest, &keys)
        });
        assert_eq!(added.unwrap(), [gr_config_loader::edit::KeyAddition::Added]);
        let known = async {
            loop {
                let (_, state) = unix_http(&socket, "GET", "/state", None).await;
                let state: serde_json::Value = serde_json::from_str(&state).unwrap();
                let state = &state["state"];
                if state["unknown_keys"] == serde_json::json!({})
                    && state["settings"]["identities"]["guest"] == serde_json::json!([guest_line])
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), known)
            .await
            .expect("the key in the file never came into use");
        assert!(gr_testkit::Client::logs_in(started.addr, &guest_key).await);
        // No rule names the guest, so what it asks for is refused, and the refusal is in the
        // state, for someone to decide about.
        let guest_client = gr_testkit::Client::connect(started.addr, &guest_key).await;
        let refused = guest_client.run(fetch, b"").await;
        assert_ne!(refused.exit_status, Some(0), "{refused:?}");
        let (_, state) = unix_http(&socket, "GET", "/state", None).await;
        let state: serde_json::Value = serde_json::from_str(&state).unwrap();
        // Alice's fetch from where she may only push is there from before.
        let of_guest = |state: &serde_json::Value| -> Vec<serde_json::Value> {
            let refusals = state["state"]["access_refusals"].as_object().unwrap();
            let of_guest = refusals.values().filter(|kept| kept["identity"] == "guest");
            of_guest.cloned().collect()
        };
        let refusals = of_guest(&state);
        assert_eq!(refusals.len(), 1, "{state}");
        let refusal = &refusals[0];
        assert_eq!(refusal["reason"], "unknown_repository");
        assert_eq!(refusal["read"], true);
        // A rule for the guest goes into the file, and the file is read again: the refusal
        // is no longer kept, and the guest fetches.
        let mut with_rule = std::fs::read_to_string(&config_path).unwrap();
        with_rule.push_str(&indoc::formatdoc! {r#"
            [[repositories]]
            identities = ["guest"]
            url = "ssh://git@127.0.0.1:{port}/srv/*"
            upstream_credential = "up"
            "#,
            port = upstream.addr.port(),
        });
        std::fs::write(&config_path, with_rule).unwrap();
        let allowed = async {
            loop {
                let (_, state) = unix_http(&socket, "GET", "/state", None).await;
                let state: serde_json::Value = serde_json::from_str(&state).unwrap();
                if of_guest(&state).is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), allowed)
            .await
            .expect("the rule in the file never came into use");
        let output = guest_client.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        guest_client.vanish().await;
        // The connection that was open through all of it still works.
        let output = alice.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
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

/// A reflector that is handed its sockets serves on them, binds none of its own, and leaves
/// the control socket's file to whoever made it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_reflector_serves_on_the_sockets_it_is_handed() {
    let dir = temp_dir("handed-down");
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
    // The configuration asks for no metrics and no control API: the sockets do.
    let rules = gr_testkit::Scenario::config(&upstream, &alice_key, "");
    let config_path = dir.join("config.toml");
    let config = indoc::formatdoc! {r#"
        host_keys = ["host_ed25519_key"]
        audit_log = "audit.jsonl"
        {rules}"#};
    std::fs::write(&config_path, config).unwrap();

    let any_port = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let ssh = std::net::TcpListener::bind(any_port).unwrap();
    let ssh_addr = ssh.local_addr().unwrap();
    let metrics = std::net::TcpListener::bind(any_port).unwrap();
    let metrics_addr = metrics.local_addr().unwrap();
    let socket = dir.join("handed.sock");
    let control = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let sockets = gr_socket_activation::Sockets {
        ssh: Some(ssh),
        metrics: Some(metrics),
        control: Some(control),
    };

    let (loaded, warnings) = gr_bringup::load(&config_path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let shutdown = gr_ssh_server::ShutdownTokens::default();
    // The address to listen on is the handed socket's, not this one, which is taken.
    let taken = tokio::net::TcpListener::bind(any_port).await.unwrap();
    let listen = taken.local_addr().unwrap();
    let started = gr_bringup::start(
        config_path.clone().try_into().unwrap(),
        loaded,
        listen,
        "0.0.0-test",
        sockets,
        shutdown.clone(),
    )
    .await
    .unwrap();
    assert_eq!(started.addr, ssh_addr);
    assert_eq!(
        started.metrics_listener.as_ref().unwrap().addr,
        metrics_addr
    );
    assert_eq!(started.control.as_ref().unwrap().socket, None);

    let alice = gr_testkit::Client::connect(ssh_addr, &alice_key).await;
    let output = alice.run("git-upload-pack '/up/repo'", b"").await;
    assert_eq!(output.exit_status, Some(0), "{output:?}");
    let page = http_get(metrics_addr, "/metrics").await;
    assert!(page.starts_with("HTTP/1.1 200 OK\r\n"), "{page}");
    assert!(
        page.contains("git_reflector_logins_total{result=\"accepted\"} 1"),
        "{page}"
    );
    assert_eq!(
        settings(&socket).await["config_file"],
        config_path.display().to_string()
    );

    alice.vanish().await;
    shutdown.drain.cancel();
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), started.ended())
        .await
        .expect("the reflector never ended")
        .unwrap();
    // The socket's file isn't the reflector's to remove: whoever made it listens on.
    assert!(socket.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A configuration whose rule names what it doesn't have is refused as it is loaded for the
/// server, and what is wrong is said with the file it is in.
#[test]
fn a_rule_that_names_what_isnt_there_is_refused_with_its_file() {
    let dir = temp_dir("unknown-name");
    let path = dir.join("config.toml");
    let text = indoc::indoc! {r#"
        [upstream_credentials]
        up = [{ agent = "*" }]
        [[repositories]]
        identities = ["nobody"]
        url = "git@h.example:x/y"
        upstream_credential = "up"
    "#};
    std::fs::write(&path, text).unwrap();
    let error = gr_bringup::load(&path).unwrap_err().to_string();
    let expected = format!(
        "{}: repositories[0]: unknown identity \"nobody\"",
        path.display()
    );
    assert_eq!(error, expected);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A key that is added to a file of keys an identity names is that identity's key without a
/// restart: such a file is read again when it changes, as the configuration file is.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_added_to_a_file_of_keys_logs_in_without_a_restart() {
    let dir = temp_dir("keys-file");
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
    // The standard configuration, with one more identity whose keys are in a file.
    let rules = gr_testkit::Scenario::config(&upstream, &alice_key, "");
    let named = "[identities]\nguest = [{ keys_from = \"guest.keys\" }]\n";
    assert!(rules.contains("[identities]\n"));
    let rules = rules.replacen("[identities]\n", named, 1);
    let config_path = dir.join("config.toml");
    let config = indoc::formatdoc! {r#"
        host_keys = ["host_ed25519_key"]
        {rules}"#};
    std::fs::write(&config_path, config).unwrap();
    std::fs::write(dir.join("guest.keys"), "# none yet\n").unwrap();

    let (loaded, _) = gr_bringup::load(&config_path).unwrap();
    let shutdown = gr_ssh_server::ShutdownTokens::default();
    let started = gr_bringup::start(
        config_path.clone().try_into().unwrap(),
        loaded,
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        "0.0.0-test",
        gr_socket_activation::Sockets::default(),
        shutdown.clone(),
    )
    .await
    .unwrap();

    let guest_key = gr_testkit::keys::generate();
    assert!(!gr_testkit::Client::logs_in(started.addr, &guest_key).await);
    let line = gr_testkit::keys::line(guest_key.public_key());
    std::fs::write(
        dir.join("guest.keys"),
        format!("# the guest\n{line} guest\n"),
    )
    .unwrap();
    let logs_in = async {
        while !gr_testkit::Client::logs_in(started.addr, &guest_key).await {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), logs_in)
        .await
        .expect("the key in the file of keys was not taken up");

    shutdown.drain.cancel();
    tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), started.ended())
        .await
        .expect("the reflector didn't end")
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
