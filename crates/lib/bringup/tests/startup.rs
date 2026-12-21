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
    let confirmed = "[[repositories]]\nidentities = [\"alice\"]\nurl = \"{upstream}/srv/confirmed\"\n\
                     allow = \"ro\"\nupstream_credential = \"up\"\nconfirm = true\n";
    let rules = gr_testkit::Scenario::config(&upstream, &alice_key, confirmed);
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

        // The settings are the configuration file's, each item from that layer.
        let at_first = settings(&socket).await;
        assert_eq!(at_first["layers"][0]["name"], "config");
        assert_eq!(at_first["layers"][0]["source"], "file");
        assert_eq!(
            at_first["layers"][0]["path"],
            config_path.display().to_string()
        );
        assert_eq!(
            at_first["layers"][1],
            serde_json::json!({"name": "runtime", "source": "runtime", "items": 0, "editable": true})
        );
        assert_eq!(at_first["identities"]["alice"][0]["layer"], "config");
        assert_eq!(at_first["repositories"].as_array().unwrap().len(), 2);
        assert_eq!(at_first["repositories"][0]["confirm"], true);
        assert!(at_first["repositories"][1].get("confirm").is_none());
        let upstream_url = at_first["repositories"][1]["url"]
            .as_str()
            .unwrap()
            .to_owned();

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
        // The runtime layer gets the guest's key and a rule for it, and the guest fetches.
        let keys_path = "/layers/runtime/identities/guest/keys";
        let (status, body) = unix_http(
            &socket,
            "POST",
            keys_path,
            Some(serde_json::json!({"key": guest_line})),
        )
        .await;
        assert_eq!(status, "200 OK", "{body}");
        let rule = serde_json::json!({
            "identities": ["guest"], "url": upstream_url, "allow": "ro", "upstream_credential": "up",
        });
        let (status, body) =
            unix_http(&socket, "POST", "/layers/runtime/repositories", Some(rule)).await;
        assert_eq!(status, "200 OK", "{body}");
        let revision = serde_json::from_str::<serde_json::Value>(&body).unwrap()["revision"]
            .as_u64()
            .unwrap();
        let guest = gr_testkit::Client::connect(started.addr, &guest_key).await;
        let output = guest.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        // Read-only, as the rule says.
        let push = guest.run("git-receive-pack '/up/repo'", b"").await;
        assert_eq!(push.exit_status, Some(1), "{push:?}");
        guest.vanish().await;
        // Now that the key belongs to an identity, it is no longer kept as unknown.
        let (_, state) = unix_http(&socket, "GET", "/state", None).await;
        let state: serde_json::Value = serde_json::from_str(&state).unwrap();
        assert_eq!(state["state"]["unknown_keys"], serde_json::json!({}));
        let with_guest = settings(&socket).await;
        assert_eq!(with_guest["layers"][1]["items"], 2);
        assert_eq!(
            with_guest["identities"]["guest"],
            serde_json::json!([{"key": guest_line, "layer": "runtime"}])
        );
        // The runtime layer's rule is tried before the file's.
        assert_eq!(with_guest["repositories"][0]["layer"], "runtime");
        assert_eq!(with_guest["repositories"][1]["layer"], "config");
        assert_eq!(with_guest["repositories"][2]["layer"], "config");
        let (_, state) = unix_http(&socket, "GET", "/state", None).await;
        assert!(
            serde_json::from_str::<serde_json::Value>(&state).unwrap()["revision"]
                .as_u64()
                .unwrap()
                >= revision
        );

        // A change the settings wouldn't be valid with isn't made.
        let bad_rule = serde_json::json!({
            "identities": ["guest"], "url": upstream_url, "allow": "ro", "upstream_credential": "nope",
        });
        let (status, body) = unix_http(
            &socket,
            "POST",
            "/layers/runtime/repositories",
            Some(bad_rule),
        )
        .await;
        assert_eq!(status, "422 Unprocessable Entity", "{body}");
        assert!(body.contains("\"code\":\"invalid_settings\""), "{body}");
        assert_eq!(settings(&socket).await, with_guest);

        // The file changing leaves the runtime layer as it is.
        std::fs::write(&config_path, config("audit-3.jsonl")).unwrap();
        let reloaded = async {
            loop {
                let output = alice.run(fetch, b"").await;
                assert_eq!(output.exit_status, Some(0), "{output:?}");
                if dir.join("audit-3.jsonl").is_file() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), reloaded)
            .await
            .expect("the reload never came");
        assert!(gr_testkit::Client::logs_in(started.addr, &guest_key).await);

        // A key added to the file's layer is written to the file, and is in use at once.
        let carol_key = gr_testkit::keys::generate();
        let carol_line = gr_testkit::keys::line(carol_key.public_key());
        let (status, body) = unix_http(
            &socket,
            "POST",
            "/layers/config/identities/carol/keys",
            Some(serde_json::json!({"key": carol_line})),
        )
        .await;
        assert_eq!(status, "200 OK", "{body}");
        assert!(
            std::fs::read_to_string(&config_path)
                .unwrap()
                .contains(&carol_line)
        );
        assert!(gr_testkit::Client::logs_in(started.addr, &carol_key).await);
        assert_eq!(
            settings(&socket).await["identities"]["carol"][0]["layer"],
            "config"
        );
        // An identity is taken out of the file's layer the same way, and one that a rule
        // names is not: the file would no longer be valid.
        let (status, body) =
            unix_http(&socket, "DELETE", "/layers/config/identities/alice", None).await;
        assert_eq!(status, "422 Unprocessable Entity", "{body}");
        assert!(
            std::fs::read_to_string(&config_path)
                .unwrap()
                .contains("alice")
        );
        let (status, body) =
            unix_http(&socket, "DELETE", "/layers/config/identities/nobody", None).await;
        assert_eq!(status, "404 Not Found", "{body}");
        // A rule goes into the file's layer ahead of the file's others, and comes out by its
        // place; in the runtime layer a single rule comes out the same way.
        let rule = serde_json::json!({
            "identities": ["carol"], "url": upstream_url, "allow": "ro", "upstream_credential": "up",
        });
        let with_rule_before = settings(&socket).await["repositories"].clone();
        let (status, body) = unix_http(
            &socket,
            "POST",
            "/layers/config/repositories",
            Some(rule.clone()),
        )
        .await;
        assert_eq!(status, "200 OK", "{body}");
        let with_rule = settings(&socket).await;
        let file_rules: Vec<_> = with_rule["repositories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule["layer"] == "config")
            .collect();
        assert_eq!(file_rules.len(), 3);
        assert_eq!(file_rules[0]["identities"], serde_json::json!(["carol"]));
        let carol = gr_testkit::Client::connect(started.addr, &carol_key).await;
        let output = carol.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        carol.vanish().await;
        // It is taken out by the name the state shows for it. Another rule going into the
        // file first changes its place there, and not its name.
        let carols_rule = file_rules[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(carols_rule.len(), 16);
        let other = serde_json::json!({
            "identities": ["alice"], "url": upstream_url, "allow": "ro", "upstream_credential": "up",
            "confirm": true,
        });
        let (status, body) =
            unix_http(&socket, "POST", "/layers/config/repositories", Some(other)).await;
        assert_eq!(status, "200 OK", "{body}");
        let now = settings(&socket).await;
        let in_file: Vec<_> = now["repositories"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule["layer"] == "config")
            .collect();
        assert_eq!(in_file[1]["id"], carols_rule);
        let others_rule = in_file[0]["id"].as_str().unwrap().to_owned();
        assert_ne!(others_rule, carols_rule);
        let path = format!("/layers/config/repositories/{carols_rule}");
        let (status, body) = unix_http(&socket, "DELETE", &path, None).await;
        assert_eq!(status, "200 OK", "{body}");
        // Gone, its name is no rule's, in this layer or the other.
        let (status, body) = unix_http(&socket, "DELETE", &path, None).await;
        assert_eq!(status, "404 Not Found", "{body}");
        let path = format!("/layers/config/repositories/{others_rule}");
        let (status, body) = unix_http(&socket, "DELETE", &path, None).await;
        assert_eq!(status, "200 OK", "{body}");
        assert!(
            !std::fs::read_to_string(&config_path)
                .unwrap()
                .contains("[\"carol\"]")
        );
        let (status, body) =
            unix_http(&socket, "DELETE", "/layers/config/repositories/7", None).await;
        assert_eq!(status, "404 Not Found", "{body}");
        assert_eq!(settings(&socket).await["repositories"], with_rule_before);
        let (status, body) =
            unix_http(&socket, "POST", "/layers/runtime/repositories", Some(rule)).await;
        assert_eq!(status, "200 OK", "{body}");
        let added = settings(&socket).await["repositories"][0].clone();
        assert_eq!(added["layer"], "runtime");
        let path = format!(
            "/layers/runtime/repositories/{}",
            added["id"].as_str().unwrap()
        );
        let (status, body) = unix_http(&socket, "DELETE", &path, None).await;
        assert_eq!(status, "200 OK", "{body}");
        // The layer's other rule, the guest's, stays, and the name that went is no rule's.
        let (status, body) = unix_http(&socket, "DELETE", &path, None).await;
        assert_eq!(status, "404 Not Found", "{body}");
        assert_eq!(
            settings(&socket).await["repositories"][0]["layer"],
            "runtime"
        );
        // What the file's layer doesn't take through the API says so.
        let (status, body) = unix_http(&socket, "DELETE", "/layers/config", None).await;
        assert_eq!(status, "409 Conflict", "{body}");

        // A reset puts the settings back to the file's: the guest is gone, carol stays.
        let (status, body) = unix_http(&socket, "POST", "/reset", None).await;
        assert_eq!(status, "200 OK", "{body}");
        assert!(!gr_testkit::Client::logs_in(started.addr, &guest_key).await);
        assert!(gr_testkit::Client::logs_in(started.addr, &carol_key).await);
        let after_reset = settings(&socket).await;
        assert_eq!(after_reset["layers"][1]["items"], 0);
        assert!(after_reset["identities"].get("guest").is_none());
        assert_eq!(after_reset["repositories"].as_array().unwrap().len(), 2);
        // The connection that was open through all of it still works.
        let output = alice.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");

        // The runtime layer takes a list of upstream credentials and a host of its own. A
        // credential is checked as one in the file is: it names an agent key or a key file.
        let credentials_path = "/layers/runtime/upstream-credentials/tmp";
        let neither = serde_json::json!([{"passphrase_env": "P"}]);
        let (status, body) = unix_http(&socket, "PUT", credentials_path, Some(neither)).await;
        assert_eq!(status, "422 Unprocessable Entity", "{body}");
        assert_eq!(settings(&socket).await["layers"][1]["items"], 0);
        let listed = serde_json::json!([{"key_file": "upstream_key"}]);
        let (status, body) =
            unix_http(&socket, "PUT", credentials_path, Some(listed.clone())).await;
        assert_eq!(status, "200 OK", "{body}");
        let host = serde_json::json!({"case": "insensitive", "git_suffix": "ignored"});
        let (status, body) = unix_http(
            &socket,
            "PUT",
            "/layers/runtime/hosts/git.example",
            Some(host.clone()),
        )
        .await;
        assert_eq!(status, "200 OK", "{body}");
        let (status, body) = unix_http(
            &socket,
            "PUT",
            "/layers/runtime/hosts/git.example",
            Some(serde_json::json!({"cse": "insensitive"})),
        )
        .await;
        assert_eq!(status, "400 Bad Request", "{body}");
        let with_both = settings(&socket).await;
        assert_eq!(with_both["upstream_credentials"]["tmp"]["layer"], "runtime");
        assert_eq!(
            with_both["upstream_credentials"]["tmp"]["credentials"],
            listed
        );
        assert_eq!(with_both["upstream_credentials"]["up"]["layer"], "config");
        assert_eq!(with_both["hosts"]["git.example"]["layer"], "runtime");
        assert_eq!(
            with_both["hosts"]["git.example"]["host"]["case"],
            "insensitive"
        );
        assert_eq!(with_both["layers"][1]["items"], 2);
        // A rule can use the runtime layer's list: carol fetches through it.
        let rule = serde_json::json!({
            "identities": ["carol"], "url": upstream_url, "allow": "ro", "upstream_credential": "tmp",
        });
        let (status, body) =
            unix_http(&socket, "POST", "/layers/runtime/repositories", Some(rule)).await;
        assert_eq!(status, "200 OK", "{body}");
        let carol = gr_testkit::Client::connect(started.addr, &carol_key).await;
        let output = carol.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        carol.vanish().await;
        let (status, body) = unix_http(&socket, "DELETE", "/layers/runtime", None).await;
        assert_eq!(status, "200 OK", "{body}");

        // A rewrite in the runtime layer gives the upstream's repositories another path.
        let aliased = "git-upload-pack '/alias/repo'";
        let unknown_path = alice.run(aliased, b"").await;
        assert_eq!(unknown_path.exit_status, Some(1), "{unknown_path:?}");
        let rewrite = serde_json::json!({"path": "/alias/*", "url": upstream_url});
        let (status, body) =
            unix_http(&socket, "POST", "/layers/runtime/rewrites", Some(rewrite)).await;
        assert_eq!(status, "200 OK", "{body}");
        let output = alice.run(aliased, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        let with_alias = settings(&socket).await;
        assert_eq!(with_alias["rewrites"][0]["layer"], "runtime");
        assert_eq!(with_alias["rewrites"][0]["path"], "/alias/*");
        assert_eq!(with_alias["rewrites"][1]["layer"], "config");
        // Emptying the layer takes the path away again.
        let (status, body) = unix_http(&socket, "DELETE", "/layers/runtime", None).await;
        assert_eq!(status, "200 OK", "{body}");
        let gone = alice.run(aliased, b"").await;
        assert_eq!(gone.exit_status, Some(1), "{gone:?}");

        // The configuration file takes a rewrite, a host and a list of credentials too, and
        // keeps them: each is written where it belongs, and is in use when the answer comes.
        let rewrite = serde_json::json!({"path": "/kept/*", "url": upstream_url});
        let (status, body) =
            unix_http(&socket, "POST", "/layers/config/rewrites", Some(rewrite)).await;
        assert_eq!(status, "200 OK", "{body}");
        let output = alice.run("git-upload-pack '/kept/repo'", b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        let host_path = "/layers/config/hosts/git.example";
        let (status, body) = unix_http(&socket, "PUT", host_path, Some(host.clone())).await;
        assert_eq!(status, "200 OK", "{body}");
        let kept_path = "/layers/config/upstream-credentials/kept";
        let (status, body) = unix_http(&socket, "PUT", kept_path, Some(listed.clone())).await;
        assert_eq!(status, "200 OK", "{body}");
        let written = settings(&socket).await;
        assert_eq!(written["rewrites"][0]["layer"], "config");
        assert_eq!(written["rewrites"][0]["path"], "/kept/*");
        assert_eq!(written["hosts"]["git.example"]["layer"], "config");
        assert_eq!(
            written["hosts"]["git.example"]["host"]["git_suffix"],
            "ignored"
        );
        assert_eq!(written["upstream_credentials"]["kept"]["layer"], "config");
        assert_eq!(
            written["upstream_credentials"]["kept"]["credentials"],
            listed
        );
        assert_eq!(written["layers"][1]["items"], 0);
        let text = std::fs::read_to_string(&config_path).unwrap();
        for part in [
            "path = \"/kept/*\"",
            "[hosts.\"git.example\"]",
            "kept = [{ key_file = \"upstream_key\" }]",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        // A rewrite comes out of either layer by the id the state shows for it.
        let kept_id = written["rewrites"][0]["id"].as_str().unwrap().to_owned();
        assert_eq!(kept_id.len(), 16);
        let rewrite = serde_json::json!({"path": "/brief/*", "url": upstream_url});
        let (status, body) =
            unix_http(&socket, "POST", "/layers/runtime/rewrites", Some(rewrite)).await;
        assert_eq!(status, "200 OK", "{body}");
        let both = settings(&socket).await;
        assert_eq!(both["rewrites"][0]["path"], "/brief/*");
        let brief_id = both["rewrites"][0]["id"].as_str().unwrap().to_owned();
        assert_ne!(brief_id, kept_id);
        // An id names a rewrite of its own layer only.
        let wrong_layer = format!("/layers/config/rewrites/{brief_id}");
        let (status, body) = unix_http(&socket, "DELETE", &wrong_layer, None).await;
        assert_eq!(status, "404 Not Found", "{body}");
        assert!(body.contains("\"code\":\"not_in_layer\""), "{body}");
        let brief_path = format!("/layers/runtime/rewrites/{brief_id}");
        let (status, body) = unix_http(&socket, "DELETE", &brief_path, None).await;
        assert_eq!(status, "200 OK", "{body}");
        let (status, body) = unix_http(&socket, "DELETE", &brief_path, None).await;
        assert_eq!(status, "404 Not Found", "{body}");
        let kept = "git-upload-pack '/kept/repo'";
        let output = alice.run(kept, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");
        let kept_path = format!("/layers/config/rewrites/{kept_id}");
        let (status, body) = unix_http(&socket, "DELETE", &kept_path, None).await;
        assert_eq!(status, "200 OK", "{body}");
        let output = alice.run(kept, b"").await;
        assert_eq!(output.exit_status, Some(1), "{output:?}");
        let text = std::fs::read_to_string(&config_path).unwrap();
        assert!(!text.contains("/kept/*"), "{text}");
        let without = settings(&socket).await;
        let rewrites = without["rewrites"].as_array().unwrap();
        assert!(rewrites.iter().all(|rewrite| rewrite["path"] != "/kept/*"));
        let kept_path = "/layers/config/upstream-credentials/kept";

        // One the file wouldn't be valid with isn't written.
        let neither = serde_json::json!([{"passphrase_env": "P"}]);
        let (status, body) = unix_http(&socket, "PUT", kept_path, Some(neither)).await;
        assert_eq!(status, "422 Unprocessable Entity", "{body}");
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), text);

        // The file wins over the runtime layer. A runtime rule names carol; then the file
        // drops carol, which the two together would not be valid with.
        let rule = serde_json::json!({
            "identities": ["carol"], "url": upstream_url, "allow": "ro", "upstream_credential": "up",
        });
        let (status, body) =
            unix_http(&socket, "POST", "/layers/runtime/repositories", Some(rule)).await;
        assert_eq!(status, "200 OK", "{body}");
        assert_eq!(settings(&socket).await["layers"][1]["items"], 1);
        std::fs::write(&config_path, config("audit-4.jsonl")).unwrap();
        let revoked = async {
            while gr_testkit::Client::logs_in(started.addr, &carol_key).await {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), revoked)
            .await
            .expect("the file's change was held back by the runtime layer");
        // The runtime layer that no longer fitted is empty, and the file alone is in use.
        let after = settings(&socket).await;
        assert_eq!(after["layers"][1]["items"], 0);
        assert!(after["identities"].get("carol").is_none());
        let output = alice.run(fetch, b"").await;
        assert_eq!(output.exit_status, Some(0), "{output:?}");

        // Where something else manages the file, the API leaves it alone. The file says so,
        // and the change is in use once the file is read.
        assert_eq!(after["layers"][0]["editable"], true);
        let managed = format!("control_config_edits = false\n{}", config("audit-4.jsonl"));
        std::fs::write(&config_path, &managed).unwrap();
        let told = async {
            while settings(&socket).await["layers"][0]["editable"] != false {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(gr_testkit::WAIT_TIMEOUT.get(), told)
            .await
            .expect("the file never became the API's to leave alone");
        let dave_key = gr_testkit::keys::generate();
        let dave = serde_json::json!({"key": gr_testkit::keys::line(dave_key.public_key())});
        for (method, path, body) in [
            (
                "POST",
                "/layers/config/identities/dave/keys",
                Some(dave.clone()),
            ),
            ("DELETE", "/layers/config/identities/alice", None),
            (
                "DELETE",
                "/layers/config/repositories/0123456789abcdef",
                None,
            ),
        ] {
            let (status, answer) = unix_http(&socket, method, path, body).await;
            assert_eq!(status, "403 Forbidden", "{method} {path}: {answer}");
            assert!(
                answer.contains("\"code\":\"layer_not_editable\""),
                "{answer}"
            );
        }
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), managed);
        // The runtime layer is the API's as before.
        let (status, answer) = unix_http(
            &socket,
            "POST",
            "/layers/runtime/identities/dave/keys",
            Some(dave),
        )
        .await;
        assert_eq!(status, "200 OK", "{answer}");
        assert_eq!(settings(&socket).await["layers"][1]["editable"], true);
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
    let config =
        format!("host_keys = [\"host_ed25519_key\"]\naudit_log = \"audit.jsonl\"\n{rules}");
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
        config_path.clone(),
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
    assert_eq!(settings(&socket).await["layers"][0]["name"], "config");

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
