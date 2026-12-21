//! Tests of the API over a real local socket.

use gr_ssh_server::Activity as _;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

/// An API being served, and what a test needs to use and to change it.
struct Served {
    /// The socket.
    path: std::path::PathBuf,

    /// The directory the socket is in, removed with this value.
    dir: std::path::PathBuf,

    /// What the API acts on.
    api: super::Api,

    /// The server.
    task: tokio::task::JoinHandle<()>,
}

impl Served {
    /// Serves a fresh API on a socket of its own, named after the test.
    async fn start(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("gr-control-http-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let listener = gr_control_socket::Listener::bind(&path).await.unwrap();
        let store = std::sync::Arc::new(gr_control_store::Store::new(
            gr_control_state::InstanceId("test".to_owned()),
        ));
        let api = super::Api {
            transfers: gr_control_transfers::Transfers::new(std::sync::Arc::clone(&store)),
            settings: std::sync::Arc::new(FakeSettings {
                store: std::sync::Arc::clone(&store),
            }),
            unknown_keys: std::sync::Arc::new(gr_control_unknown_keys::UnknownKeys::new(
                std::sync::Arc::clone(&store),
            )),
            prompts: gr_control_prompts::Prompts::new(
                std::sync::Arc::clone(&store),
                gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap(),
            ),
            metrics: gr_metrics_http::Page {
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                render: std::sync::Arc::new(|| "up{by=\"test\"} 1\n".to_owned()),
            },
            store,
        };
        let task = tokio::spawn({
            let api = api.clone();
            async move { super::serve(listener, api, "1.2.3").await }
        });
        Self {
            path,
            dir,
            api,
            task,
        }
    }

    /// Sends `method` for `path` and returns the status line and the body.
    async fn request(&self, method: &str, path: &str) -> (String, String) {
        self.request_with(method, path, None).await
    }

    /// Sends `method` for `path` with `body` as JSON, if there is one, and returns the status
    /// line and the body.
    async fn request_with(&self, method: &str, path: &str, body: Option<&str>) -> (String, String) {
        let mut stream = gr_control_socket::connect(&self.path).await.unwrap();
        let entity = body.map_or_else(String::new, |body| {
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
        (head.lines().next().unwrap().to_owned(), body.to_owned())
    }

    /// Starts a fetch by `identity`, and returns what ends it and what the server would
    /// report on.
    fn start_transfer(
        &self,
        identity: &str,
    ) -> (
        tokio_util::sync::CancellationToken,
        Box<dyn gr_ssh_server::activity::RunningTransfer>,
    ) {
        let terminate = tokio_util::sync::CancellationToken::new();
        let transfer = gr_ssh_server::activity::Transfer {
            identity,
            peer: std::net::SocketAddr::from(([192, 0, 2, 7], 50000)),
            service: gr_ssh_server::command::GitService::UploadPack,
            repository: "git@github.com:org/repo.git",
        };
        let running = self
            .api
            .transfers
            .transfer_started(&transfer, terminate.clone());
        (terminate, running)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Settings that record each change as a layer of that name with the change's text, so a test
/// sees what the API asked for, and that refuse the layer `nowhere` and the identity `nobody`.
#[derive(Debug)]
struct FakeSettings {
    /// The state the changes show in.
    store: std::sync::Arc<gr_control_store::Store>,
}

impl FakeSettings {
    /// Makes the change `what` to `layer`.
    fn change(
        &self,
        layer: &str,
        what: String,
    ) -> Result<gr_control_state::Revision, super::ChangeLayerError> {
        if layer == "nowhere" {
            return Err(super::ChangeLayerError::NoSuchLayer(layer.to_owned()));
        }
        if layer == "config" {
            return Err(super::ChangeLayerError::NotSupportedInLayer {
                layer: layer.to_owned(),
                what: "that",
            });
        }
        if what.contains("not-a-key") {
            let invalid = super::ApplyError::Invalid("that is no key".to_owned());
            return Err(invalid.into());
        }
        let mut settings = self.store.snapshot().state.settings;
        settings.layers.push(gr_control_state::Layer {
            name: what,
            source: gr_control_state::LayerSource::Runtime,
            items: 0,
            editable: true,
        });
        Ok(self
            .store
            .apply(gr_control_state::Change::SettingsChanged { settings })
            .unwrap())
    }
}

impl super::Settings for FakeSettings {
    fn add_identity_key<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
        key: &'a str,
    ) -> super::SettingsFuture<'a, super::ChangeLayerError> {
        Box::pin(std::future::ready(
            self.change(layer, format!("add key {key} to {identity}")),
        ))
    }

    fn remove_identity<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
    ) -> super::SettingsFuture<'a, super::RemoveIdentityError> {
        Box::pin(std::future::ready(if identity == "nobody" {
            Err(super::RemoveIdentityError::NotInLayer {
                layer: layer.to_owned(),
                identity: identity.to_owned(),
            })
        } else {
            self.change(layer, format!("remove {identity}"))
                .map_err(Into::into)
        }))
    }

    fn add_repository<'a>(
        &'a self,
        layer: &'a str,
        rule: gr_control_state::RepositoryRule,
    ) -> super::SettingsFuture<'a, super::ChangeLayerError> {
        Box::pin(std::future::ready(self.change(
            layer,
            format!("add rule {} {:?}", rule.url, rule.allow),
        )))
    }

    fn remove_repository<'a>(
        &'a self,
        layer: &'a str,
        id: &'a str,
    ) -> super::SettingsFuture<'a, super::RemoveRepositoryError> {
        Box::pin(std::future::ready(if id == "gone" {
            Err(super::RemoveRepositoryError::NotInLayer {
                layer: layer.to_owned(),
                id: id.to_owned(),
            })
        } else {
            self.change(layer, format!("remove rule {id}"))
                .map_err(Into::into)
        }))
    }

    fn remove_rewrite<'a>(
        &'a self,
        layer: &'a str,
        id: &'a str,
    ) -> super::SettingsFuture<'a, super::RemoveRewriteError> {
        Box::pin(std::future::ready(if id == "gone" {
            Err(super::RemoveRewriteError::NotInLayer {
                layer: layer.to_owned(),
                id: id.to_owned(),
            })
        } else {
            self.change(layer, format!("remove rewrite {id}"))
                .map_err(Into::into)
        }))
    }

    fn add_rewrite<'a>(
        &'a self,
        layer: &'a str,
        rewrite: gr_control_state::Rewrite,
    ) -> super::SettingsFuture<'a, super::ChangeLayerError> {
        Box::pin(std::future::ready(self.change(
            layer,
            format!("add rewrite {} {}", rewrite.path, rewrite.url),
        )))
    }

    fn set_host<'a>(
        &'a self,
        layer: &'a str,
        name: &'a str,
        host: gr_control_state::Host,
    ) -> super::SettingsFuture<'a, super::ChangeLayerError> {
        Box::pin(std::future::ready(self.change(
            layer,
            format!("set host {name} {:?} {}", host.case, host.keys.len()),
        )))
    }

    fn set_upstream_credentials<'a>(
        &'a self,
        layer: &'a str,
        name: &'a str,
        credentials: Vec<gr_control_state::Credential>,
    ) -> super::SettingsFuture<'a, super::ChangeLayerError> {
        Box::pin(std::future::ready(self.change(
            layer,
            format!("set credentials {name} {}", credentials.len()),
        )))
    }

    fn clear_layer<'a>(
        &'a self,
        layer: &'a str,
    ) -> super::SettingsFuture<'a, super::ChangeLayerError> {
        Box::pin(std::future::ready(self.change(layer, "clear".to_owned())))
    }

    fn reset(&self) -> super::SettingsFuture<'_, super::ApplyError> {
        Box::pin(std::future::ready(
            self.change("all", "reset".to_owned())
                .map_err(|_| super::ApplyError::Failed("the reset failed".to_owned())),
        ))
    }
}

/// The error an answer's body holds.
fn error_code(body: &str) -> gr_control_http_types::ErrorCode {
    serde_json::from_str::<gr_control_http_types::ErrorResponse>(body)
        .unwrap_or_else(|error| panic!("{error}: {body}"))
        .error
        .code
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_is_served_as_a_snapshot() {
    let served = Served::start("state").await;
    let (_terminate, _running) = served.start_transfer("alice");
    let (status, body) = served.request("GET", "/state").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let gr_control_state::Message::Snapshot(snapshot) = serde_json::from_str(&body).unwrap() else {
        panic!("{body}");
    };
    assert_eq!(snapshot.instance.0, "test");
    assert_eq!(snapshot.revision, gr_control_state::Revision(1));
    assert_eq!(snapshot.state, served.api.store.snapshot().state);
    assert_eq!(snapshot.state.transfers.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stream_is_a_snapshot_and_then_every_change() {
    let served = Served::start("stream").await;
    let (_terminate, first) = served.start_transfer("alice");
    let mut stream = gr_control_socket::connect(&served.path).await.unwrap();
    stream
        .write_all(b"GET /state/stream HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut lines = tokio::io::BufReader::new(stream).lines();
    // Reads on to the next line that is a message; the lines between are the response's head
    // and the sizes of its chunks.
    let mut head = String::new();
    let mut next_message = async || loop {
        let line = lines.next_line().await.unwrap().expect("the stream ended");
        if line.starts_with('{') {
            return serde_json::from_str::<gr_control_state::Message>(&line).unwrap();
        }
        head.push_str(&line);
        head.push('\n');
    };
    let gr_control_state::Message::Snapshot(snapshot) = next_message().await else {
        panic!("the stream didn't start with a snapshot");
    };
    let mut state = snapshot.state;
    let mut revision = snapshot.revision;
    assert_eq!(state.transfers.len(), 1);

    let (_terminate, second) = served.start_transfer("bob");
    first.ended(&gr_ssh_server::activity::Ending::Finished(0));
    second.ended(&gr_ssh_server::activity::Ending::Terminated);
    for _ in 0..3 {
        let gr_control_state::Message::Change(revised) = next_message().await else {
            panic!("a second snapshot");
        };
        assert_eq!(revised.revision, revision.next());
        state.apply(&revised.change).unwrap();
        revision = revised.revision;
    }
    // The copy kept from the stream is the reflector's state.
    let now = served.api.store.snapshot();
    assert_eq!(revision, now.revision);
    assert_eq!(state, now.state);
    assert!(head.starts_with("HTTP/1.1 200 OK\n"), "{head}");
    assert!(
        head.contains("content-type: application/x-ndjson\n"),
        "{head}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_is_terminated_by_its_name() {
    let served = Served::start("terminate").await;
    let (first, _running_first) = served.start_transfer("alice");
    let (second, _running_second) = served.start_transfer("bob");
    let (status, body) = served.request("DELETE", "/transfers/2").await;
    assert_eq!(status, "HTTP/1.1 202 Accepted");
    assert_eq!(body, "");
    assert!(second.is_cancelled());
    assert!(!first.is_cancelled());

    for name in ["7", "abc", "-1", "1%2F2"] {
        let (status, body) = served
            .request("DELETE", &format!("/transfers/{name}"))
            .await;
        assert_eq!(status, "HTTP/1.1 404 Not Found", "{name}");
        assert_eq!(
            error_code(&body),
            gr_control_http_types::ErrorCode::NoSuchTransfer,
            "{name}"
        );
    }
    assert!(!first.is_cancelled());
}

#[tokio::test(flavor = "multi_thread")]
async fn other_paths_and_methods_are_refused_as_json() {
    let served = Served::start("refused").await;
    for path in ["/", "/state/", "/transfers", "/transfers/1/x", "/nothing"] {
        let (status, body) = served.request("GET", path).await;
        assert_eq!(status, "HTTP/1.1 404 Not Found", "{path}");
        assert_eq!(
            error_code(&body),
            gr_control_http_types::ErrorCode::NotFound,
            "{path}"
        );
    }
    for (method, path) in [
        ("POST", "/state"),
        ("DELETE", "/state/stream"),
        ("GET", "/transfers/1"),
    ] {
        let (status, body) = served.request(method, path).await;
        assert_eq!(status, "HTTP/1.1 405 Method Not Allowed", "{method} {path}");
        assert_eq!(
            error_code(&body),
            gr_control_http_types::ErrorCode::MethodNotAllowed
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_description_names_every_path_and_the_messages() {
    let served = Served::start("openapi").await;
    let (status, body) = served.request("GET", "/openapi.json").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let description: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        description,
        serde_json::to_value(super::openapi("1.2.3")).unwrap()
    );
    assert_eq!(description["info"]["version"], "1.2.3");
    let paths = description["paths"].as_object().unwrap();
    assert_eq!(
        paths.keys().collect::<Vec<_>>(),
        [
            "/layers/{layer}",
            "/layers/{layer}/hosts/{host}",
            "/layers/{layer}/identities/{identity}",
            "/layers/{layer}/identities/{identity}/keys",
            "/layers/{layer}/repositories",
            "/layers/{layer}/repositories/{id}",
            "/layers/{layer}/rewrites",
            "/layers/{layer}/rewrites/{id}",
            "/layers/{layer}/upstream-credentials/{name}",
            "/metrics",
            "/prompts/{id}",
            "/prompts/{id}/seen",
            "/reset",
            "/state",
            "/state/stream",
            "/stats",
            "/transfers/{id}",
            "/unknown-keys/{id}"
        ]
    );
    assert!(paths["/transfers/{id}"]["delete"]["responses"]["404"].is_object());
    let schemas = description["components"]["schemas"].as_object().unwrap();
    for name in [
        "Message",
        "Snapshot",
        "State",
        "Transfer",
        "TransferId",
        "RevisedChange",
        "Ending",
        "ErrorResponse",
        "ErrorCode",
    ] {
        assert!(schemas.contains_key(name), "{name}: {:?}", schemas.keys());
    }
    // Every reference in the description leads to a schema that is there.
    fn references(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if let ("$ref", serde_json::Value::String(target)) = (key.as_str(), value) {
                        found.push(target.clone());
                    }
                    references(value, found);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    references(item, found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    references(&description, &mut found);
    assert!(!found.is_empty());
    for target in found {
        let name = target.strip_prefix("#/components/schemas/").expect(&target);
        assert!(schemas.contains_key(name), "{target} leads nowhere");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_key_is_in_the_state_until_it_is_forgotten() {
    use gr_ssh_server::UnknownKeys as _;
    let served = Served::start("unknown-keys").await;
    let key = ssh_key::PublicKey::new(
        ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey([7; 32])),
        "",
    );
    served
        .api
        .unknown_keys
        .seen(&gr_ssh_server::unknown_keys::Attempt {
            key: &key,
            peer: std::net::SocketAddr::from(([192, 0, 2, 9], 40000)),
            user: "git",
        });
    let (status, body) = served.request("GET", "/state").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let state: serde_json::Value = serde_json::from_str(&body).unwrap();
    let kept = &state["state"]["unknown_keys"]["1"];
    assert_eq!(kept["key"], key.to_openssh().unwrap());
    assert_eq!(kept["attempts"], 1);
    assert_eq!(kept["last_peer"], "192.0.2.9:40000");

    let (status, body) = served.request("DELETE", "/unknown-keys/1").await;
    assert_eq!(status, "HTTP/1.1 204 No Content", "{body}");
    assert!(served.api.store.snapshot().state.unknown_keys.is_empty());
    for name in ["1", "abc"] {
        let (status, body) = served
            .request("DELETE", &format!("/unknown-keys/{name}"))
            .await;
        assert_eq!(status, "HTTP/1.1 404 Not Found", "{name}");
        assert_eq!(
            error_code(&body),
            gr_control_http_types::ErrorCode::NoSuchUnknownKey
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prompt_is_asked_only_while_a_stream_answers_prompts_and_is_answered_by_name() {
    use gr_ssh_server::Confirmations as _;
    let served = Served::start("prompts").await;
    let transfer = gr_ssh_server::activity::Transfer {
        identity: "alice",
        peer: std::net::SocketAddr::from(([192, 0, 2, 7], 50000)),
        service: gr_ssh_server::command::GitService::ReceivePack,
        repository: "git@github.com:org/repo.git",
    };
    // A stream that doesn't say it answers prompts is nobody to ask.
    let mut plain = gr_control_socket::connect(&served.path).await.unwrap();
    plain
        .write_all(b"GET /state/stream HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut first = [0_u8; 16];
    plain.read_exact(&mut first).await.unwrap();
    assert_eq!(
        served.api.prompts.confirm(&transfer).await,
        gr_ssh_server::confirmations::Answer::NobodyToAsk
    );

    let mut answering = gr_control_socket::connect(&served.path).await.unwrap();
    answering
        .write_all(b"GET /state/stream?prompts=true HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    answering.read_exact(&mut first).await.unwrap();
    for (answer, expected) in [
        ("allow", gr_ssh_server::confirmations::Answer::Allowed),
        ("deny", gr_ssh_server::confirmations::Answer::Denied),
    ] {
        let asking = served.api.prompts.confirm(&transfer);
        let answered = async {
            let id = loop {
                if let Some(id) = served.api.store.snapshot().state.prompts.keys().next() {
                    break *id;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            };
            let body = format!("{{\"answer\":\"{answer}\"}}");
            let path = format!("/prompts/{id}");
            // The client says it has the prompt, and may say so again.
            let seen_path = format!("{path}/seen");
            for _ in 0..2 {
                let (status, text) = served.request_with("POST", &seen_path, None).await;
                assert_eq!(status, "HTTP/1.1 204 No Content", "{text}");
            }
            assert!(served.api.store.snapshot().state.prompts[&id].seen);
            let (status, text) = served.request_with("POST", &path, Some(&body)).await;
            assert_eq!(status, "HTTP/1.1 204 No Content", "{text}");
            let (status, text) = served.request_with("POST", &seen_path, None).await;
            assert_eq!(status, "HTTP/1.1 404 Not Found", "{text}");
            // Answered, it is no prompt any more.
            let (status, text) = served.request_with("POST", &path, Some(&body)).await;
            assert_eq!(status, "HTTP/1.1 404 Not Found");
            assert_eq!(
                error_code(&text),
                gr_control_http_types::ErrorCode::NoSuchPrompt
            );
        };
        let (got, ()) = tokio::join!(asking, answered);
        assert_eq!(got, expected);
    }
    let (status, text) = served
        .request_with("POST", "/prompts/1", Some("{\"answer\":\"maybe\"}"))
        .await;
    assert_eq!(status, "HTTP/1.1 400 Bad Request");
    assert_eq!(
        error_code(&text),
        gr_control_http_types::ErrorCode::InvalidBody
    );

    // Once the stream that answers is gone, there is nobody to ask again. Its end shows when
    // something is next written to it, which each question that is withdrawn does.
    drop(answering);
    let gone = async {
        loop {
            let asking = served.api.prompts.confirm(&transfer);
            let asked = tokio::time::timeout(std::time::Duration::from_millis(20), asking).await;
            if asked == Ok(gr_ssh_server::confirmations::Answer::NobodyToAsk) {
                break;
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), gone)
        .await
        .expect("the answerer outlived its stream");
    drop(plain);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_metrics_are_served_as_they_are_rendered() {
    let served = Served::start("metrics").await;
    let mut stream = gr_control_socket::connect(&served.path).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(
        response.contains("content-type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{response}"
    );
    assert!(
        response.ends_with("\r\n\r\nup{by=\"test\"} 1\n"),
        "{response}"
    );

    // The same numbers as data.
    let (status, body) = served.request("GET", "/stats").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(
        body,
        "{\"samples\":[{\"name\":\"up\",\"labels\":{\"by\":\"test\"},\"value\":1.0}]}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_connections_end_with_the_server() {
    let served = Served::start("ends").await;
    // An idle connection, and a stream that is being followed.
    let mut idle = gr_control_socket::connect(&served.path).await.unwrap();
    let mut following = gr_control_socket::connect(&served.path).await.unwrap();
    following
        .write_all(b"GET /state/stream?prompts=true HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut first = [0_u8; 16];
    following.read_exact(&mut first).await.unwrap();
    served.task.abort();
    for stream in [&mut idle, &mut following] {
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read_to_end(&mut rest),
        );
        assert!(ended.await.is_ok(), "a connection outlived the server");
    }
    // The client that answered prompts is gone with its stream.
    use gr_ssh_server::Confirmations as _;
    let transfer = gr_ssh_server::activity::Transfer {
        identity: "alice",
        peer: std::net::SocketAddr::from(([192, 0, 2, 7], 50000)),
        service: gr_ssh_server::command::GitService::UploadPack,
        repository: "git@github.com:org/repo.git",
    };
    // Its task is ended along with the server's, which takes a moment to show.
    let gone = async {
        loop {
            let asking = served.api.prompts.confirm(&transfer);
            let asked = tokio::time::timeout(std::time::Duration::from_millis(20), asking).await;
            if asked == Ok(gr_ssh_server::confirmations::Answer::NobodyToAsk) {
                break;
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), gone)
        .await
        .expect("the answerer outlived the server");
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_to_the_settings_are_asked_for_and_answered_with_their_revision() {
    let served = Served::start("settings").await;
    let rule = "{\"identities\":[\"alice\"],\"url\":\"git@github.com:org/*\",\"allow\":\"ro\",\
                \"upstream_credential\":\"me\"}";
    let key = "{\"key\":\"ssh-ed25519 AAAA\"}";
    let requests = [
        (
            "POST",
            "/layers/runtime/identities/guest/keys",
            Some(key),
            "add key ssh-ed25519 AAAA to guest",
        ),
        (
            "DELETE",
            "/layers/runtime/identities/guest",
            None,
            "remove guest",
        ),
        (
            "POST",
            "/layers/runtime/repositories",
            Some(rule),
            "add rule git@github.com:org/* Ro",
        ),
        (
            "POST",
            "/layers/runtime/rewrites",
            Some("{\"path\":\"/t/*\",\"url\":\"git@github.com:org/*\"}"),
            "add rewrite /t/* git@github.com:org/*",
        ),
        (
            "PUT",
            "/layers/runtime/hosts/git.example:2222",
            Some("{\"case\":\"insensitive\",\"keys\":[\"ssh-ed25519 AAAA\"]}"),
            "set host git.example:2222 Some(Insensitive) 1",
        ),
        (
            "PUT",
            "/layers/runtime/upstream-credentials/deploy",
            Some("[{\"agent\":\"*\"},{\"key_file\":\"k\",\"passphrase_env\":\"P\"}]"),
            "set credentials deploy 2",
        ),
        (
            "DELETE",
            "/layers/runtime/repositories/0123abcd",
            None,
            "remove rule 0123abcd",
        ),
        ("DELETE", "/layers/runtime", None, "clear"),
        ("POST", "/reset", None, "reset"),
    ];
    for (count, (method, path, body, asked)) in requests.into_iter().enumerate() {
        let (status, answer) = served.request_with(method, path, body).await;
        assert_eq!(status, "HTTP/1.1 200 OK", "{method} {path}: {answer}");
        let applied: gr_control_http_types::Applied = serde_json::from_str(&answer).unwrap();
        // The answer's revision is the one the state has the change at.
        let snapshot = served.api.store.snapshot();
        assert_eq!(applied.revision, snapshot.revision);
        assert_eq!(applied.revision.0, u64::try_from(count).unwrap() + 1);
        assert_eq!(snapshot.state.settings.layers.last().unwrap().name, asked);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_is_not_made_says_why() {
    let served = Served::start("settings-refused").await;
    let key = Some("{\"key\":\"ssh-ed25519 AAAA\"}");
    for (method, path, body, status, code) in [
        (
            "DELETE",
            "/layers/nowhere",
            None,
            "404 Not Found",
            gr_control_http_types::ErrorCode::NoSuchLayer,
        ),
        (
            "DELETE",
            "/layers/config",
            None,
            "409 Conflict",
            gr_control_http_types::ErrorCode::NotSupportedInLayer,
        ),
        (
            "DELETE",
            "/layers/runtime/repositories/gone",
            None,
            "404 Not Found",
            gr_control_http_types::ErrorCode::NotInLayer,
        ),
        (
            "DELETE",
            "/layers/runtime/identities/nobody",
            None,
            "404 Not Found",
            gr_control_http_types::ErrorCode::NotInLayer,
        ),
        (
            "POST",
            "/layers/runtime/identities/a/keys",
            Some("{\"key\":\"not-a-key\"}"),
            "422 Unprocessable Entity",
            gr_control_http_types::ErrorCode::InvalidSettings,
        ),
        (
            "POST",
            "/layers/runtime/identities/a/keys",
            Some("{\"kee\":1}"),
            "400 Bad Request",
            gr_control_http_types::ErrorCode::InvalidBody,
        ),
        (
            "POST",
            "/layers/runtime/identities/a/keys",
            Some("not json"),
            "400 Bad Request",
            gr_control_http_types::ErrorCode::InvalidBody,
        ),
        // A limit that is misspelt is no limit left out.
        (
            "POST",
            "/layers/runtime/repositories",
            Some(
                "{\"identities\":[\"a\"],\"url\":\"u\",\"allow\":\"ro\",\
                 \"upstream_credential\":\"c\",\"confirmed\":true}",
            ),
            "400 Bad Request",
            gr_control_http_types::ErrorCode::InvalidBody,
        ),
        (
            "POST",
            "/layers/runtime/repositories",
            Some("{\"url\":\"x\"}"),
            "400 Bad Request",
            gr_control_http_types::ErrorCode::InvalidBody,
        ),
        (
            "GET",
            "/reset",
            key,
            "405 Method Not Allowed",
            gr_control_http_types::ErrorCode::MethodNotAllowed,
        ),
    ] {
        let (answer_status, answer) = served.request_with(method, path, body).await;
        assert_eq!(
            answer_status,
            format!("HTTP/1.1 {status}"),
            "{method} {path}: {answer}"
        );
        assert_eq!(error_code(&answer), code, "{method} {path}");
    }
    // Nothing changed.
    assert_eq!(
        served.api.store.snapshot().revision,
        gr_control_state::Revision(0)
    );
}

/// The description as the repository publishes it, for clients that aren't built from this
/// code. Running the tests with `GR_UPDATE_OPENAPI=1` writes it anew.
#[test]
fn the_published_description_is_the_one_served() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../api/control.openapi.json");
    let description = super::openapi(env!("CARGO_PKG_VERSION"));
    let mut text = serde_json::to_string_pretty(&description).unwrap();
    text.push('\n');
    if matches!(envfury::maybe::<String>("GR_UPDATE_OPENAPI"), Ok(Some(_))) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let published = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        published == text,
        "{} is not what the code describes; run the tests with GR_UPDATE_OPENAPI=1 to write it \
         anew, and look at what changed",
        path.display()
    );
}
