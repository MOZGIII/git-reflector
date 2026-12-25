//! The reflector's control API over HTTP: the state, the stream that keeps a client's copy of
//! it in step, and what a client may ask the reflector to do. It is served on a local socket,
//! to the reflector's own user.
//!
//! [`openapi`] describes the API as it is served, and [`gr_control_http_types::OPENAPI_PATH`] serves that description.

#[cfg(test)]
mod tests;

/// What the API reads and acts on.
#[derive(Debug, Clone)]
pub struct Api {
    /// The reflector's state.
    pub store: std::sync::Arc<gr_control_store::Store>,

    /// The transfers in progress.
    pub transfers: gr_control_transfers::Transfers,

    /// The unknown keys kept.
    pub unknown_keys: std::sync::Arc<gr_control_unknown_keys::UnknownKeys>,

    /// The access refusals kept.
    pub access_refusals: std::sync::Arc<gr_control_access_refusals::AccessRefusals>,

    /// The prompts that wait for an answer.
    pub prompts: gr_control_prompts::Prompts,

    /// The reflector's metrics.
    pub metrics: Metrics,
}

/// The reflector's metrics, as the API serves them: a page, whatever its format.
#[derive(Clone)]
pub struct Metrics {
    /// The `Content-Type` of what `render` returns.
    pub content_type: &'static str,

    /// Renders the metrics as they are now.
    pub render: std::sync::Arc<dyn Fn() -> String + Send + Sync>,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Metrics")
            .field("content_type", &self.content_type)
            .finish_non_exhaustive()
    }
}

/// `GET` [`gr_control_http_types::METRICS_PATH`]: the metrics as they are now.
async fn metrics(axum::extract::State(api): axum::extract::State<Api>) -> axum::response::Response {
    let headers = [(axum::http::header::CONTENT_TYPE, api.metrics.content_type)];
    axum::response::IntoResponse::into_response((headers, (api.metrics.render)()))
}

/// The answer to a body that isn't what the path takes.
fn invalid_body(rejection: &axum::extract::rejection::JsonRejection) -> axum::response::Response {
    error(
        axum::http::StatusCode::BAD_REQUEST,
        gr_control_http_types::ErrorCode::InvalidBody,
        rejection.body_text(),
    )
}

/// A response that isn't a success: `status`, with an [`gr_control_http_types::ErrorResponse`] of `code` and `message`.
fn error(
    status: axum::http::StatusCode,
    code: gr_control_http_types::ErrorCode,
    message: String,
) -> axum::response::Response {
    let body = gr_control_http_types::ErrorResponse {
        error: gr_control_http_types::Error { code, message },
    };
    axum::response::IntoResponse::into_response((status, axum::Json(body)))
}

/// `GET` [`gr_control_http_types::STATE_PATH`]: the state as it is now.
async fn state(
    axum::extract::State(api): axum::extract::State<Api>,
) -> axum::Json<gr_control_state::Message> {
    axum::Json(gr_control_state::Message::Snapshot(api.store.snapshot()))
}

/// `message` as a line of the stream.
fn line(message: &gr_control_state::Message) -> String {
    // The messages are plain data with string keys, which always make JSON.
    let mut line = serde_json::to_string(message).unwrap_or_default();
    line.push('\n');
    line
}

/// `GET` [`gr_control_http_types::STATE_STREAM_PATH`]: the state as it is now, then every change, until the client
/// leaves or falls too far behind.
async fn state_stream(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Query(query): axum::extract::Query<gr_control_http_types::StreamQuery>,
) -> axum::response::Response {
    // A client that answers prompts counts as one for as long as its stream is open.
    let answerer = query.prompts.then(|| api.prompts.answerer());
    let gr_control_store::Following { snapshot, changes } = api.store.follow();
    let first = line(&gr_control_state::Message::Snapshot(snapshot));
    let rest = futures::stream::unfold((changes, answerer), |(mut changes, answerer)| async move {
        let revised = changes.recv().await?;
        let message = gr_control_state::Message::Change((*revised).clone());
        Some((line(&message), (changes, answerer)))
    });
    let lines = futures::StreamExt::map(
        futures::StreamExt::chain(futures::stream::once(std::future::ready(first)), rest),
        Ok::<_, std::convert::Infallible>,
    );
    let headers = [(
        axum::http::header::CONTENT_TYPE,
        gr_control_http_types::STREAM_CONTENT_TYPE,
    )];
    axum::response::IntoResponse::into_response((headers, axum::body::Body::from_stream(lines)))
}

/// What a transfer's path names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct TransferPath {
    /// The transfer's name, as the state has it.
    id: String,
}

/// `DELETE` [`gr_control_http_types::TRANSFER_PATH`]: cuts the transfer off.
async fn terminate_transfer(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(TransferPath { id }): axum::extract::Path<TransferPath>,
) -> axum::response::Response {
    // A name that isn't one the reflector gives is the name of no transfer.
    let terminated = id
        .parse::<gr_control_state::TransferId>()
        .ok()
        .and_then(|id| api.transfers.terminate(id).ok());
    match terminated {
        Some(()) => axum::response::IntoResponse::into_response(axum::http::StatusCode::ACCEPTED),
        None => error(
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NoSuchTransfer,
            format!("there is no transfer {id} in progress"),
        ),
    }
}

/// What a prompt's path names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct PromptPath {
    /// The prompt's name, as the state has it.
    id: String,
}

/// `POST` [`gr_control_http_types::PROMPT_PATH`]: answers the prompt.
async fn answer_prompt(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(PromptPath { id }): axum::extract::Path<PromptPath>,
    body: Result<
        axum::Json<gr_control_http_types::AnswerPrompt>,
        axum::extract::rejection::JsonRejection,
    >,
) -> axum::response::Response {
    let answer = match body {
        Ok(axum::Json(body)) => body.answer,
        Err(rejection) => return invalid_body(&rejection),
    };
    let allow = answer == gr_control_http_types::PromptAnswer::Allow;
    // A name that isn't one the reflector gives is the name of no prompt.
    let answered = id
        .parse::<gr_control_state::PromptId>()
        .ok()
        .and_then(|id| api.prompts.answer(id, allow).ok());
    match answered {
        Some(()) => axum::response::IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT),
        None => error(
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NoSuchPrompt,
            format!("there is no prompt {id} waiting"),
        ),
    }
}

/// `POST` [`gr_control_http_types::PROMPT_SEEN_PATH`]: takes the client's word that it has the
/// prompt.
async fn see_prompt(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(PromptPath { id }): axum::extract::Path<PromptPath>,
) -> axum::response::Response {
    // A name that isn't one the reflector gives is the name of no prompt.
    let seen = id
        .parse::<gr_control_state::PromptId>()
        .ok()
        .and_then(|id| api.prompts.seen(id).ok());
    match seen {
        Some(()) => axum::response::IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT),
        None => error(
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NoSuchPrompt,
            format!("there is no prompt {id} waiting"),
        ),
    }
}

/// What an unknown key's path names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct UnknownKeyPath {
    /// The key's name, as the state has it.
    id: String,
}

/// `DELETE` [`gr_control_http_types::UNKNOWN_KEY_PATH`]: stops keeping the key.
async fn forget_unknown_key(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(UnknownKeyPath { id }): axum::extract::Path<UnknownKeyPath>,
) -> axum::response::Response {
    // A name that isn't one the reflector gives is the name of no key.
    let forgotten = id
        .parse::<gr_control_state::UnknownKeyId>()
        .ok()
        .and_then(|id| api.unknown_keys.forget(id).ok());
    match forgotten {
        Some(()) => axum::response::IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT),
        None => error(
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NoSuchUnknownKey,
            format!("there is no unknown key {id}"),
        ),
    }
}

/// What an access refusal's path names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct AccessRefusalPath {
    /// The refusal's name, as the state has it.
    id: String,
}

/// `DELETE` [`gr_control_http_types::ACCESS_REFUSAL_PATH`]: stops keeping the refusal.
async fn forget_access_refusal(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(AccessRefusalPath { id }): axum::extract::Path<AccessRefusalPath>,
) -> axum::response::Response {
    // A name that isn't one the reflector gives is the name of no refusal.
    let forgotten = id
        .parse::<gr_control_state::AccessRefusalId>()
        .ok()
        .and_then(|id| api.access_refusals.forget(id).ok());
    match forgotten {
        Some(()) => axum::response::IntoResponse::into_response(axum::http::StatusCode::NO_CONTENT),
        None => error(
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NoSuchAccessRefusal,
            format!("there is no access refusal {id}"),
        ),
    }
}

/// The answer to a path nothing is served at.
async fn not_found(uri: axum::http::Uri) -> axum::response::Response {
    error(
        axum::http::StatusCode::NOT_FOUND,
        gr_control_http_types::ErrorCode::NotFound,
        format!("nothing is served at {}", uri.path()),
    )
}

/// The answer to a method a path doesn't take.
async fn method_not_allowed(
    method: axum::http::Method,
    uri: axum::http::Uri,
) -> axum::response::Response {
    error(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        gr_control_http_types::ErrorCode::MethodNotAllowed,
        format!("{} doesn't take {method}", uri.path()),
    )
}

/// The API's routes, each with its description, before they have what they act on.
fn routes() -> aide::axum::ApiRouter<Api> {
    aide::axum::ApiRouter::new()
        .api_route(
            gr_control_http_types::STATE_PATH,
            aide::axum::routing::get_with(state, |operation| {
                operation.id("getState").summary("The state").description(
                    "The reflector's whole state as it is now, as the snapshot message the \
                         stream starts with.",
                )
            }),
        )
        .api_route(
            gr_control_http_types::STATE_STREAM_PATH,
            aide::axum::routing::get_with(state_stream, |operation| {
                operation
                    .id("followState")
                    .summary("The state, then every change to it")
                    .description(
                        "A response that stays open, with one JSON message to a line: first a \
                         snapshot of the whole state at some revision, then every change, each \
                         with the revision it takes the state to, one more than the one before. \
                         Applying the changes to the snapshot in order gives the reflector's \
                         state. The response ends when the reflector stops, or when the client \
                         has fallen too far behind; a client that sees it end, or sees a revision \
                         skipped, asks again and starts from the new snapshot. A client that \
                         answers prompts says so with `prompts=true`: for as long as a stream \
                         that says so is open, requests that are to be confirmed become prompts \
                         and wait for an answer; with none open, they are refused at once. Such \
                         a client says of each prompt that it has it, with `seePrompt`.",
                    )
                    .response_with::<200, (), _>(|response| {
                        response.description(
                            "`application/x-ndjson`: lines of the `Message` schema, a snapshot \
                             and then changes.",
                        )
                    })
            }),
        )
        .api_route(
            gr_control_http_types::TRANSFER_PATH,
            aide::axum::routing::delete_with(terminate_transfer, |operation| {
                operation
                    .id("terminateTransfer")
                    .summary("Terminates a transfer")
                    .description(
                        "Cuts a transfer in progress off. The answer doesn't wait for the \
                         transfer to end: the state loses it, with a `transfer_ended` change \
                         whose ending is `terminated`, once the reflector has ended it.",
                    )
                    .response_with::<202, (), _>(|response| {
                        response.description("The transfer is being cut off.")
                    })
                    .response_with::<404, axum::Json<gr_control_http_types::ErrorResponse>, _>(
                        |response| response.description("No transfer of that name is in progress."),
                    )
            }),
        )
        .api_route(
            gr_control_http_types::METRICS_PATH,
            aide::axum::routing::get_with(metrics, |operation| {
                operation
                    .id("getMetrics")
                    .summary("The metrics")
                    .description(
                        "What the reflector counted since it started: connections, logins, \
                         requests, upstream connects and failures, relayed bytes and reloads, \
                         in the Prometheus text format. The same page the `metrics_listen` \
                         listener serves, whether or not that listener runs.",
                    )
                    .response_with::<200, String, _>(|response| {
                        response.description("`text/plain; version=0.0.4`: the metrics.")
                    })
            }),
        )
        .api_route(
            gr_control_http_types::PROMPT_PATH,
            aide::axum::routing::post_with(answer_prompt, |operation| {
                operation
                    .id("answerPrompt")
                    .summary("Answers a prompt")
                    .description(
                        "Says whether a request that waits to be confirmed may go ahead. The \
                         first answer to a prompt is its answer; the state loses the prompt, \
                         with a `prompt_closed` change that has what became of it.",
                    )
                    .response_with::<204, (), _>(|response| {
                        response.description("The prompt has its answer.")
                    })
                    .response_with::<400, axum::Json<gr_control_http_types::ErrorResponse>, _>(
                        |response| response.description("The body isn't an answer."),
                    )
                    .response_with::<404, axum::Json<gr_control_http_types::ErrorResponse>, _>(
                        |response| {
                            response.description(
                                "No prompt of that name waits: it was answered, or it timed out.",
                            )
                        },
                    )
            }),
        )
        .api_route(
            gr_control_http_types::PROMPT_SEEN_PATH,
            aide::axum::routing::post_with(see_prompt, |operation| {
                operation
                    .id("seePrompt")
                    .summary("Says a prompt was seen")
                    .description(
                        "Says that this client has the prompt and can answer it. A client that \
                         answers prompts says so of each one as it gets it, in the snapshot or \
                         in a `prompt_opened` change. A prompt that no client says this of \
                         within five seconds is closed with the outcome `unseen`, and its \
                         request is refused as when no client answers prompts: an open stream \
                         alone doesn't show that its client still takes in what it is sent. \
                         Saying it again changes nothing.",
                    )
                    .response_with::<204, (), _>(|response| {
                        response.description("The prompt is seen.")
                    })
                    .response_with::<404, axum::Json<gr_control_http_types::ErrorResponse>, _>(
                        |response| {
                            response.description(
                                "No prompt of that name waits: it was answered, or it timed out.",
                            )
                        },
                    )
            }),
        )
        .api_route(
            gr_control_http_types::UNKNOWN_KEY_PATH,
            aide::axum::routing::delete_with(forget_unknown_key, |operation| {
                operation
                    .id("forgetUnknownKey")
                    .summary("Stops keeping an unknown key")
                    .description(
                        "Takes a key that belongs to no identity out of the state: someone \
                         looked at it and doesn't want it. Offered again, it is kept again. A \
                         key that is added to an identity leaves the state by itself.",
                    )
                    .response_with::<204, (), _>(|response| {
                        response.description("The key is no longer kept.")
                    })
                    .response_with::<404, axum::Json<gr_control_http_types::ErrorResponse>, _>(
                        |response| response.description("No unknown key of that name is kept."),
                    )
            }),
        )
        .api_route(
            gr_control_http_types::ACCESS_REFUSAL_PATH,
            aide::axum::routing::delete_with(forget_access_refusal, |operation| {
                operation
                    .id("forgetAccessRefusal")
                    .summary("Stops keeping an access refusal")
                    .description(
                        "Takes a request the access rules refused out of the state: someone \
                         looked at it and doesn't want it allowed. Refused again, it is kept \
                         again. A refusal of what the rules come to allow leaves the state by \
                         itself.",
                    )
                    .response_with::<204, (), _>(|response| {
                        response.description("The refusal is no longer kept.")
                    })
                    .response_with::<404, axum::Json<gr_control_http_types::ErrorResponse>, _>(
                        |response| response.description("No access refusal of that name is kept."),
                    )
            }),
        )
}

/// The API's description, as OpenAPI, for a reflector of `version`.
pub fn openapi(version: &str) -> aide::openapi::OpenApi {
    let mut openapi = aide::openapi::OpenApi {
        info: aide::openapi::Info {
            title: "git-reflector control API".to_owned(),
            description: Some(
                "Shows what a running git-reflector does and acts on it. Served over HTTP on a \
                 local socket, to the reflector's own user."
                    .to_owned(),
            ),
            version: version.to_owned(),
            ..aide::openapi::Info::default()
        },
        // The socket has no address of its own; any host name does over it.
        servers: vec![aide::openapi::Server {
            url: "http://localhost".to_owned(),
            description: Some("Over the reflector's control socket.".to_owned()),
            ..aide::openapi::Server::default()
        }],
        // Nothing in a request says who asks: the socket lets only the reflector's user in.
        security: vec![aide::openapi::SecurityRequirement::default()],
        ..aide::openapi::OpenApi::default()
    };
    // The routes are made only to be described; the ones that serve are made in `router`.
    let _ = routes().finish_api(&mut openapi);
    // The stream's lines are no response body the description could name, so their schema is
    // put among the others by hand.
    let mut generator = schemars::generate::SchemaSettings::openapi3().into_generator();
    let message = generator.root_schema_for::<gr_control_state::Message>();
    if let Ok(serde_json::Value::Object(mut message)) = serde_json::to_value(message) {
        let definitions = message
            .remove("$defs")
            .or_else(|| message.remove("definitions"));
        let components = openapi.components.get_or_insert_default();
        let mut add = |name: String, schema: serde_json::Value| {
            if let Ok(json_schema) = schemars::Schema::try_from(schema) {
                components
                    .schemas
                    .entry(name)
                    .or_insert(aide::openapi::SchemaObject {
                        json_schema,
                        external_docs: None,
                        example: None,
                    });
            }
        };
        if let Some(serde_json::Value::Object(definitions)) = definitions {
            for (name, schema) in definitions {
                add(name, schema);
            }
        }
        message.remove("$schema");
        add("Message".to_owned(), serde_json::Value::Object(message));
    }
    openapi
}

/// The API as a service, for a reflector of `version`.
pub fn router(api: Api, version: &str) -> axum::Router {
    // The description is plain data, which always makes JSON.
    let description = serde_json::to_value(openapi(version)).unwrap_or_default();
    let mut unused = aide::openapi::OpenApi::default();
    routes()
        .finish_api(&mut unused)
        .route(
            gr_control_http_types::OPENAPI_PATH,
            axum::routing::get(move || std::future::ready(axum::Json(description.clone()))),
        )
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(api)
}

/// How long a client gets to send a request's head. Without a limit, a client that connects
/// and sends nothing would hold its connection for good.
const HEAD_TIMEOUT: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(10).unwrap();

/// Serves the API on `listener`, until the future is dropped; its connections end with it.
pub async fn serve(mut listener: gr_control_socket::Listener, api: Api, version: &str) {
    let router = router(api, version);
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let stream = tokio::select! {
            stream = listener.accept() => stream,
            // Collects the connections that ended, so the set doesn't grow with them.
            Some(_) = connections.join_next() => continue,
        };
        let service = hyper_util::service::TowerToHyperService::new(router.clone());
        connections.spawn(async move {
            let served = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEAD_TIMEOUT.get())
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
            if let Err(error) = served {
                tracing::debug!("serving a control connection: {error}");
            }
        });
    }
}
