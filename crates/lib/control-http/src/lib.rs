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

    /// What changes the settings.
    pub settings: std::sync::Arc<dyn Settings>,

    /// The unknown keys kept.
    pub unknown_keys: std::sync::Arc<gr_control_unknown_keys::UnknownKeys>,

    /// The prompts that wait for an answer.
    pub prompts: gr_control_prompts::Prompts,

    /// The reflector's metrics.
    pub metrics: MetricsPage,
}

/// The reflector's metrics, as a page to serve.
#[derive(Clone)]
pub struct MetricsPage {
    /// The `Content-Type` of what `render` returns.
    pub content_type: &'static str,

    /// Renders the metrics as they are now.
    pub render: std::sync::Arc<dyn Fn() -> String + Send + Sync>,
}

impl std::fmt::Debug for MetricsPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsPage")
            .field("content_type", &self.content_type)
            .finish_non_exhaustive()
    }
}

/// `GET` [`gr_control_http_types::METRICS_PATH`]: the metrics as they are now.
async fn metrics(axum::extract::State(api): axum::extract::State<Api>) -> axum::response::Response {
    let headers = [(axum::http::header::CONTENT_TYPE, api.metrics.content_type)];
    axum::response::IntoResponse::into_response((headers, (api.metrics.render)()))
}

/// Changes the reflector's settings, a layer at a time. A change that is made is in the state
/// by the time its future is done, at the revision the future gives.
pub trait Settings: std::fmt::Debug + Send + Sync {
    /// Adds `key`, a public key in OpenSSH form, to `identity` in `layer`, making the identity
    /// if the layer doesn't have it.
    fn add_identity_key<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
        key: &'a str,
    ) -> SettingsFuture<'a>;

    /// Takes `identity`, with every key the layer has for it, out of `layer`.
    fn remove_identity<'a>(&'a self, layer: &'a str, identity: &'a str) -> SettingsFuture<'a>;

    /// Adds `rule` to `layer`, ahead of the rules the layer has.
    fn add_repository<'a>(
        &'a self,
        layer: &'a str,
        rule: gr_control_state::RepositoryRule,
    ) -> SettingsFuture<'a>;

    /// Empties `layer`.
    fn clear_layer<'a>(&'a self, layer: &'a str) -> SettingsFuture<'a>;

    /// Puts the settings back to what the configuration files say: empties the layers that
    /// aren't files, and reads the files anew.
    fn reset(&self) -> SettingsFuture<'_>;
}

/// A change to the settings on its way: the revision that has it, or why it wasn't made.
pub type SettingsFuture<'a> =
    futures::future::BoxFuture<'a, Result<gr_control_state::Revision, SettingsError>>;

/// Why a change to the settings wasn't made. The settings are as they were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    /// There is no layer of that name.
    NoSuchLayer(String),

    /// The layer doesn't take that kind of change; the text says which and why.
    NotSupportedInLayer(String),

    /// The layer doesn't have what was to be removed; the text names it.
    NotInLayer(String),

    /// With the change the settings wouldn't be valid; the text says why.
    Invalid(String),

    /// The change failed for a reason that isn't the request's; the text says how.
    Failed(String),
}

/// The answer to a change to the settings.
async fn settings_answer(change: SettingsFuture<'_>) -> axum::response::Response {
    let (status, code, message) = match change.await {
        Ok(revision) => {
            let applied = gr_control_http_types::Applied { revision };
            return axum::response::IntoResponse::into_response(axum::Json(applied));
        }
        Err(SettingsError::NoSuchLayer(layer)) => (
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NoSuchLayer,
            format!("the settings have no layer {layer}"),
        ),
        Err(SettingsError::NotSupportedInLayer(message)) => (
            axum::http::StatusCode::CONFLICT,
            gr_control_http_types::ErrorCode::NotSupportedInLayer,
            message,
        ),
        Err(SettingsError::NotInLayer(message)) => (
            axum::http::StatusCode::NOT_FOUND,
            gr_control_http_types::ErrorCode::NotInLayer,
            message,
        ),
        Err(SettingsError::Invalid(message)) => (
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            gr_control_http_types::ErrorCode::InvalidSettings,
            message,
        ),
        Err(SettingsError::Failed(message)) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            gr_control_http_types::ErrorCode::Failed,
            message,
        ),
    };
    error(status, code, message)
}

/// The answer to a body that isn't what the path takes.
fn invalid_body(rejection: &axum::extract::rejection::JsonRejection) -> axum::response::Response {
    error(
        axum::http::StatusCode::BAD_REQUEST,
        gr_control_http_types::ErrorCode::InvalidBody,
        rejection.body_text(),
    )
}

/// What a layer's path names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct LayerPath {
    /// The layer's name, as the state's settings have it.
    layer: String,
}

/// What the path of an identity in a layer names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct LayerIdentityPath {
    /// The layer's name, as the state's settings have it.
    layer: String,

    /// The identity's name.
    identity: String,
}

/// `POST` [`gr_control_http_types::LAYER_IDENTITY_KEYS_PATH`]: adds a key to an identity.
async fn add_identity_key(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerIdentityPath>,
    body: Result<
        axum::Json<gr_control_http_types::AddKey>,
        axum::extract::rejection::JsonRejection,
    >,
) -> axum::response::Response {
    match body {
        Ok(axum::Json(body)) => {
            let change = api
                .settings
                .add_identity_key(&path.layer, &path.identity, &body.key);
            settings_answer(change).await
        }
        Err(rejection) => invalid_body(&rejection),
    }
}

/// `DELETE` [`gr_control_http_types::LAYER_IDENTITY_PATH`]: takes an identity out of a layer.
async fn remove_identity(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerIdentityPath>,
) -> axum::response::Response {
    settings_answer(api.settings.remove_identity(&path.layer, &path.identity)).await
}

/// `POST` [`gr_control_http_types::LAYER_REPOSITORIES_PATH`]: adds an access rule to a layer.
async fn add_repository(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerPath>,
    body: Result<
        axum::Json<gr_control_state::RepositoryRule>,
        axum::extract::rejection::JsonRejection,
    >,
) -> axum::response::Response {
    match body {
        Ok(axum::Json(rule)) => {
            settings_answer(api.settings.add_repository(&path.layer, rule)).await
        }
        Err(rejection) => invalid_body(&rejection),
    }
}

/// `DELETE` [`gr_control_http_types::LAYER_PATH`]: empties a layer.
async fn clear_layer(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerPath>,
) -> axum::response::Response {
    settings_answer(api.settings.clear_layer(&path.layer)).await
}

/// `POST` [`gr_control_http_types::RESET_PATH`]: puts the settings back to the files'.
async fn reset(axum::extract::State(api): axum::extract::State<Api>) -> axum::response::Response {
    settings_answer(api.settings.reset()).await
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
                         skipped, asks again and starts from the new snapshot.",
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
                    .summary("Terminate a transfer")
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
                    .summary("Answer a prompt")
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
            gr_control_http_types::UNKNOWN_KEY_PATH,
            aide::axum::routing::delete_with(forget_unknown_key, |operation| {
                operation
                    .id("forgetUnknownKey")
                    .summary("Stop keeping an unknown key")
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
            gr_control_http_types::LAYER_IDENTITY_KEYS_PATH,
            aide::axum::routing::post_with(add_identity_key, |operation| {
                settings_responses(
                    operation
                        .id("addIdentityKey")
                        .summary("Add a key to an identity in a layer")
                        .description(
                            "Adds a public key to an identity in a layer of the settings, making \
                             the identity if the layer doesn't have it. In a layer that is a \
                             file, this writes the file.",
                        )
                        .input::<axum::Json<gr_control_http_types::AddKey>>(),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_IDENTITY_PATH,
            aide::axum::routing::delete_with(remove_identity, |operation| {
                settings_responses(
                    operation
                        .id("removeIdentity")
                        .summary("Take an identity out of a layer")
                        .description(
                            "Takes an identity, with every key the layer has for it, out of a \
                             layer. What other layers have for the identity stays.",
                        ),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_REPOSITORIES_PATH,
            aide::axum::routing::post_with(add_repository, |operation| {
                settings_responses(
                    operation
                        .id("addRepositoryRule")
                        .summary("Add an access rule to a layer")
                        .description(
                            "Adds an access rule to a layer, ahead of the rules the layer has. \
                             A layer's rules come before those of the layers below it.",
                        )
                        .input::<axum::Json<gr_control_state::RepositoryRule>>(),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_PATH,
            aide::axum::routing::delete_with(clear_layer, |operation| {
                settings_responses(
                    operation
                        .id("clearLayer")
                        .summary("Empty a layer")
                        .description("Takes everything out of a layer that isn't a file."),
                )
            }),
        )
        .api_route(
            gr_control_http_types::RESET_PATH,
            aide::axum::routing::post_with(reset, |operation| {
                settings_responses(
                    operation
                        .id("resetSettings")
                        .summary("Put the settings back to the configuration files\'")
                        .description(
                            "Empties the layers that aren't files and reads the files anew. \
                             Connections and transfers in progress go on.",
                        ),
                )
            }),
        )
}

/// Adds the answers every change to the settings can have to `operation`.
fn settings_responses(
    operation: aide::transform::TransformOperation<'_>,
) -> aide::transform::TransformOperation<'_> {
    operation
        .response_with::<200, axum::Json<gr_control_http_types::Applied>, _>(|response| {
            response.description("The change is made, and in the state at this revision.")
        })
        .response_with::<400, axum::Json<gr_control_http_types::ErrorResponse>, _>(|response| {
            response.description("The body isn't what the path takes.")
        })
        .response_with::<404, axum::Json<gr_control_http_types::ErrorResponse>, _>(|response| {
            response.description("No such layer, or the layer doesn't have what was to go.")
        })
        .response_with::<409, axum::Json<gr_control_http_types::ErrorResponse>, _>(|response| {
            response.description("The layer doesn't take this kind of change.")
        })
        .response_with::<422, axum::Json<gr_control_http_types::ErrorResponse>, _>(|response| {
            response.description(
                "With the change the settings wouldn't be valid. They stay as they were.",
            )
        })
        .response_with::<500, axum::Json<gr_control_http_types::ErrorResponse>, _>(|response| {
            response.description("The change couldn't be made.")
        })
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

/// A Unix socket that takes the connections of one user only.
#[cfg(unix)]
#[derive(Debug)]
pub struct SameUserListener {
    /// The socket.
    listener: tokio::net::UnixListener,

    /// The user whose connections are taken.
    uid: u32,
}

#[cfg(unix)]
impl SameUserListener {
    /// `listener`, for the connections of the user `uid` only.
    pub fn new(listener: tokio::net::UnixListener, uid: u32) -> Self {
        Self { listener, uid }
    }
}

#[cfg(unix)]
impl axum::serve::Listener for SameUserListener {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!("accepting a control connection: {error}");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };
            match stream.peer_cred() {
                Ok(peer) if peer.uid() == self.uid => return (stream, addr),
                Ok(peer) => tracing::warn!(
                    "turned away a control connection from user {}, who isn't the reflector's",
                    peer.uid()
                ),
                Err(error) => {
                    tracing::warn!("turned away a control connection of an unknown user: {error}");
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

/// Serves the API on `listener`, to the user `uid` only, until the future is dropped.
#[cfg(unix)]
pub async fn serve_unix(listener: tokio::net::UnixListener, uid: u32, api: Api, version: &str) {
    let served = axum::serve(SameUserListener::new(listener, uid), router(api, version)).await;
    if let Err(error) = served {
        tracing::error!("the control API stopped: {error}");
    }
}
