//! The reflector's control API over HTTP: the state, the stream that keeps a client's copy of
//! it in step, and what a client may ask the reflector to do. It is served on a local socket,
//! to the reflector's own user.
//!
//! [`openapi`] describes the API as it is served, and [`OPENAPI_PATH`] serves that description.

#[cfg(test)]
mod tests;

/// The path of the whole state, once.
pub const STATE_PATH: &str = "/state";

/// The path of the state followed by every change to it, a JSON value to a line.
pub const STATE_STREAM_PATH: &str = "/state/stream";

/// The path of one transfer: the transfers' path, then the transfer's name.
pub const TRANSFER_PATH: &str = "/transfers/{id}";

/// The path of the API's description.
pub const OPENAPI_PATH: &str = "/openapi.json";

/// The `Content-Type` of the state's stream.
pub const STREAM_CONTENT_TYPE: &str = "application/x-ndjson";

/// What the API reads and acts on.
#[derive(Debug, Clone)]
pub struct Api {
    /// The reflector's state.
    pub store: std::sync::Arc<gr_control_store::Store>,

    /// The transfers in progress.
    pub transfers: gr_control_transfers::Transfers,
}

/// The body of a response that isn't a success.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct ErrorResponse {
    /// What went wrong.
    pub error: Error,
}

/// What went wrong with a request.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Error {
    /// Which kind of error it is, for a program.
    pub code: ErrorCode,

    /// What went wrong, for a person.
    pub message: String,
}

/// The kinds of errors the API answers with.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Nothing is served at the path.
    NotFound,

    /// The path doesn't take the method.
    MethodNotAllowed,

    /// No transfer of that name is in progress.
    NoSuchTransfer,
}

/// A response that isn't a success: `status`, with an [`ErrorResponse`] of `code` and `message`.
fn error(
    status: axum::http::StatusCode,
    code: ErrorCode,
    message: String,
) -> axum::response::Response {
    let body = ErrorResponse {
        error: Error { code, message },
    };
    axum::response::IntoResponse::into_response((status, axum::Json(body)))
}

/// `GET` [`STATE_PATH`]: the state as it is now.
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

/// `GET` [`STATE_STREAM_PATH`]: the state as it is now, then every change, until the client
/// leaves or falls too far behind.
async fn state_stream(
    axum::extract::State(api): axum::extract::State<Api>,
) -> axum::response::Response {
    let gr_control_store::Following { snapshot, changes } = api.store.follow();
    let first = line(&gr_control_state::Message::Snapshot(snapshot));
    let rest = futures::stream::unfold(changes, |mut changes| async move {
        let revised = changes.recv().await?;
        let message = gr_control_state::Message::Change((*revised).clone());
        Some((line(&message), changes))
    });
    let lines = futures::StreamExt::map(
        futures::StreamExt::chain(futures::stream::once(std::future::ready(first)), rest),
        Ok::<_, std::convert::Infallible>,
    );
    let headers = [(axum::http::header::CONTENT_TYPE, STREAM_CONTENT_TYPE)];
    axum::response::IntoResponse::into_response((headers, axum::body::Body::from_stream(lines)))
}

/// `DELETE` [`TRANSFER_PATH`]: cuts the transfer off.
async fn terminate_transfer(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(id): axum::extract::Path<String>,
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
            ErrorCode::NoSuchTransfer,
            format!("there is no transfer {id} in progress"),
        ),
    }
}

/// The answer to a path nothing is served at.
async fn not_found(uri: axum::http::Uri) -> axum::response::Response {
    error(
        axum::http::StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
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
        ErrorCode::MethodNotAllowed,
        format!("{} doesn't take {method}", uri.path()),
    )
}

/// The API's routes, each with its description, before they have what they act on.
fn routes() -> aide::axum::ApiRouter<Api> {
    aide::axum::ApiRouter::new()
        .api_route(
            STATE_PATH,
            aide::axum::routing::get_with(state, |operation| {
                operation.id("getState").summary("The state").description(
                    "The reflector's whole state as it is now, as the snapshot message the \
                         stream starts with.",
                )
            }),
        )
        .api_route(
            STATE_STREAM_PATH,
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
            TRANSFER_PATH,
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
                    .response_with::<404, axum::Json<ErrorResponse>, _>(|response| {
                        response.description("No transfer of that name is in progress.")
                    })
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
            OPENAPI_PATH,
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
