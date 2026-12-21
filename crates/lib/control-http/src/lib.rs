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
    pub metrics: gr_metrics_http::Page,
}

/// `GET` [`gr_control_http_types::METRICS_PATH`]: the metrics as they are now.
async fn metrics(axum::extract::State(api): axum::extract::State<Api>) -> axum::response::Response {
    let headers = [(axum::http::header::CONTENT_TYPE, api.metrics.content_type)];
    axum::response::IntoResponse::into_response((headers, (api.metrics.render)()))
}

/// Changes the reflector's settings, a layer at a time. A change that is made is in the state
/// by the time its future is done, at the revision the future gives; one that isn't made
/// leaves the settings as they were.
pub trait Settings: std::fmt::Debug + Send + Sync {
    /// Adds `key`, a public key in OpenSSH form, to `identity` in `layer`, making the identity
    /// if the layer doesn't have it.
    fn add_identity_key<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
        key: &'a str,
    ) -> SettingsFuture<'a, ChangeLayerError>;

    /// Takes `identity`, with every key the layer has for it, out of `layer`.
    fn remove_identity<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
    ) -> SettingsFuture<'a, RemoveIdentityError>;

    /// Adds `rule` to `layer`, ahead of the rules the layer has.
    fn add_repository<'a>(
        &'a self,
        layer: &'a str,
        rule: gr_control_state::RepositoryRule,
    ) -> SettingsFuture<'a, ChangeLayerError>;

    /// Takes the rule `layer` has under `id`, as the state names it, out of `layer`: the first
    /// such rule, if several of the layer's rules say the same.
    fn remove_repository<'a>(
        &'a self,
        layer: &'a str,
        id: &'a str,
    ) -> SettingsFuture<'a, RemoveRepositoryError>;

    /// Adds `rewrite` to `layer`, ahead of the rewrites the layer has.
    fn add_rewrite<'a>(
        &'a self,
        layer: &'a str,
        rewrite: gr_control_state::Rewrite,
    ) -> SettingsFuture<'a, ChangeLayerError>;

    /// Takes the rewrite the state shows under `id` out of `layer`.
    fn remove_rewrite<'a>(
        &'a self,
        layer: &'a str,
        id: &'a str,
    ) -> SettingsFuture<'a, RemoveRewriteError>;

    /// Makes `host` what `layer` knows about the upstream host `name`, in place of what it
    /// knew.
    fn set_host<'a>(
        &'a self,
        layer: &'a str,
        name: &'a str,
        host: gr_control_state::Host,
    ) -> SettingsFuture<'a, ChangeLayerError>;

    /// Makes `credentials` the list of upstream credentials `layer` has under `name`, in
    /// place of the one it had.
    fn set_upstream_credentials<'a>(
        &'a self,
        layer: &'a str,
        name: &'a str,
        credentials: Vec<gr_control_state::Credential>,
    ) -> SettingsFuture<'a, ChangeLayerError>;

    /// Empties `layer`.
    fn clear_layer<'a>(&'a self, layer: &'a str) -> SettingsFuture<'a, ChangeLayerError>;

    /// Puts the settings back to what the configuration files say: empties the layers that
    /// aren't files, and reads the files anew.
    fn reset(&self) -> SettingsFuture<'_, ApplyError>;
}

/// A change to the settings on its way: the revision that has it, or why it wasn't made.
pub type SettingsFuture<'a, Error> =
    futures::future::BoxFuture<'a, Result<gr_control_state::Revision, Error>>;

/// Why settings that were to go in use didn't.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// They aren't valid.
    #[error("{0}")]
    Invalid(String),

    /// Putting them in use failed, for a reason that isn't theirs.
    #[error("{0}")]
    Failed(String),

    /// They were to be written to a configuration file the API may not write.
    #[error("the configuration file is managed outside the control API, which may not change it")]
    FileNotEditable,
}

/// Why a layer wasn't changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeLayerError {
    /// There is no layer of that name.
    #[error("the settings have no layer {0}")]
    NoSuchLayer(String),

    /// The layer doesn't take that kind of change.
    #[error(
        "the {layer} layer is the configuration file, and {what} through the API isn't there yet; edit the file"
    )]
    NotSupportedInLayer {
        /// The layer.
        layer: String,

        /// The kind of change, as a phrase.
        what: &'static str,
    },

    /// With the change, the settings didn't go in use.
    #[error(transparent)]
    Apply(#[from] ApplyError),
}

/// Why an identity wasn't taken out of a layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoveIdentityError {
    /// The layer has no such identity.
    #[error("the {layer} layer has no identity {identity}")]
    NotInLayer {
        /// The layer.
        layer: String,

        /// The identity.
        identity: String,
    },

    /// The layer wasn't changed for a reason any change can have.
    #[error(transparent)]
    Change(#[from] ChangeLayerError),
}

/// Why an access rule wasn't taken out of a layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoveRepositoryError {
    /// The layer has no such rule.
    #[error("the {layer} layer has no access rule {id}")]
    NotInLayer {
        /// The layer.
        layer: String,

        /// The rule asked for.
        id: String,
    },

    /// The layer wasn't changed for a reason any change can have.
    #[error(transparent)]
    Change(#[from] ChangeLayerError),
}

/// Why a rewrite wasn't taken out of a layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoveRewriteError {
    /// The layer has no such rewrite.
    #[error("the {layer} layer has no rewrite {id}")]
    NotInLayer {
        /// The layer.
        layer: String,

        /// The rewrite asked for.
        id: String,
    },

    /// The layer wasn't changed for a reason any change can have.
    #[error(transparent)]
    Change(#[from] ChangeLayerError),
}

/// Why a request wasn't done, as an answer says it.
trait Refusal: std::fmt::Display {
    /// The answer's status, and its error code.
    fn status_and_code(&self) -> (axum::http::StatusCode, gr_control_http_types::ErrorCode);
}

impl Refusal for ApplyError {
    fn status_and_code(&self) -> (axum::http::StatusCode, gr_control_http_types::ErrorCode) {
        match self {
            Self::Invalid(_) => (
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                gr_control_http_types::ErrorCode::InvalidSettings,
            ),
            Self::Failed(_) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                gr_control_http_types::ErrorCode::Failed,
            ),
            Self::FileNotEditable => (
                axum::http::StatusCode::FORBIDDEN,
                gr_control_http_types::ErrorCode::LayerNotEditable,
            ),
        }
    }
}

impl Refusal for ChangeLayerError {
    fn status_and_code(&self) -> (axum::http::StatusCode, gr_control_http_types::ErrorCode) {
        match self {
            Self::NoSuchLayer(_) => (
                axum::http::StatusCode::NOT_FOUND,
                gr_control_http_types::ErrorCode::NoSuchLayer,
            ),
            Self::NotSupportedInLayer { .. } => (
                axum::http::StatusCode::CONFLICT,
                gr_control_http_types::ErrorCode::NotSupportedInLayer,
            ),
            Self::Apply(error) => error.status_and_code(),
        }
    }
}

impl Refusal for RemoveIdentityError {
    fn status_and_code(&self) -> (axum::http::StatusCode, gr_control_http_types::ErrorCode) {
        match self {
            Self::NotInLayer { .. } => (
                axum::http::StatusCode::NOT_FOUND,
                gr_control_http_types::ErrorCode::NotInLayer,
            ),
            Self::Change(error) => error.status_and_code(),
        }
    }
}

impl Refusal for RemoveRepositoryError {
    fn status_and_code(&self) -> (axum::http::StatusCode, gr_control_http_types::ErrorCode) {
        match self {
            Self::NotInLayer { .. } => (
                axum::http::StatusCode::NOT_FOUND,
                gr_control_http_types::ErrorCode::NotInLayer,
            ),
            Self::Change(error) => error.status_and_code(),
        }
    }
}

impl Refusal for RemoveRewriteError {
    fn status_and_code(&self) -> (axum::http::StatusCode, gr_control_http_types::ErrorCode) {
        match self {
            Self::NotInLayer { .. } => (
                axum::http::StatusCode::NOT_FOUND,
                gr_control_http_types::ErrorCode::NotInLayer,
            ),
            Self::Change(error) => error.status_and_code(),
        }
    }
}

/// The answer to a change to the settings.
async fn settings_answer<Error: Refusal>(
    change: SettingsFuture<'_, Error>,
) -> axum::response::Response {
    match change.await {
        Ok(revision) => {
            let applied = gr_control_http_types::Applied { revision };
            axum::response::IntoResponse::into_response(axum::Json(applied))
        }
        Err(refusal) => {
            let (status, code) = refusal.status_and_code();
            error(status, code, refusal.to_string())
        }
    }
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
        axum::Json<gr_control_http_types::AddRepositoryRule>,
        axum::extract::rejection::JsonRejection,
    >,
) -> axum::response::Response {
    match body {
        Ok(axum::Json(rule)) => {
            settings_answer(api.settings.add_repository(&path.layer, rule.into())).await
        }
        Err(rejection) => invalid_body(&rejection),
    }
}

/// What the path of one of a layer's access rules names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct LayerRepositoryPath {
    /// The layer's name, as the state's settings have it.
    layer: String,

    /// The rule's `id`, as the state has it.
    id: String,
}

/// `DELETE` [`gr_control_http_types::LAYER_REPOSITORY_PATH`]: takes a rule out of a layer.
async fn remove_repository(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerRepositoryPath>,
) -> axum::response::Response {
    settings_answer(api.settings.remove_repository(&path.layer, &path.id)).await
}

/// What the path of one of a layer's rewrites names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct LayerRewritePath {
    /// The layer's name, as the state's settings have it.
    layer: String,

    /// The rewrite's `id`, as the state has it.
    id: String,
}

/// `DELETE` [`gr_control_http_types::LAYER_REWRITE_PATH`]: takes a rewrite out of a layer.
async fn remove_rewrite(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerRewritePath>,
) -> axum::response::Response {
    settings_answer(api.settings.remove_rewrite(&path.layer, &path.id)).await
}

/// `POST` [`gr_control_http_types::LAYER_REWRITES_PATH`]: adds a rewrite to a layer.
async fn add_rewrite(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerPath>,
    body: Result<
        axum::Json<gr_control_http_types::AddRewrite>,
        axum::extract::rejection::JsonRejection,
    >,
) -> axum::response::Response {
    match body {
        Ok(axum::Json(body)) => {
            let rewrite = gr_control_state::Rewrite {
                path: body.path,
                url: body.url,
            };
            settings_answer(api.settings.add_rewrite(&path.layer, rewrite)).await
        }
        Err(rejection) => invalid_body(&rejection),
    }
}

/// What the path of a host in a layer names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct LayerHostPath {
    /// The layer's name, as the state's settings have it.
    layer: String,

    /// The host's name or address, as repository URLs spell it, with a port if the entry is
    /// for one port.
    host: String,
}

/// `PUT` [`gr_control_http_types::LAYER_HOST_PATH`]: sets what a layer knows about a host.
async fn set_host(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerHostPath>,
    body: Result<axum::Json<gr_control_state::Host>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    match body {
        Ok(axum::Json(host)) => {
            settings_answer(api.settings.set_host(&path.layer, &path.host, host)).await
        }
        Err(rejection) => invalid_body(&rejection),
    }
}

/// What the path of a list of upstream credentials in a layer names.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct LayerCredentialsPath {
    /// The layer's name, as the state's settings have it.
    layer: String,

    /// The list's name, which access rules name it by.
    name: String,
}

/// `PUT` [`gr_control_http_types::LAYER_UPSTREAM_CREDENTIALS_PATH`]: sets a layer's list of
/// upstream credentials of a name.
async fn set_upstream_credentials(
    axum::extract::State(api): axum::extract::State<Api>,
    axum::extract::Path(path): axum::extract::Path<LayerCredentialsPath>,
    body: Result<
        axum::Json<Vec<gr_control_state::Credential>>,
        axum::extract::rejection::JsonRejection,
    >,
) -> axum::response::Response {
    match body {
        Ok(axum::Json(credentials)) => {
            let change =
                api.settings
                    .set_upstream_credentials(&path.layer, &path.name, credentials);
            settings_answer(change).await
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

/// `GET` [`gr_control_http_types::STATS_PATH`]: the metrics as they are now, as data.
async fn stats(
    axum::extract::State(api): axum::extract::State<Api>,
) -> axum::Json<gr_control_http_types::Stats> {
    let page = (api.metrics.render)();
    axum::Json(gr_control_http_types::Stats::from_prometheus_text(&page))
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
            gr_control_http_types::STATS_PATH,
            aide::axum::routing::get_with(stats, |operation| {
                operation
                    .id("getStats")
                    .summary("The metrics, as data")
                    .description(
                        "Every sample of the metrics page, with its name, its labels and its \
                         number, for a client that would rather not read the Prometheus text \
                         format. The names and labels are the page's.",
                    )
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
            gr_control_http_types::LAYER_IDENTITY_KEYS_PATH,
            aide::axum::routing::post_with(add_identity_key, |operation| {
                settings_responses(
                    operation
                        .id("addIdentityKey")
                        .summary("Adds a key to an identity in a layer")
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
                        .summary("Takes an identity out of a layer")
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
                        .summary("Adds an access rule to a layer")
                        .description(
                            "Adds an access rule to a layer, ahead of the rules the layer has. \
                             A layer's rules come before those of the layers below it. In a \
                             layer that is a file, this writes the file.",
                        )
                        .input::<axum::Json<gr_control_http_types::AddRepositoryRule>>(),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_REPOSITORY_PATH,
            aide::axum::routing::delete_with(remove_repository, |operation| {
                settings_responses(
                    operation
                        .id("removeRepositoryRule")
                        .summary("Takes an access rule out of a layer")
                        .description(
                            "Takes one access rule out of a layer, by the `id` the state shows \
                             for it. The `id` is made of what the rule says, so it names the \
                             same rule whatever other rules came or went since the client \
                             read it. In a layer that is a file, this writes the file.",
                        ),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_REWRITES_PATH,
            aide::axum::routing::post_with(add_rewrite, |operation| {
                settings_responses(
                    operation
                        .id("addRewrite")
                        .summary("Adds a rewrite to a layer")
                        .description(
                            "Adds a rewrite from a request path to an upstream URL to a layer, \
                             ahead of the rewrites the layer has. A layer's rewrites come \
                             before those of the layers below it. In the `config` layer this \
                             writes the configuration file.",
                        )
                        .input::<axum::Json<gr_control_http_types::AddRewrite>>(),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_REWRITE_PATH,
            aide::axum::routing::delete_with(remove_rewrite, |operation| {
                settings_responses(
                    operation
                        .id("removeRewrite")
                        .summary("Takes a rewrite out of a layer")
                        .description(
                            "Takes one rewrite out of a layer, by the `id` the state shows for \
                             it. The `id` is made of what the rewrite says, so it names the \
                             same rewrite whatever others came or went since the client read \
                             it. In a layer that is a file, this writes the file, unless the \
                             file wouldn't be valid without the rewrite.",
                        ),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_HOST_PATH,
            aide::axum::routing::put_with(set_host, |operation| {
                settings_responses(
                    operation
                        .id("setHost")
                        .summary("Sets what a layer knows about an upstream host")
                        .description(
                            "Sets how the reflector treats an upstream host's repository paths, \
                             and the host keys it trusts for it, in a layer. The entry takes \
                             the place of the layer's own for the host, and of the entries of \
                             the layers below. In the `config` layer this writes the \
                             configuration file.",
                        )
                        .input::<axum::Json<gr_control_state::Host>>(),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_UPSTREAM_CREDENTIALS_PATH,
            aide::axum::routing::put_with(set_upstream_credentials, |operation| {
                settings_responses(
                    operation
                        .id("setUpstreamCredentials")
                        .summary("Sets a layer's list of upstream credentials of a name")
                        .description(
                            "Sets the credentials the reflector logs in to upstreams with under \
                             a name that access rules use, in a layer. A credential names a \
                             key the SSH agent holds or a key file on the reflector's host; no \
                             key is sent. The list takes the place of the layer's own of that \
                             name, and of the lists of the layers below. In the `config` layer \
                             this writes the configuration file.",
                        )
                        .input::<axum::Json<Vec<gr_control_state::Credential>>>(),
                )
            }),
        )
        .api_route(
            gr_control_http_types::LAYER_PATH,
            aide::axum::routing::delete_with(clear_layer, |operation| {
                settings_responses(
                    operation
                        .id("clearLayer")
                        .summary("Empties a layer")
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
                        .summary("Puts the settings back to the configuration files\'")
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
        .response_with::<403, axum::Json<gr_control_http_types::ErrorResponse>, _>(|response| {
            response.description("The layer is a file the control API may not change.")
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
