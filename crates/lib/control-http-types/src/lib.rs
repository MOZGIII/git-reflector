//! What the control API's HTTP form has beyond the state it carries: its paths, its content
//! types, and the body of an answer that isn't a success. A server and a client both go by
//! these.

/// The path of the whole state, once.
pub const STATE_PATH: &str = "/state";

/// The path of the state followed by every change to it, a JSON value to a line.
pub const STATE_STREAM_PATH: &str = "/state/stream";

/// The path of one transfer: the transfers' path, then the transfer's name.
pub const TRANSFER_PATH: &str = "/transfers/{id}";

/// The path of the reflector's metrics, in the Prometheus text format.
pub const METRICS_PATH: &str = "/metrics";

/// The path of one prompt: the prompts' path, then the prompt's name.
pub const PROMPT_PATH: &str = "/prompts/{id}";

/// The path that says a prompt was seen: the prompt's path, then `seen`.
pub const PROMPT_SEEN_PATH: &str = "/prompts/{id}/seen";

/// The path of one unknown key: the unknown keys' path, then the key's name.
pub const UNKNOWN_KEY_PATH: &str = "/unknown-keys/{id}";

/// The path of the API's description.
pub const OPENAPI_PATH: &str = "/openapi.json";

/// The `Content-Type` of the state's stream.
pub const STREAM_CONTENT_TYPE: &str = "application/x-ndjson";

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

    /// No unknown key of that name is kept.
    NoSuchUnknownKey,

    /// No prompt of that name waits for an answer.
    NoSuchPrompt,

    /// The request's body isn't what the path takes.
    InvalidBody,
}

/// The body of a request that answers a prompt.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct AnswerPrompt {
    /// The answer.
    pub answer: PromptAnswer,
}

/// An answer to a prompt.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PromptAnswer {
    /// The request goes ahead.
    Allow,

    /// The request is refused.
    Deny,
}

/// The query of the state's stream.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
pub struct StreamQuery {
    /// Whether the client answers prompts. For as long as a stream that says so is open,
    /// requests that are to be confirmed become prompts; with none, they are refused at
    /// once. Such a client says of each prompt that it has it, at [`PROMPT_SEEN_PATH`]: a
    /// prompt no client says that of is closed within seconds.
    #[serde(default)]
    pub prompts: bool,
}
