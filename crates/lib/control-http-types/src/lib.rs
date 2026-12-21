//! What the control API's HTTP form has beyond the state it carries: its paths, its content
//! types, and the body of an answer that isn't a success. A server and a client both go by
//! these.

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
