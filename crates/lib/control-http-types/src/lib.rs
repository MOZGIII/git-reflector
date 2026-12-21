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

/// The path of one unknown key: the unknown keys' path, then the key's name.
pub const UNKNOWN_KEY_PATH: &str = "/unknown-keys/{id}";

/// The name of the settings' layer that is the configuration file.
pub const CONFIG_LAYER: &str = "config";

/// The name of the settings' layer that requests to the control API fill.
pub const RUNTIME_LAYER: &str = "runtime";

/// The path of one layer of the settings: the layers' path, then the layer's name.
pub const LAYER_PATH: &str = "/layers/{layer}";

/// The path of the keys a layer has for an identity.
pub const LAYER_IDENTITY_KEYS_PATH: &str = "/layers/{layer}/identities/{identity}/keys";

/// The path of an identity in a layer.
pub const LAYER_IDENTITY_PATH: &str = "/layers/{layer}/identities/{identity}";

/// The path of a layer's access rules.
pub const LAYER_REPOSITORIES_PATH: &str = "/layers/{layer}/repositories";

/// The path that puts the settings back to what the configuration files say.
pub const RESET_PATH: &str = "/reset";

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

    /// The settings have no layer of that name.
    NoSuchLayer,

    /// The layer doesn't take that kind of change.
    NotSupportedInLayer,

    /// The layer doesn't have what was to be removed.
    NotInLayer,

    /// With the change, the settings would not be valid; they stay as they were.
    InvalidSettings,

    /// The change couldn't be made, for a reason that isn't the request's.
    Failed,
}

/// The body of a request that adds a key to an identity.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct AddKey {
    /// The public key, in OpenSSH form.
    pub key: String,
}

/// The answer to a change to the settings that was made.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Applied {
    /// The revision of the state that has the change. A client that follows the state has it
    /// once its copy is at this revision.
    pub revision: gr_control_state::Revision,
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
    /// requests that are to be confirmed wait for an answer; with none, they are refused at
    /// once.
    #[serde(default)]
    pub prompts: bool,
}

/// The body of a request that adds an access rule: what a
/// [`gr_control_state::RepositoryRule`] holds and nothing else, so that a limit that is
/// misspelt is refused and not left out.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct AddRepositoryRule {
    /// The identities the rule is for.
    pub identities: Vec<String>,

    /// A pattern over the URLs of the repositories the rule is for.
    pub url: String,

    /// What the rule allows.
    pub allow: gr_control_state::Permission,

    /// The name of the upstream credential list the reflector logs in with.
    pub upstream_credential: String,

    /// Globs over the refs a push may change; any ref if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_refs: Option<Vec<String>>,

    /// Whether a push may delete refs; it may not if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_delete: Option<bool>,

    /// Whether someone is asked before a request the rule allows goes ahead; nobody is if
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
}

impl From<AddRepositoryRule> for gr_control_state::RepositoryRule {
    fn from(body: AddRepositoryRule) -> Self {
        Self {
            identities: body.identities,
            url: body.url,
            allow: body.allow,
            upstream_credential: body.upstream_credential,
            push_refs: body.push_refs,
            allow_delete: body.allow_delete,
            confirm: body.confirm,
        }
    }
}

impl From<gr_control_state::RepositoryRule> for AddRepositoryRule {
    fn from(rule: gr_control_state::RepositoryRule) -> Self {
        Self {
            identities: rule.identities,
            url: rule.url,
            allow: rule.allow,
            upstream_credential: rule.upstream_credential,
            push_refs: rule.push_refs,
            allow_delete: rule.allow_delete,
            confirm: rule.confirm,
        }
    }
}
