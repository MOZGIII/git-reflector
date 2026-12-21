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

/// The path of the reflector's metrics as JSON.
pub const STATS_PATH: &str = "/stats";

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

/// The reflector's metrics as data: every sample of the page at [`METRICS_PATH`].
#[derive(
    Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Stats {
    /// The samples, in the page's order.
    pub samples: Vec<Sample>,
}

/// One number the reflector counted or measured.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct Sample {
    /// The metric's name, with the suffix of the sample: `_total` for a counter, `_bucket`,
    /// `_sum` or `_count` for a histogram's parts.
    pub name: String,

    /// The sample's labels.
    pub labels: std::collections::BTreeMap<String, String>,

    /// The number.
    pub value: f64,
}

impl Stats {
    /// The samples of `text`, a page in the Prometheus text format as the reflector renders
    /// it. A line that is no sample, or whose number JSON has no way to write, is left out.
    pub fn from_prometheus_text(text: &str) -> Self {
        Self {
            samples: text.lines().filter_map(sample).collect(),
        }
    }
}

/// The sample `line` is, if it is one.
fn sample(line: &str) -> Option<Sample> {
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let name_end = line.find(['{', ' '])?;
    let (name, rest) = line.split_at(name_end);
    let (labels, value) = match rest.strip_prefix('{') {
        Some(rest) => labels(rest)?,
        None => (std::collections::BTreeMap::new(), rest),
    };
    // A timestamp may follow the number; the reflector writes none.
    let value: f64 = value.split_whitespace().next()?.parse().ok()?;
    value.is_finite().then(|| Sample {
        name: name.to_owned(),
        labels,
        value,
    })
}

/// The labels at the start of `text`, which is a sample's line after the `{` that opens them,
/// and what follows the `}` that closes them.
fn labels(text: &str) -> Option<(std::collections::BTreeMap<String, String>, &str)> {
    let mut labels = std::collections::BTreeMap::new();
    let mut rest = text;
    loop {
        rest = rest.trim_start_matches(',');
        if let Some(after) = rest.strip_prefix('}') {
            return Some((labels, after));
        }
        let (key, after) = rest.split_once("=\"")?;
        let mut value = String::new();
        let mut chars = after.char_indices();
        let end = loop {
            match chars.next()? {
                (index, '"') => break index,
                (_, '\\') => match chars.next()?.1 {
                    'n' => value.push('\n'),
                    escaped => value.push(escaped),
                },
                (_, c) => value.push(c),
            }
        };
        labels.insert(key.to_owned(), value);
        rest = after.get(end + 1..)?;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_page_is_read_into_its_samples() {
        let text = "# HELP git_reflector_requests_total Requests.\n\
                    # TYPE git_reflector_requests_total counter\n\
                    git_reflector_requests_total{service=\"git-upload-pack\",decision=\"allow\",identity=\"alice\"} 3\n\
                    git_reflector_requests_total{service=\"none\",decision=\"deny\",identity=\"we\\\"ird\\\\na\\nme\"} 1\n\
                    git_reflector_connections_open 2\n\
                    git_reflector_request_duration_seconds_bucket{service=\"git-upload-pack\",le=\"+Inf\"} 3\n\
                    git_reflector_request_duration_seconds_sum{service=\"git-upload-pack\"} 0.25\n\
                    git_reflector_config_last_reload_timestamp_seconds 1800000000.0\n\
                    \n\
                    not a sample at all\n\
                    broken{label=\"never closed} 1\n\
                    infinite 1e999\n";
        let stats = super::Stats::from_prometheus_text(text);
        let named = |name: &str| -> Vec<&super::Sample> {
            stats
                .samples
                .iter()
                .filter(|sample| sample.name == name)
                .collect()
        };
        let requests = named("git_reflector_requests_total");
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].value, 3.0);
        assert_eq!(requests[0].labels["identity"], "alice");
        assert_eq!(requests[0].labels.len(), 3);
        // What a label's value escapes comes back as it was.
        assert_eq!(requests[1].labels["identity"], "we\"ird\\na\nme");
        let open = named("git_reflector_connections_open");
        assert!(open[0].labels.is_empty());
        assert_eq!(open[0].value, 2.0);
        assert_eq!(
            named("git_reflector_request_duration_seconds_bucket")[0].labels["le"],
            "+Inf"
        );
        assert_eq!(
            named("git_reflector_request_duration_seconds_sum")[0].value,
            0.25
        );
        assert_eq!(
            named("git_reflector_config_last_reload_timestamp_seconds")[0].value,
            1_800_000_000.0
        );
        // What is no sample, or has no number JSON could hold, is left out.
        assert_eq!(stats.samples.len(), 6);
        let json = serde_json::to_string(&stats.samples[2]).unwrap();
        assert_eq!(
            json,
            "{\"name\":\"git_reflector_connections_open\",\"labels\":{},\"value\":2.0}"
        );
    }
}
