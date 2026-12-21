//! A client of the reflector's control API, over the local socket the reflector serves it on.

/// Why a request to the control API failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket couldn't be connected to.
    #[error("connecting to {}: {error}; is the reflector running?", path.display())]
    Connect {
        /// The socket.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The exchange over the socket failed.
    #[error("talking to the reflector: {0}")]
    Http(#[from] hyper::Error),

    /// A name that was to go in the request's path makes no path.
    #[error("{0:?} is no path the API has")]
    Path(String),

    /// The reflector answered with an error.
    #[error("{}", .0.message)]
    Api(gr_control_http_types::Error),

    /// The reflector answered with something this client can't read.
    #[error("the reflector answered {status} with a body this client can't read: {error}")]
    Answer {
        /// The answer's status.
        status: hyper::StatusCode,

        /// Why the body can't be read.
        error: serde_json::Error,
    },
}

/// `name` as one segment of a path: whatever a path's segment can't hold as it is goes in
/// percent-encoded, so that a name never reads as more of the path.
fn segment(name: &str) -> String {
    let mut encoded = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// A client of the control API on one socket. Each request makes its own connection.
#[derive(Debug, Clone)]
pub struct Client {
    /// The socket the API is served on.
    pub socket: std::path::PathBuf,
}

/// The stream that keeps a copy of the reflector's state in step.
#[derive(Debug)]
pub struct StateStream {
    /// The response's body.
    body: hyper::body::Incoming,

    /// What has come of the body and isn't a whole line yet.
    pending: Vec<u8>,
}

/// Why a stream's next message couldn't be had.
#[derive(Debug, thiserror::Error)]
pub enum NextError {
    /// The exchange over the socket failed.
    #[error("talking to the reflector: {0}")]
    Http(#[from] hyper::Error),

    /// The reflector sent a line this client can't read.
    #[error("the reflector sent a message this client can't read: {0}")]
    Message(#[from] serde_json::Error),
}

impl StateStream {
    /// The next message: a snapshot first, and then each change. `None` once the reflector
    /// ended the stream, which it does when it stops and when this client fell too far behind.
    pub async fn next(&mut self) -> Option<Result<gr_control_state::Message, NextError>> {
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=end).collect();
                return Some(serde_json::from_slice(&line).map_err(NextError::from));
            }
            let frame = match http_body_util::BodyExt::frame(&mut self.body).await? {
                Ok(frame) => frame,
                Err(error) => return Some(Err(error.into())),
            };
            if let Ok(data) = frame.into_data() {
                self.pending.extend_from_slice(&data);
            }
        }
    }
}

impl Client {
    /// Sends `method` for `path` and returns the answer, whose body is still to be read.
    async fn request(
        &self,
        method: hyper::Method,
        path: &str,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Error> {
        self.request_with(method, path, None).await
    }

    /// Sends `method` for `path` with `body` as JSON, if there is one, and returns the answer,
    /// whose body is still to be read.
    async fn request_with(
        &self,
        method: hyper::Method,
        path: &str,
        body: Option<String>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Error> {
        let stream = gr_control_socket::connect(&self.socket)
            .await
            .map_err(|error| Error::Connect {
                path: self.socket.clone(),
                error,
            })?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
        // The connection is driven for as long as the answer's body is read, and ends with it.
        tokio::spawn(connection);
        let has_body = body.is_some();
        let mut request = hyper::Request::new(http_body_util::Full::<hyper::body::Bytes>::from(
            body.unwrap_or_default(),
        ));
        if has_body {
            request.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static("application/json"),
            );
        }
        *request.method_mut() = method;
        *request.uri_mut() = path.parse().map_err(|_| Error::Path(path.to_owned()))?;
        request.headers_mut().insert(
            hyper::header::HOST,
            hyper::header::HeaderValue::from_static("git-reflector"),
        );
        Ok(sender.send_request(request).await?)
    }

    /// The answer `response`, if it is a success, or the error it carries.
    async fn success(
        response: hyper::Response<hyper::body::Incoming>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Error> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        match serde_json::from_slice::<gr_control_http_types::ErrorResponse>(&body) {
            Ok(answer) => Err(Error::Api(answer.error)),
            Err(error) => Err(Error::Answer { status, error }),
        }
    }

    /// The reflector's state as it is now.
    pub async fn state(&self) -> Result<gr_control_state::Snapshot, Error> {
        let response = self
            .request(hyper::Method::GET, gr_control_http_types::STATE_PATH)
            .await?;
        let response = Self::success(response).await?;
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        serde_json::from_slice(&body).map_err(|error| Error::Answer { status, error })
    }

    /// The reflector's metrics as they are now, in the Prometheus text format.
    pub async fn metrics(&self) -> Result<String, Error> {
        let response = self
            .request(hyper::Method::GET, gr_control_http_types::METRICS_PATH)
            .await?;
        let response = Self::success(response).await?;
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// The reflector's metrics as they are now, as data.
    pub async fn stats(&self) -> Result<gr_control_http_types::Stats, Error> {
        let response = self
            .request(hyper::Method::GET, gr_control_http_types::STATS_PATH)
            .await?;
        let response = Self::success(response).await?;
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        serde_json::from_slice(&body).map_err(|error| Error::Answer { status, error })
    }

    /// The reflector's state, and then every change to it. With `answers_prompts`, requests
    /// that are to be confirmed wait for an answer for as long as the stream is open.
    pub async fn follow_state(&self, answers_prompts: bool) -> Result<StateStream, Error> {
        let path = if answers_prompts {
            format!("{}?prompts=true", gr_control_http_types::STATE_STREAM_PATH)
        } else {
            gr_control_http_types::STATE_STREAM_PATH.to_owned()
        };
        let response = self.request(hyper::Method::GET, &path).await?;
        let response = Self::success(response).await?;
        Ok(StateStream {
            body: response.into_body(),
            pending: Vec::new(),
        })
    }

    /// Cuts the transfer `id` off. The state loses the transfer once the reflector has ended
    /// it, which this doesn't wait for.
    pub async fn terminate_transfer(&self, id: gr_control_state::TransferId) -> Result<(), Error> {
        let path = gr_control_http_types::TRANSFER_PATH.replace("{id}", &id.to_string());
        let response = self.request(hyper::Method::DELETE, &path).await?;
        Self::success(response).await.map(|_| ())
    }

    /// Says this client has the prompt `id`, which a client that answers prompts says of each
    /// one as it gets it. A prompt nobody says it of is closed within seconds.
    pub async fn see_prompt(&self, id: gr_control_state::PromptId) -> Result<(), Error> {
        let path = gr_control_http_types::PROMPT_SEEN_PATH.replace("{id}", &id.to_string());
        let response = self.request_with(hyper::Method::POST, &path, None).await?;
        Self::success(response).await.map(|_| ())
    }

    /// Answers the prompt `id`: its request goes ahead if `answer` allows it.
    pub async fn answer_prompt(
        &self,
        id: gr_control_state::PromptId,
        answer: gr_control_http_types::PromptAnswer,
    ) -> Result<(), Error> {
        let path = gr_control_http_types::PROMPT_PATH.replace("{id}", &id.to_string());
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(&gr_control_http_types::AnswerPrompt { answer })
            .unwrap_or_default();
        let response = self
            .request_with(hyper::Method::POST, &path, Some(body))
            .await?;
        Self::success(response).await.map(|_| ())
    }

    /// Sends a change to the settings, and returns the revision of the state that has it.
    async fn change_settings(
        &self,
        method: hyper::Method,
        path: &str,
        body: Option<String>,
    ) -> Result<gr_control_state::Revision, Error> {
        let response = self.request_with(method, path, body).await?;
        let response = Self::success(response).await?;
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        serde_json::from_slice::<gr_control_http_types::Applied>(&body)
            .map(|applied| applied.revision)
            .map_err(|error| Error::Answer { status, error })
    }

    /// Adds `key`, a public key in OpenSSH form, to `identity` in the layer `layer` of the
    /// settings.
    pub async fn add_identity_key(
        &self,
        layer: &str,
        identity: &str,
        key: &str,
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_IDENTITY_KEYS_PATH
            .replace("{layer}", &segment(layer))
            .replace("{identity}", &segment(identity));
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(&gr_control_http_types::AddKey {
            key: key.to_owned(),
        })
        .unwrap_or_default();
        self.change_settings(hyper::Method::POST, &path, Some(body))
            .await
    }

    /// Takes `identity` out of the layer `layer` of the settings.
    pub async fn remove_identity(
        &self,
        layer: &str,
        identity: &str,
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_IDENTITY_PATH
            .replace("{layer}", &segment(layer))
            .replace("{identity}", &segment(identity));
        self.change_settings(hyper::Method::DELETE, &path, None)
            .await
    }

    /// Adds `rule` to the layer `layer` of the settings, ahead of the layer's other rules.
    pub async fn add_repository_rule(
        &self,
        layer: &str,
        rule: &gr_control_state::RepositoryRule,
    ) -> Result<gr_control_state::Revision, Error> {
        let path =
            gr_control_http_types::LAYER_REPOSITORIES_PATH.replace("{layer}", &segment(layer));
        // The body is plain data, which always makes JSON.
        let body = gr_control_http_types::AddRepositoryRule::from(rule.clone());
        let body = serde_json::to_string(&body).unwrap_or_default();
        self.change_settings(hyper::Method::POST, &path, Some(body))
            .await
    }

    /// Takes the rule the state shows under `id` out of the layer `layer` of the settings.
    pub async fn remove_repository_rule(
        &self,
        layer: &str,
        id: &str,
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_REPOSITORY_PATH
            .replace("{layer}", &segment(layer))
            .replace("{id}", &segment(id));
        self.change_settings(hyper::Method::DELETE, &path, None)
            .await
    }

    /// Takes the rewrite the state shows under `id` out of the layer `layer` of the settings.
    pub async fn remove_rewrite(
        &self,
        layer: &str,
        id: &str,
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_REWRITE_PATH
            .replace("{layer}", &segment(layer))
            .replace("{id}", &segment(id));
        self.change_settings(hyper::Method::DELETE, &path, None)
            .await
    }

    /// Adds a rewrite from the request path `path` to the upstream URL `url` to the layer
    /// `layer` of the settings, ahead of the layer's other rewrites.
    pub async fn add_rewrite(
        &self,
        layer: &str,
        path: &str,
        url: &str,
    ) -> Result<gr_control_state::Revision, Error> {
        let request_path =
            gr_control_http_types::LAYER_REWRITES_PATH.replace("{layer}", &segment(layer));
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(&gr_control_http_types::AddRewrite {
            path: path.to_owned(),
            url: url.to_owned(),
        })
        .unwrap_or_default();
        self.change_settings(hyper::Method::POST, &request_path, Some(body))
            .await
    }

    /// Makes `host` what the layer `layer` of the settings knows about the upstream host
    /// `name`.
    pub async fn set_host(
        &self,
        layer: &str,
        name: &str,
        host: &gr_control_state::Host,
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_HOST_PATH
            .replace("{layer}", &segment(layer))
            .replace("{host}", &segment(name));
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(host).unwrap_or_default();
        self.change_settings(hyper::Method::PUT, &path, Some(body))
            .await
    }

    /// Makes `credentials` the list of upstream credentials the layer `layer` of the settings
    /// has under `name`.
    pub async fn set_upstream_credentials(
        &self,
        layer: &str,
        name: &str,
        credentials: &[gr_control_state::Credential],
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_UPSTREAM_CREDENTIALS_PATH
            .replace("{layer}", &segment(layer))
            .replace("{name}", &segment(name));
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(credentials).unwrap_or_default();
        self.change_settings(hyper::Method::PUT, &path, Some(body))
            .await
    }

    /// Empties the layer `layer` of the settings.
    pub async fn clear_layer(&self, layer: &str) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_PATH.replace("{layer}", &segment(layer));
        self.change_settings(hyper::Method::DELETE, &path, None)
            .await
    }

    /// Puts the settings back to what the configuration files say.
    pub async fn reset_settings(&self) -> Result<gr_control_state::Revision, Error> {
        self.change_settings(hyper::Method::POST, gr_control_http_types::RESET_PATH, None)
            .await
    }

    /// Stops keeping the unknown key `id`.
    pub async fn forget_unknown_key(
        &self,
        id: gr_control_state::UnknownKeyId,
    ) -> Result<(), Error> {
        let path = gr_control_http_types::UNKNOWN_KEY_PATH.replace("{id}", &id.to_string());
        let response = self.request(hyper::Method::DELETE, &path).await?;
        Self::success(response).await.map(|_| ())
    }
}
