//! A client of the reflector's control API, over the local socket the reflector serves it on.

/// Why a request to the control API failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The platform has no socket the API is served on yet.
    #[error("the control API isn't supported on this platform yet")]
    Unsupported,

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

/// A client of the control API on one socket. Each request makes its own connection.
#[derive(Debug, Clone)]
pub struct Client {
    /// The socket.
    socket: std::path::PathBuf,
}

/// The stream that keeps a copy of the reflector's state in step.
#[derive(Debug)]
pub struct StateStream {
    /// The response's body.
    body: hyper::body::Incoming,

    /// What has come of the body and isn't a whole line yet.
    pending: Vec<u8>,
}

impl StateStream {
    /// The next message: a snapshot first, and then each change. `None` once the reflector
    /// ended the stream, which it does when it stops and when this client fell too far behind.
    pub async fn next(&mut self) -> Option<Result<gr_control_state::Message, Error>> {
        loop {
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=end).collect();
                return Some(
                    serde_json::from_slice(&line).map_err(|error| Error::Answer {
                        status: hyper::StatusCode::OK,
                        error,
                    }),
                );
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
    /// A client of the API served on `socket`.
    pub fn new(socket: std::path::PathBuf) -> Self {
        Self { socket }
    }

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
    #[cfg(unix)]
    async fn request_with(
        &self,
        method: hyper::Method,
        path: &str,
        body: Option<String>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Error> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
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
        // The method and the path are this client's own, and so are well formed.
        if let Ok(uri) = path.parse() {
            *request.uri_mut() = uri;
        }
        request.headers_mut().insert(
            hyper::header::HOST,
            hyper::header::HeaderValue::from_static("git-reflector"),
        );
        Ok(sender.send_request(request).await?)
    }

    /// Sends `method` for `path`, which this platform has no socket for yet.
    #[cfg(not(unix))]
    async fn request_with(
        &self,
        _method: hyper::Method,
        _path: &str,
        _body: Option<String>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Error> {
        Err(Error::Unsupported)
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

    /// The reflector's state, and then every change to it. With `answers_prompts`, requests
    /// that are to be confirmed wait for an answer for as long as the stream is open.
    pub async fn follow_state(&self, answers_prompts: bool) -> Result<StateStream, Error> {
        let path = if answers_prompts {
            format!(
                "{}?{}",
                gr_control_http_types::STATE_STREAM_PATH,
                gr_control_http_types::ANSWERS_PROMPTS_QUERY
            )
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
            .replace("{layer}", layer)
            .replace("{identity}", identity);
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
            .replace("{layer}", layer)
            .replace("{identity}", identity);
        self.change_settings(hyper::Method::DELETE, &path, None)
            .await
    }

    /// Adds `rule` to the layer `layer` of the settings, ahead of the layer's other rules.
    pub async fn add_repository_rule(
        &self,
        layer: &str,
        rule: &gr_control_state::RepositoryRule,
    ) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_REPOSITORIES_PATH.replace("{layer}", layer);
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(rule).unwrap_or_default();
        self.change_settings(hyper::Method::POST, &path, Some(body))
            .await
    }

    /// Empties the layer `layer` of the settings.
    pub async fn clear_layer(&self, layer: &str) -> Result<gr_control_state::Revision, Error> {
        let path = gr_control_http_types::LAYER_PATH.replace("{layer}", layer);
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
