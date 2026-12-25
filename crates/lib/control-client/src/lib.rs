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

    /// The reflector answered with an error.
    #[error("{}", .0.message)]
    Api(gr_control_http_types::Error),

    /// The reflector answered with something this client can't read.
    #[error("the reflector answered {status} with a body this client can't read: {error}")]
    Answer {
        /// The HTTP status the unreadable body came with.
        status: hyper::StatusCode,

        /// Why the body can't be read.
        error: serde_json::Error,
    },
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
    /// The lines still to come, as the reflector sends them.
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
    /// ended the stream.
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

/// The request target for `path`, one of the API's paths with its `{id}` filled in if it has
/// one.
fn target(path: &str) -> hyper::Uri {
    path.parse()
        .expect("the API's paths, with an id's digits in them, are request targets")
}

/// The request target for `path`, one of the API's paths that has an `{id}`, with `id` in it.
fn target_with_id(path: &str, id: impl std::fmt::Display) -> hyper::Uri {
    target(&path.replace("{id}", &id.to_string()))
}

impl Client {
    /// Sends `method` for `target` and returns the answer, whose body is still to be read.
    async fn request(
        &self,
        method: hyper::Method,
        target: hyper::Uri,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Error> {
        self.request_with(method, target, None).await
    }

    /// Sends `method` for `target` with `body` as JSON, if there is one, and returns the
    /// answer, whose body is still to be read.
    async fn request_with(
        &self,
        method: hyper::Method,
        target: hyper::Uri,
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
        *request.uri_mut() = target;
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
            .request(
                hyper::Method::GET,
                target(gr_control_http_types::STATE_PATH),
            )
            .await?;
        let response = Self::success(response).await?;
        let status = response.status();
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        serde_json::from_slice(&body).map_err(|error| Error::Answer { status, error })
    }

    /// The reflector's metrics as they are now.
    pub async fn metrics(&self) -> Result<String, Error> {
        let response = self
            .request(
                hyper::Method::GET,
                target(gr_control_http_types::METRICS_PATH),
            )
            .await?;
        let response = Self::success(response).await?;
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// The description of the API as the reflector serves it, as OpenAPI JSON.
    pub async fn openapi(&self) -> Result<String, Error> {
        let response = self
            .request(
                hyper::Method::GET,
                target(gr_control_http_types::OPENAPI_PATH),
            )
            .await?;
        let response = Self::success(response).await?;
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await?
            .to_bytes();
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// The reflector's state, and then every change to it. `answers_prompts` is the stream's
    /// [`gr_control_http_types::StreamQuery::prompts`].
    pub async fn follow_state(&self, answers_prompts: bool) -> Result<StateStream, Error> {
        let path = if answers_prompts {
            format!("{}?prompts=true", gr_control_http_types::STATE_STREAM_PATH)
        } else {
            gr_control_http_types::STATE_STREAM_PATH.to_owned()
        };
        let response = self.request(hyper::Method::GET, target(&path)).await?;
        let response = Self::success(response).await?;
        Ok(StateStream {
            body: response.into_body(),
            pending: Vec::new(),
        })
    }

    /// Cuts the transfer `id` off. The state loses the transfer once the reflector has ended
    /// it, which this doesn't wait for.
    pub async fn terminate_transfer(&self, id: gr_control_state::TransferId) -> Result<(), Error> {
        let target = target_with_id(gr_control_http_types::TRANSFER_PATH, id);
        let response = self.request(hyper::Method::DELETE, target).await?;
        Self::success(response).await.map(|_| ())
    }

    /// Says this client has the prompt `id`, which a client that answers prompts says of each
    /// one as it gets it.
    pub async fn see_prompt(&self, id: gr_control_state::PromptId) -> Result<(), Error> {
        let target = target_with_id(gr_control_http_types::PROMPT_SEEN_PATH, id);
        let response = self.request(hyper::Method::POST, target).await?;
        Self::success(response).await.map(|_| ())
    }

    /// Answers the prompt `id`: its request goes ahead if `answer` allows it.
    pub async fn answer_prompt(
        &self,
        id: gr_control_state::PromptId,
        answer: gr_control_http_types::PromptAnswer,
    ) -> Result<(), Error> {
        let target = target_with_id(gr_control_http_types::PROMPT_PATH, id);
        // The body is plain data, which always makes JSON.
        let body = serde_json::to_string(&gr_control_http_types::AnswerPrompt { answer })
            .unwrap_or_default();
        let response = self
            .request_with(hyper::Method::POST, target, Some(body))
            .await?;
        Self::success(response).await.map(|_| ())
    }

    /// Stops keeping the unknown key `id`.
    pub async fn forget_unknown_key(
        &self,
        id: gr_control_state::UnknownKeyId,
    ) -> Result<(), Error> {
        let target = target_with_id(gr_control_http_types::UNKNOWN_KEY_PATH, id);
        let response = self.request(hyper::Method::DELETE, target).await?;
        Self::success(response).await.map(|_| ())
    }

    /// Stops keeping the access refusal `id`.
    pub async fn forget_access_refusal(
        &self,
        id: gr_control_state::AccessRefusalId,
    ) -> Result<(), Error> {
        let target = target_with_id(gr_control_http_types::ACCESS_REFUSAL_PATH, id);
        let response = self.request(hyper::Method::DELETE, target).await?;
        Self::success(response).await.map(|_| ())
    }
}
