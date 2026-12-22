//! Serves metrics over plain HTTP, for a scraper such as Prometheus: one page, at `/metrics`.
//! What the page holds is its caller's.

#[cfg(test)]
mod tests;

/// The path the metrics are served at.
pub const PATH: &str = "/metrics";

/// How long a client gets to send its request's head. Without a limit, a client that connects
/// and sends nothing would hold its connection for good.
const HEAD_TIMEOUT: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(10).unwrap();

/// The page of metrics.
#[derive(Clone)]
pub struct Page {
    /// The `Content-Type` of what `render` returns.
    pub content_type: hyper::header::HeaderValue,

    /// Renders the metrics as they are now.
    pub render: std::sync::Arc<dyn Fn() -> String + Send + Sync>,
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Page")
            .field("content_type", &self.content_type)
            .finish_non_exhaustive()
    }
}

/// A response's body.
type Body = http_body_util::Full<hyper::body::Bytes>;

/// How many connections are served at once. A scraper needs one; whoever opens more than
/// these waits to be accepted, and takes no more of the process's descriptors meanwhile.
const CONNECTIONS_LIMIT: std::num::NonZeroUsize = std::num::NonZeroUsize::new(32).unwrap();

/// How long the listener waits before it accepts again after accepting failed.
const ACCEPT_RETRY: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(1).unwrap();

/// Serves `page` to the clients of `listener`, until the future is dropped; its connections
/// end with it.
pub async fn serve(listener: tokio::net::TcpListener, page: Page) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept(), if connections.len() < CONNECTIONS_LIMIT.get() => accepted,
            // Collects the connections that ended, so the set doesn't grow with them.
            Some(_) = connections.join_next() => continue,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!("accepting a metrics connection: {error}");
                tokio::time::sleep(ACCEPT_RETRY.get()).await;
                continue;
            }
        };
        let page = page.clone();
        connections.spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let response = respond(&page, &request);
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
            let served = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEAD_TIMEOUT.get())
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
            if let Err(error) = served {
                tracing::debug!("serving a metrics connection: {error}");
            }
        });
    }
}

/// The response to `request`: the page for a `GET` of [`PATH`], and a refusal for the rest.
fn respond(page: &Page, request: &hyper::Request<hyper::body::Incoming>) -> hyper::Response<Body> {
    let plain = |status, text: &'static str| {
        let mut response = hyper::Response::new(Body::from(text));
        *response.status_mut() = status;
        response
    };
    if request.uri().path() != PATH {
        return plain(hyper::StatusCode::NOT_FOUND, "not found\n");
    }
    if request.method() != hyper::Method::GET {
        let mut response = plain(
            hyper::StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed\n",
        );
        response.headers_mut().insert(
            hyper::header::ALLOW,
            hyper::header::HeaderValue::from_static("GET"),
        );
        return response;
    }
    let mut response = hyper::Response::new(Body::from((page.render)()));
    response
        .headers_mut()
        .insert(hyper::header::CONTENT_TYPE, page.content_type.clone());
    response
}
