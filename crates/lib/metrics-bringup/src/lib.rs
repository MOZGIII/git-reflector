//! Bringup for the metrics: a recorder for the reflector's parts to report to, and the listener
//! that serves what it counted to a scraper.

/// A listener that serves the metrics.
#[derive(Debug)]
pub struct Listener {
    /// The address it listens on: the one asked for, with the port the system picked if that
    /// was 0.
    pub addr: std::net::SocketAddr,

    /// Its task. It goes on until it is aborted.
    pub task: tokio::task::JoinHandle<()>,
}

/// The metrics listener couldn't take its address.
#[derive(Debug, thiserror::Error)]
#[error("listening for metrics on {listen}: {error}")]
pub struct StartError {
    /// The address asked for.
    pub listen: std::net::SocketAddr,

    /// What failed.
    pub error: std::io::Error,
}

/// The recorder of a reflector of `version` whose configuration was loaded at `started_at`,
/// for its parts to report to.
pub fn recorder(
    version: &str,
    started_at: std::time::SystemTime,
) -> std::sync::Arc<gr_metrics_prometheus::Recorder> {
    std::sync::Arc::new(gr_metrics_prometheus::Recorder::new(version, started_at))
}

/// What `recorder` counted, as a page to serve.
pub fn page(recorder: std::sync::Arc<gr_metrics_prometheus::Recorder>) -> gr_metrics_http::Page {
    gr_metrics_http::Page {
        content_type: hyper::header::HeaderValue::from_static(gr_metrics_prometheus::CONTENT_TYPE),
        render: std::sync::Arc::new(move || recorder.render()),
    }
}

/// Starts serving what `recorder` counted on `listen`.
pub async fn start(
    listen: std::net::SocketAddr,
    recorder: std::sync::Arc<gr_metrics_prometheus::Recorder>,
) -> Result<Listener, StartError> {
    let failed = |error| StartError { listen, error };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(failed)?;
    start_on(listener, recorder).map_err(failed)
}

/// Starts serving what `recorder` counted on `listener`, which is listened on already.
pub fn start_on(
    listener: tokio::net::TcpListener,
    recorder: std::sync::Arc<gr_metrics_prometheus::Recorder>,
) -> std::io::Result<Listener> {
    let addr = listener.local_addr()?;
    tracing::info!("serving metrics on http://{addr}{}", gr_metrics_http::PATH);
    let task = tokio::spawn(gr_metrics_http::serve(listener, page(recorder)));
    Ok(Listener { addr, task })
}
