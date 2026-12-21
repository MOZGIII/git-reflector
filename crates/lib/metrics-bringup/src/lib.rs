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

/// Starts serving what `recorder` counted on `listen`.
pub async fn start(
    listen: std::net::SocketAddr,
    recorder: std::sync::Arc<gr_metrics_prometheus::Recorder>,
) -> Result<Listener, StartError> {
    let failed = |error| StartError { listen, error };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(failed)?;
    let addr = listener.local_addr().map_err(failed)?;
    tracing::info!("serving metrics on http://{addr}{}", gr_metrics_http::PATH);
    let page = gr_metrics_http::Page {
        content_type: gr_metrics_prometheus::CONTENT_TYPE,
        render: Box::new(move || recorder.render()),
    };
    let task = tokio::spawn(gr_metrics_http::serve(listener, page));
    Ok(Listener { addr, task })
}
