//! Bringup for the metrics: a recorder for the reflector's parts to report to, and the listener
//! that serves what it counted to a scraper. Without an address to listen on there is neither.

/// The reflector's metrics, as they run.
#[derive(Debug)]
pub struct Started {
    /// What the reflector's parts report to.
    pub recorder: std::sync::Arc<gr_metrics_prometheus::Recorder>,

    /// The listener that serves what the recorder counted.
    pub listener: Listener,
}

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

/// Starts the metrics of a reflector of `version` whose configuration was loaded at
/// `started_at`, served on `listen`.
pub async fn start(
    listen: std::net::SocketAddr,
    version: &str,
    started_at: std::time::SystemTime,
) -> Result<Started, StartError> {
    let failed = |error| StartError { listen, error };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(failed)?;
    let addr = listener.local_addr().map_err(failed)?;
    tracing::info!("serving metrics on http://{addr}{}", gr_metrics_http::PATH);
    let recorder = std::sync::Arc::new(gr_metrics_prometheus::Recorder::new(version, started_at));
    let page = gr_metrics_http::Page {
        content_type: gr_metrics_prometheus::CONTENT_TYPE,
        render: Box::new({
            let recorder = std::sync::Arc::clone(&recorder);
            move || recorder.render()
        }),
    };
    let task = tokio::spawn(gr_metrics_http::serve(listener, page));
    Ok(Started {
        recorder,
        listener: Listener { addr, task },
    })
}
