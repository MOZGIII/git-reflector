//! Stop signals, such as Ctrl-C and SIGTERM, and a stop asked for by other means, turned into a
//! graceful stop and then a forced one.

/// Turns a request to stop into cancellations: the first stop signal, or `stop` cancelled by
/// whatever else asks the reflector to stop, cancels `drain`, and a stop signal after that, or
/// `grace` later, cancels `abort`.
pub async fn watch(
    drain: tokio_util::sync::CancellationToken,
    abort: tokio_util::sync::CancellationToken,
    grace: gr_nonzero_duration::NonZeroDuration,
    stop: tokio_util::sync::CancellationToken,
) {
    let signalled = async {
        if let Err(error) = stop_signal().await {
            tracing::warn!("listening for stop signals: {error}");
            // Without signals, a stop can still be asked for by other means.
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = signalled => {}
        () = stop.cancelled() => {}
    }
    tracing::info!(
        "stopping gracefully; the stop is forced in {}s, or on another stop signal",
        grace.get().as_secs()
    );
    drain.cancel();
    tokio::select! {
        _ = stop_signal() => tracing::info!("stopping now"),
        () = tokio::time::sleep(grace.get()) => {
            tracing::info!("the grace period is over: forcing the stop");
        }
    }
    abort.cancel();
}

/// Resolves on the next stop signal: Ctrl-C everywhere; on Unix also SIGTERM, which service
/// managers send; on Windows also Ctrl-Break, the console window closing, and the system
/// shutting down.
async fn stop_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(windows)]
    {
        let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
        let mut close = tokio::signal::windows::ctrl_close()?;
        let mut shutdown = tokio::signal::windows::ctrl_shutdown()?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = ctrl_break.recv() => Ok(()),
            _ = close.recv() => Ok(()),
            _ = shutdown.recv() => Ok(()),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        tokio::signal::ctrl_c().await
    }
}
