//! Stop signals, such as Ctrl-C and SIGTERM, turned into a graceful stop and then a forced one.

/// Turns stop signals into cancellations: the first one cancels `drain`, and a second one, or
/// `grace` later, cancels `abort`.
pub async fn watch(
    drain: tokio_util::sync::CancellationToken,
    abort: tokio_util::sync::CancellationToken,
    grace: gr_nonzero_duration::NonZeroDuration,
) {
    if let Err(error) = stop_signal().await {
        tracing::warn!("listening for stop signals: {error}");
        return;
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
/// managers send; on Windows also Ctrl-Break, the console window closing, the user logging
/// off, and the system shutting down.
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
        let mut logoff = tokio::signal::windows::ctrl_logoff()?;
        let mut shutdown = tokio::signal::windows::ctrl_shutdown()?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = ctrl_break.recv() => Ok(()),
            _ = close.recv() => Ok(()),
            _ = logoff.recv() => Ok(()),
            _ = shutdown.recv() => Ok(()),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        tokio::signal::ctrl_c().await
    }
}
