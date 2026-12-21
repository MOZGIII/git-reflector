//! Runs a function as a Windows service: connects the process to the service manager that
//! started it, reports the service as running, hands the function the manager's request to
//! stop, and reports the service as stopped when the function returns.
//!
//! The service manager calls into the process through an entry point that takes raw pointers.
//! This crate is where the project's `unsafe` for that lives, behind [`run`], which is safe to
//! call. On other platforms there is no service manager to connect to, and [`run`] says so.

#![cfg_attr(
    windows,
    allow(
        unsafe_code,
        reason = "the crate exists to hold the unsafe entry point of a Windows service, behind a safe API"
    )
)]

/// The service manager's request to stop the service, when it comes.
#[derive(Debug)]
pub struct StopRequest {
    /// What the request comes through.
    requests: std::sync::mpsc::Receiver<()>,

    /// What the service's state is reported to.
    #[cfg(windows)]
    status: windows_service::service_control_handler::ServiceStatusHandle,

    /// How long the service says its stop takes at most.
    #[cfg(windows)]
    stop_wait: std::time::Duration,
}

impl StopRequest {
    /// Waits for the service manager to ask the service to stop, as it also does when the
    /// system shuts down, and reports that the service is stopping. It returns as well if the
    /// request can't come any more.
    pub fn wait(self) {
        let _ = self.requests.recv();
        #[cfg(windows)]
        report(
            self.status,
            windows_service::service::ServiceState::StopPending,
            0,
            self.stop_wait,
        );
    }
}

/// Why the function didn't run as a service.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// The process couldn't be connected to the service manager, as when something other
    /// than the service manager started it.
    #[cfg(windows)]
    #[error("connecting to the service manager: {0}")]
    Connect(#[from] windows_service::Error),

    /// There are no Windows services on this platform.
    #[cfg(not(windows))]
    #[error("there are no Windows services on this platform")]
    NotWindows,
}

/// What a service runs: it gets the request to stop, and returns the service's exit code, 0
/// for a service that ended well.
type Body = Box<dyn FnOnce(StopRequest) -> u32 + Send>;

/// Runs `body` as the Windows service `name`, which the service manager has started this
/// process as, and returns when the service has stopped. `body` gets the request to stop; once
/// that comes, the service manager gives the service `stop_wait` to stop before it takes it
/// for hung.
#[cfg(windows)]
pub fn run(
    name: &str,
    stop_wait: std::time::Duration,
    body: impl FnOnce(StopRequest) -> u32 + Send + 'static,
) -> Result<(), RunError> {
    let service = Service {
        name: name.to_owned(),
        stop_wait,
        body: Box::new(body),
    };
    *service_to_run() = Some(service);
    windows_service::service_dispatcher::start(name, entry_point)?;
    Ok(())
}

/// Runs nothing: there are no Windows services on this platform.
#[cfg(not(windows))]
pub fn run(
    name: &str,
    stop_wait: std::time::Duration,
    body: impl FnOnce(StopRequest) -> u32 + Send + 'static,
) -> Result<(), RunError> {
    // Kept as on Windows, so that what calls this is the same code everywhere.
    let _: (&str, std::time::Duration, Body) = (name, stop_wait, Box::new(body));
    Err(RunError::NotWindows)
}

/// A service that is to run.
#[cfg(windows)]
struct Service {
    /// The service's name.
    name: String,

    /// How long the service says its stop takes at most.
    stop_wait: std::time::Duration,

    /// What the service runs.
    body: Body,
}

/// The service [`run`] hands to the entry point, which the service manager calls with nothing
/// of the caller's.
#[cfg(windows)]
static SERVICE: std::sync::Mutex<Option<Service>> = std::sync::Mutex::new(None);

/// The service that is to run, if it wasn't taken yet. A panic while it was held can't have
/// left it half changed.
#[cfg(windows)]
fn service_to_run() -> std::sync::MutexGuard<'static, Option<Service>> {
    SERVICE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(windows)]
windows_service::define_windows_service!(entry_point, service_main);

/// The service, as the service manager runs it once the process is connected.
#[cfg(windows)]
fn service_main(_arguments: Vec<std::ffi::OsString>) {
    let Some(service) = service_to_run().take() else {
        return;
    };
    let (requested, requests) = std::sync::mpsc::channel();
    let on_control = move |control| match control {
        windows_service::service::ServiceControl::Stop
        | windows_service::service::ServiceControl::Shutdown => {
            // A second request finds the first one taken, or the service gone.
            let _ = requested.send(());
            windows_service::service_control_handler::ServiceControlHandlerResult::NoError
        }
        windows_service::service::ServiceControl::Interrogate => {
            windows_service::service_control_handler::ServiceControlHandlerResult::NoError
        }
        _ => windows_service::service_control_handler::ServiceControlHandlerResult::NotImplemented,
    };
    let registered = windows_service::service_control_handler::register(&service.name, on_control);
    // Without it there is nobody to report to, and no request to stop would come.
    let Ok(status) = registered else {
        return;
    };
    report(
        status,
        windows_service::service::ServiceState::Running,
        0,
        std::time::Duration::ZERO,
    );
    let exit_code = (service.body)(StopRequest {
        requests,
        status,
        stop_wait: service.stop_wait,
    });
    report(
        status,
        windows_service::service::ServiceState::Stopped,
        exit_code,
        std::time::Duration::ZERO,
    );
}

/// Tells the service manager that the service is in `state`. A stopped service ended with
/// `exit_code`, and one that is stopping takes `wait` at most.
#[cfg(windows)]
fn report(
    status: windows_service::service_control_handler::ServiceStatusHandle,
    state: windows_service::service::ServiceState,
    exit_code: u32,
    wait: std::time::Duration,
) {
    let running = state == windows_service::service::ServiceState::Running;
    let pending = state == windows_service::service::ServiceState::StopPending;
    let report = windows_service::service::ServiceStatus {
        service_type: windows_service::service::ServiceType::OWN_PROCESS,
        current_state: state,
        // Only a running service takes a request to stop.
        controls_accepted: if running {
            windows_service::service::ServiceControlAccept::STOP
                | windows_service::service::ServiceControlAccept::SHUTDOWN
        } else {
            windows_service::service::ServiceControlAccept::empty()
        },
        exit_code: if exit_code == 0 {
            windows_service::service::ServiceExitCode::Win32(0)
        } else {
            windows_service::service::ServiceExitCode::ServiceSpecific(exit_code)
        },
        checkpoint: u32::from(pending),
        wait_hint: wait,
        process_id: None,
    };
    // A service manager that can't be told is one that isn't there to mind.
    let _ = status.set_service_status(report);
}

#[cfg(all(test, not(windows)))]
mod tests {
    #[test]
    fn nothing_runs_as_a_service_where_there_are_none() {
        let ran = super::run(
            "git-reflector",
            std::time::Duration::from_secs(1),
            |_stop| 0,
        );
        assert!(matches!(ran, Err(super::RunError::NotWindows)));
    }

    #[test]
    fn a_request_that_cannot_come_any_more_ends_the_wait() {
        let (requested, requests) = std::sync::mpsc::channel::<()>();
        drop(requested);
        super::StopRequest { requests }.wait();
    }
}
