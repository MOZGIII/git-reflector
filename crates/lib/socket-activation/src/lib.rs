//! The sockets handed down to the reflector by what started it: socket activation. Something
//! else listens first, and starts the reflector with the listening sockets when a client
//! comes, or along with them; the reflector serves on what it is handed and binds nothing of
//! that itself.
//!
//! systemd, and whatever else speaks its protocol, passes the sockets as open descriptors that
//! environment variables announce. launchd keeps them until the job asks for them by name.

/// The name of the socket the SSH server serves on.
pub const SSH_NAME: &str = "ssh";

/// The name of the socket the metrics are served on.
pub const METRICS_NAME: &str = "metrics";

/// The name of the socket the control API is served on.
pub const CONTROL_NAME: &str = "control";

/// The environment variable that names the sockets handed down, in their order, with colons
/// between.
#[cfg(unix)]
const NAMES_VARIABLE: &str = "LISTEN_FDNAMES";

/// The sockets handed down, each by what the reflector serves on it. They are listened on
/// already.
#[derive(Debug, Default)]
pub struct Sockets {
    /// For the SSH server.
    pub ssh: Option<std::net::TcpListener>,

    /// For the metrics.
    pub metrics: Option<std::net::TcpListener>,

    /// For the control API.
    #[cfg(unix)]
    pub control: Option<std::os::unix::net::UnixListener>,
}

/// Why the sockets handed down couldn't be taken.
#[derive(Debug, thiserror::Error)]
pub enum TakeError {
    /// A socket's name is none the reflector serves on.
    #[error(
        "the socket handed down as {0:?} is none the reflector knows: name each one \
         {SSH_NAME}, {METRICS_NAME} or {CONTROL_NAME}"
    )]
    UnknownName(String),

    /// Two sockets were handed down for the same thing.
    #[error("two sockets were handed down as {0}")]
    Twice(&'static str),

    /// launchd has more than one socket under a name, where the reflector serves on one.
    #[cfg(target_os = "macos")]
    #[error(
        "launchd has {count} sockets as {name}, and the reflector serves on one: give the \
         socket one address of one family"
    )]
    Several {
        /// The name.
        name: &'static str,

        /// How many sockets there are.
        count: usize,
    },

    /// launchd didn't hand a name's sockets over.
    #[cfg(target_os = "macos")]
    #[error(transparent)]
    Launchd(#[from] gr_launchd_sockets::ActivateError),

    /// A socket isn't of the kind its name calls for.
    #[error("the socket handed down as {name}: {error}")]
    Socket {
        /// The socket's name.
        name: &'static str,

        /// What failed.
        error: std::io::Error,
    },
}

/// Takes the sockets handed down to this process, if any were. A socket is known by its name;
/// a single socket that the environment announces without one of the reflector's names is the
/// SSH server's.
///
/// Called once, and before the process has more than one thread: it clears the environment
/// variables that say there are sockets, so that no child process takes them for its own.
#[cfg(unix)]
pub fn take() -> Result<Sockets, TakeError> {
    #[cfg_attr(
        not(target_os = "macos"),
        expect(
            unused_mut,
            reason = "only launchd adds to what the environment announced"
        )
    )]
    let mut sockets = take_announced()?;
    #[cfg(target_os = "macos")]
    take_from_launchd(&mut sockets)?;
    Ok(sockets)
}

/// Takes what launchd has for this process under the reflector's names, for each part that
/// has no socket yet.
#[cfg(target_os = "macos")]
fn take_from_launchd(sockets: &mut Sockets) -> Result<(), TakeError> {
    /// The one socket launchd has as `name`, if it has any.
    fn one(name: &'static str) -> Result<Option<std::os::fd::OwnedFd>, TakeError> {
        let mut handed = gr_launchd_sockets::activate(name)?;
        let count = handed.len();
        match (handed.pop(), count) {
            (socket, 0 | 1) => Ok(socket),
            _ => Err(TakeError::Several { name, count }),
        }
    }
    if sockets.ssh.is_none() {
        sockets.ssh = one(SSH_NAME)?.map(std::net::TcpListener::from);
    }
    if sockets.metrics.is_none() {
        sockets.metrics = one(METRICS_NAME)?.map(std::net::TcpListener::from);
    }
    if sockets.control.is_none() {
        sockets.control = one(CONTROL_NAME)?.map(std::os::unix::net::UnixListener::from);
    }
    Ok(())
}

/// Takes the sockets the environment announces, as systemd's protocol has it.
#[cfg(unix)]
fn take_announced() -> Result<Sockets, TakeError> {
    // Read before the sockets are taken, which clears what says there are any.
    let names = envfury::maybe::<String>(NAMES_VARIABLE)
        .ok()
        .flatten()
        .unwrap_or_default();
    let names: Vec<&str> = names.split(':').collect();
    let mut handed = listenfd::ListenFd::from_env();
    let mut sockets = Sockets::default();
    for index in 0..handed.len() {
        let name = match names.get(index).copied().unwrap_or_default() {
            METRICS_NAME => METRICS_NAME,
            CONTROL_NAME => CONTROL_NAME,
            SSH_NAME => SSH_NAME,
            // What hands a single socket down without a name of the reflector's gives it its
            // own, such as the socket unit's.
            _ if handed.len() == 1 => SSH_NAME,
            other => return Err(TakeError::UnknownName(other.to_owned())),
        };
        let failed = |error| TakeError::Socket { name, error };
        let taken_twice = || TakeError::Twice(name);
        if name == CONTROL_NAME {
            let socket = handed.take_unix_listener(index).map_err(failed)?;
            if sockets.control.is_some() {
                return Err(taken_twice());
            }
            sockets.control = socket;
            continue;
        }
        let socket = handed.take_tcp_listener(index).map_err(failed)?;
        let place = if name == METRICS_NAME {
            &mut sockets.metrics
        } else {
            &mut sockets.ssh
        };
        if place.is_some() {
            return Err(taken_twice());
        }
        *place = socket;
    }
    Ok(sockets)
}

/// Takes no sockets: nothing hands any down on this platform.
#[cfg(not(unix))]
pub fn take() -> Result<Sockets, TakeError> {
    Ok(Sockets::default())
}
