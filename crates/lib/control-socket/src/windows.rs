//! The endpoint as a Windows named pipe. A pipe has a name and no file, so the endpoint's
//! path is turned into a name, the same way on both ends.
//!
//! The pipe is made with the security Windows gives a pipe by default: its maker, the
//! administrators and the system may use it in full, and everyone else may only read from
//! it. That keeps other users from sending a request, and doesn't keep them from connecting
//! and holding a connection, or from making a pipe of this name while the reflector isn't
//! running: a pipe for its maker alone takes a security descriptor, which takes calls this
//! workspace's ban on `unsafe` rules out. Clients on other machines are refused.

/// A connection, as the listening end has it.
pub type ServerStream = tokio::net::windows::named_pipe::NamedPipeServer;

/// A connection, as the connecting end has it.
pub type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Where pipes are named.
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// What Windows answers a client with when every instance of a pipe is taken.
const ERROR_PIPE_BUSY: i32 = 231;

/// How many times a client tries a pipe whose every instance is taken, a moment apart.
const BUSY_RETRIES: usize = 40;

/// The name of the pipe for the endpoint at `path`: `path` itself if it names a pipe, and
/// else a name made of it, with what a pipe's name can't hold replaced.
fn pipe_name(path: &std::path::Path) -> std::ffi::OsString {
    let text = path.to_string_lossy();
    if text.starts_with(PIPE_PREFIX) {
        return path.as_os_str().to_owned();
    }
    let name: String = text
        .chars()
        .map(|c| {
            if matches!(c, '\\' | '/' | ':') {
                '_'
            } else {
                c
            }
        })
        .collect();
    format!("{PIPE_PREFIX}git-reflector-{name}").into()
}

/// A named pipe that is listened on.
#[derive(Debug)]
pub struct Listener {
    /// The pipe's name.
    name: std::ffi::OsString,

    /// The instance the next client connects to, made ahead so that a client finds one.
    next: Option<ServerStream>,
}

impl Listener {
    /// Listens on the pipe for the endpoint at `path`, as its first instance: a pipe of that
    /// name that is there already is somebody else's.
    pub async fn bind(path: &std::path::Path) -> Result<Self, crate::BindError> {
        let name = pipe_name(path);
        let first = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    crate::BindError::InUse(path.to_owned())
                } else {
                    crate::BindError::Io {
                        path: path.to_owned(),
                        error,
                    }
                }
            })?;
        Ok(Self {
            name,
            next: Some(first),
        })
    }

    /// The next connection.
    pub async fn accept(&mut self) -> ServerStream {
        loop {
            let instance = match self.next.take() {
                Some(instance) => instance,
                None => {
                    let made =
                        tokio::net::windows::named_pipe::ServerOptions::new().create(&self.name);
                    match made {
                        Ok(instance) => instance,
                        Err(error) => {
                            tracing::warn!("making a control pipe instance: {error}");
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            continue;
                        }
                    }
                }
            };
            match instance.connect().await {
                Ok(()) => {
                    // The instance for the client after this one; if it can't be made now,
                    // it is tried again when that client is waited for.
                    self.next = tokio::net::windows::named_pipe::ServerOptions::new()
                        .create(&self.name)
                        .ok();
                    return instance;
                }
                Err(error) => tracing::warn!("accepting a control connection: {error}"),
            }
        }
    }
}

/// Connects to the pipe for the endpoint at `path`.
pub async fn connect(path: &std::path::Path) -> std::io::Result<ClientStream> {
    let name = pipe_name(path);
    let mut tries = 0;
    loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(&name) {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < BUSY_RETRIES => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            opened => return opened,
        }
    }
}

/// Removes nothing: a pipe is gone with its last instance.
pub fn remove(_path: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}
