//! The local endpoint the control API is served on, for the reflector's own user: a Unix
//! socket, and on Windows a named pipe. Both ends are here, the listening one and the
//! connecting one, so that the two agree on where the endpoint is.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(test)]
mod tests;

#[cfg(unix)]
use self::unix as platform;
#[cfg(windows)]
use self::windows as platform;

/// A connection, as the listening end has it.
pub type ServerStream = platform::ServerStream;

/// A connection, as the connecting end has it.
pub type ClientStream = platform::ClientStream;

/// Why an endpoint couldn't be listened on.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// Something answers on it already: most likely another reflector.
    #[error("{} is in use: is another git-reflector running with it?", .0.display())]
    InUse(std::path::PathBuf),

    /// It couldn't be made.
    #[error("{}: {error}", path.display())]
    Io {
        /// The endpoint.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// An endpoint that is listened on. It takes the connections of the user that made it, and of
/// nobody else.
#[derive(Debug)]
pub struct Listener {
    /// The endpoint, as its platform has it.
    inner: platform::Listener,

    /// Where the endpoint is.
    path: std::path::PathBuf,
}

impl Listener {
    /// Listens on the endpoint at `path`, making it. An endpoint a reflector left behind
    /// without removing it is taken over, and one that answers is in use.
    pub async fn bind(path: &std::path::Path) -> Result<Self, BindError> {
        let inner = platform::Listener::bind(path).await?;
        Ok(Self {
            inner,
            path: path.to_owned(),
        })
    }

    /// Where the endpoint is.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl axum::serve::Listener for Listener {
    type Io = ServerStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        (self.inner.accept().await, ())
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(())
    }
}

/// Connects to the endpoint at `path`.
pub async fn connect(path: &std::path::Path) -> std::io::Result<ClientStream> {
    platform::connect(path).await
}

/// Removes what an endpoint at `path` that is no longer listened on leaves behind.
pub fn remove(path: &std::path::Path) -> std::io::Result<()> {
    platform::remove(path)
}
