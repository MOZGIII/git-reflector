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

/// What serving and asking over a connection take of it. Each platform's streams are held
/// to it here, where both platforms' code is built, and not only where they are used.
const fn is_a_connection<Stream>()
where
    Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
}
const _: () = is_a_connection::<ServerStream>();
const _: () = is_a_connection::<ClientStream>();

/// Why an endpoint couldn't be listened on.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// Something answers on it already: most likely another reflector.
    #[error("{} is in use: is another git-reflector running with it?", .0.display())]
    InUse(std::path::PathBuf),

    /// Something that is no socket is there, and stays.
    #[error("{} is there already and is no socket", .0.display())]
    NotASocket(std::path::PathBuf),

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
}

impl Listener {
    /// Listens on the endpoint at `path`, making it. An endpoint a reflector left behind
    /// without removing it is taken over, and one that answers is in use.
    pub async fn bind(path: &std::path::Path) -> Result<Self, BindError> {
        let inner = platform::Listener::bind(path).await?;
        Ok(Self { inner })
    }

    /// Listens on `socket`, a Unix socket that is listened on already and was handed down by
    /// what started the reflector. It takes the connections of the user that owns the
    /// socket's file, and whoever made the socket says who else may reach it at all.
    #[cfg(unix)]
    pub fn from_handed_down(socket: std::os::unix::net::UnixListener) -> std::io::Result<Self> {
        let inner = platform::Listener::from_handed_down(socket)?;
        Ok(Self { inner })
    }

    /// The next connection.
    pub async fn accept(&mut self) -> ServerStream {
        self.inner.accept().await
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
