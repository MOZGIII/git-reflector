//! The endpoint as a Unix socket: a file that only its user may connect to.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

/// A connection, as the listening end has it.
pub type ServerStream = tokio::net::UnixStream;

/// A connection, as the connecting end has it.
pub type ClientStream = tokio::net::UnixStream;

/// A Unix socket that takes the connections of one user only.
#[derive(Debug)]
pub struct Listener {
    /// The socket.
    listener: tokio::net::UnixListener,

    /// The user whose connections are taken.
    uid: u32,
}

impl Listener {
    /// Listens on the socket at `path`, for the user it is made by.
    pub async fn bind(path: &std::path::Path) -> Result<Self, crate::BindError> {
        let failed = |error| crate::BindError::Io {
            path: path.to_owned(),
            error,
        };
        // A socket nobody answers on was left by a reflector that didn't get to remove it.
        if path.exists() {
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                return Err(crate::BindError::InUse(path.to_owned()));
            }
            std::fs::remove_file(path).map_err(failed)?;
        }
        // The socket's directory is made if it is missing, for its user alone: in the default
        // place it is the reflector's own.
        if let Some(dir) = path.parent().filter(|dir| !dir.exists()) {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(failed)?;
        }
        let listener = tokio::net::UnixListener::bind(path).map_err(failed)?;
        // The file's mode keeps other users from connecting, and each connection's user is
        // checked besides, which also covers the moment before the mode is set.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(failed)?;
        let uid = std::fs::metadata(path).map_err(failed)?.uid();
        Ok(Self { listener, uid })
    }

    /// The next connection of the socket's user.
    pub async fn accept(&mut self) -> ServerStream {
        loop {
            let stream = match self.listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    tracing::warn!("accepting a control connection: {error}");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };
            match stream.peer_cred() {
                Ok(peer) if peer.uid() == self.uid => return stream,
                Ok(peer) => tracing::warn!(
                    "turned away a control connection from user {}, who isn't the reflector's",
                    peer.uid()
                ),
                Err(error) => {
                    tracing::warn!("turned away a control connection of an unknown user: {error}");
                }
            }
        }
    }
}

/// Connects to the socket at `path`.
pub async fn connect(path: &std::path::Path) -> std::io::Result<ClientStream> {
    tokio::net::UnixStream::connect(path).await
}

/// Removes the socket's file.
pub fn remove(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_file(path)
}
