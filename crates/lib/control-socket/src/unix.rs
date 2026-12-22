//! The endpoint as a Unix socket: a file that only its user may connect to.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

/// A connection, as the listening end has it.
pub type ServerStream = tokio::net::UnixStream;

/// A connection, as the connecting end has it.
pub type ClientStream = tokio::net::UnixStream;

/// How long the listener waits before it accepts again after accepting failed.
const ACCEPT_RETRY: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(1).unwrap();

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
        // A socket nobody listens on was left by a reflector that didn't get to remove it. Only
        // that is taken over: anything else at the path is somebody's, and a socket that
        // doesn't plainly refuse may be one that is busy.
        match std::fs::symlink_metadata(path) {
            Ok(found) if std::os::unix::fs::FileTypeExt::is_socket(&found.file_type()) => {
                match tokio::net::UnixStream::connect(path).await {
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(path).map_err(failed)?;
                    }
                    _ => return Err(crate::BindError::InUse(path.to_owned())),
                }
            }
            Ok(_) => return Err(crate::BindError::NotASocket(path.to_owned())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(failed(error)),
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
        // The user is read off the socket itself, not off anything the path might lead to.
        let made = std::fs::symlink_metadata(path).map_err(failed)?;
        if !std::os::unix::fs::FileTypeExt::is_socket(&made.file_type()) {
            return Err(crate::BindError::NotASocket(path.to_owned()));
        }
        let uid = made.uid();
        Ok(Self { listener, uid })
    }

    /// Listens on `socket`, which is listened on already, for the user that owns its file.
    pub fn from_handed_down(socket: std::os::unix::net::UnixListener) -> std::io::Result<Self> {
        let address = socket.local_addr()?;
        let path = address.as_pathname().ok_or_else(|| {
            let no_file = "the socket handed down has no file, so no owner to take connections of";
            std::io::Error::new(std::io::ErrorKind::InvalidInput, no_file)
        })?;
        let uid = std::fs::symlink_metadata(path)?.uid();
        socket.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(socket)?;
        Ok(Self { listener, uid })
    }

    /// The next connection of the socket's user.
    pub async fn accept(&mut self) -> ServerStream {
        loop {
            let stream = match self.listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    tracing::warn!("accepting a control connection: {error}");
                    tokio::time::sleep(ACCEPT_RETRY.get()).await;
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

/// Removes the socket's file, if what is at the path is a socket.
pub fn remove(path: &std::path::Path) -> std::io::Result<()> {
    let found = std::fs::symlink_metadata(path)?;
    if !std::os::unix::fs::FileTypeExt::is_socket(&found.file_type()) {
        return Ok(());
    }
    std::fs::remove_file(path)
}
