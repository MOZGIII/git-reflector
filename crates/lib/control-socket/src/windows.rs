//! The endpoint as a Windows named pipe. A pipe has a name and no file, so the endpoint's
//! path is turned into a name, the same way on both ends.
//!
//! The pipe is for the user that runs the reflector and nobody else. Its security descriptor
//! names that user as its owner and as the only one with access, so another user can't open
//! it at all, to send a request or to hold a connection, and clients on other machines are
//! refused. The user is named, not left to what Windows would pick: an elevated process's
//! objects otherwise belong to the administrators' group.
//!
//! A pipe has no place in a directory that only its user can write, so another user can make
//! a pipe of the same name while the reflector isn't running. The reflector listens as the
//! pipe's first instance, and so doesn't start beside such a pipe; and a client checks that
//! the pipe it reached is owned by its own user before it sends anything, as nobody without
//! administrative rights can make a pipe that another user owns.

/// A connection, as the listening end has it.
pub type ServerStream = interprocess::os::windows::named_pipe::tokio::DuplexPipeStream<
    interprocess::os::windows::named_pipe::pipe_mode::Bytes,
>;

/// A connection, as the connecting end has it.
pub type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Where pipes are named.
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// The security of a pipe for `user` alone, in the security descriptor string format: `user`
/// owns it, and a protected list of who may use it has one entry, which gives `user`
/// everything.
fn only_for(user: &gr_windows_sid::Sid) -> String {
    format!("O:{user}D:P(A;;GA;;;{user})")
}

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
    /// The pipe.
    listener: interprocess::os::windows::named_pipe::tokio::PipeListener<
        interprocess::os::windows::named_pipe::pipe_mode::Bytes,
        interprocess::os::windows::named_pipe::pipe_mode::Bytes,
    >,
}

impl Listener {
    /// Listens on the pipe for the endpoint at `path`, as its first instance: a pipe of that
    /// name that is there already is somebody else's.
    pub async fn bind(path: &std::path::Path) -> Result<Self, crate::BindError> {
        let failed = |error| crate::BindError::Io {
            path: path.to_owned(),
            error,
        };
        let name = widestring::U16CString::from_os_str(pipe_name(path)).map_err(|error| {
            failed(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
        })?;
        let user = gr_windows_sid::current_user().map_err(failed)?;
        let only_user = widestring::U16CString::from_str(only_for(&user)).map_err(|error| {
            failed(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
        })?;
        let only_user =
            interprocess::os::windows::security_descriptor::SecurityDescriptor::deserialize(
                only_user.as_ucstr(),
            )
            .map_err(failed)?;
        let listener = interprocess::os::windows::named_pipe::PipeListenerOptions::new()
            .path(name.as_ucstr())
            .security_descriptor(Some(only_user))
            .create_tokio_duplex::<interprocess::os::windows::named_pipe::pipe_mode::Bytes>()
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    crate::BindError::InUse(path.to_owned())
                } else {
                    failed(error)
                }
            })?;
        Ok(Self { listener })
    }

    /// The next connection.
    pub async fn accept(&mut self) -> ServerStream {
        loop {
            match self.listener.accept().await {
                Ok(stream) => return stream,
                Err(error) => {
                    tracing::warn!("accepting a control connection: {error}");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }
}

/// Connects to the pipe for the endpoint at `path`, which has to be this user's own: a pipe
/// that another user made under the name isn't spoken to.
pub async fn connect(path: &std::path::Path) -> std::io::Result<ClientStream> {
    let name = pipe_name(path);
    let mut tries = 0;
    let pipe = loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(&name) {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < BUSY_RETRIES => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            opened => break opened?,
        }
    };
    let owner = gr_windows_sid::owner(std::os::windows::io::AsHandle::as_handle(&pipe))?;
    let user = gr_windows_sid::current_user()?;
    if owner != user {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("the pipe belongs to another user ({owner}), not to this one ({user})"),
        ));
    }
    Ok(pipe)
}

/// Removes nothing: a pipe is gone with its last instance.
pub fn remove(_path: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}
