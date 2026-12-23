//! A client that logs in to the reflector, and can then do what stock `ssh` won't.

/// What a command sent back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandOutput {
    /// Everything it wrote to standard output.
    pub stdout: Vec<u8>,

    /// Everything it wrote to standard error.
    pub stderr: Vec<u8>,

    /// Its exit status, if it sent one.
    pub exit_status: Option<u32>,
}

impl CommandOutput {
    /// The standard error, as text.
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// A client's SSH connection to the reflector.
pub struct Client {
    /// The session, logged in, which channels are opened on.
    handle: russh::client::Handle<TrustAll>,
}

/// A client that takes any host key: the tests are about the reflector, not about trusting it.
struct TrustAll;

impl russh::client::Handler for TrustAll {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

impl Client {
    /// Whether the reflector at `addr` lets `key` log in.
    pub async fn logs_in(addr: std::net::SocketAddr, key: &ssh_key::PrivateKey) -> bool {
        let config = std::sync::Arc::new(russh::client::Config::default());
        let mut handle = russh::client::connect(config, addr, TrustAll)
            .await
            .expect("connecting to the reflector");
        let key = russh::keys::PrivateKeyWithHashAlg::new(std::sync::Arc::new(key.clone()), None);
        handle
            .authenticate_publickey("git", key)
            .await
            .expect("logging in to the reflector")
            .success()
    }

    /// Connects to the reflector at `addr` and logs in with `key`.
    ///
    /// # Panics
    ///
    /// If it can't connect or log in.
    pub async fn connect(addr: std::net::SocketAddr, key: &ssh_key::PrivateKey) -> Self {
        let mut config = russh::client::Config::default();
        config.nodelay = true;
        let config = std::sync::Arc::new(config);
        let mut handle = russh::client::connect(config, addr, TrustAll)
            .await
            .expect("connecting to the reflector");
        let key = russh::keys::PrivateKeyWithHashAlg::new(std::sync::Arc::new(key.clone()), None);
        let result = handle
            .authenticate_publickey("git", key)
            .await
            .expect("logging in to the reflector");
        assert!(result.success(), "the reflector turned the key down");
        Self { handle }
    }

    /// Opens a session channel.
    ///
    /// # Panics
    ///
    /// If the reflector refuses it.
    pub async fn channel(&self) -> russh::Channel<russh::client::Msg> {
        self.try_channel().await.expect("opening a channel")
    }

    /// Opens a session channel, or returns why the reflector refused it.
    pub async fn try_channel(&self) -> Result<russh::Channel<russh::client::Msg>, russh::Error> {
        self.handle.channel_open_session().await
    }

    /// Runs `command`, sends it `stdin` and EOF, and returns what it sent back.
    pub async fn run(&self, command: &str, stdin: &[u8]) -> CommandOutput {
        let mut channel = self.channel().await;
        channel
            .exec(true, command)
            .await
            .expect("sending the command");
        if !stdin.is_empty() {
            let _ = channel.data_bytes(stdin.to_vec()).await;
        }
        let _ = channel.eof().await;
        collect_output(&mut channel).await
    }

    /// Closes the connection at once, without closing its channels first, as a client that
    /// goes away does.
    pub async fn vanish(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// What `channel` sends back until it closes, waiting up to [`crate::WAIT_TIMEOUT`].
///
/// # Panics
///
/// If the channel doesn't close in time.
pub async fn collect_output(channel: &mut russh::Channel<russh::client::Msg>) -> CommandOutput {
    let mut output = CommandOutput::default();
    let reading = async {
        while let Some(message) = channel.wait().await {
            match message {
                russh::ChannelMsg::Data { data } => output.stdout.extend_from_slice(&data),
                russh::ChannelMsg::ExtendedData { data, .. } => {
                    output.stderr.extend_from_slice(&data);
                }
                russh::ChannelMsg::ExitStatus { exit_status } => {
                    output.exit_status = Some(exit_status);
                }
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(crate::WAIT_TIMEOUT.get(), reading)
        .await
        .expect("the channel didn't close in time");
    output
}
