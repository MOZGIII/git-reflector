//! A fake upstream: an SSH server that runs whatever a test scripts instead of git.

/// How the upstream answers a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginReply {
    /// It takes any key.
    Accept,

    /// It takes this key only.
    Only(ssh_key::public::KeyData),

    /// It turns every key down.
    Reject,

    /// It never answers.
    Never,
}

/// How the upstream answers a command before its script runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecReply {
    /// It runs it.
    Run,

    /// It refuses to.
    Refuse,

    /// It never answers.
    Never,
}

/// A command the reflector ran on the upstream, for a script to act on.
pub struct RunningCommand {
    /// The command, as the reflector sent it.
    pub command: String,

    /// The channel the command runs on.
    channel: russh::Channel<russh::server::Msg>,

    /// Where what the reflector sends is kept, for the test.
    received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl RunningCommand {
    /// Sends `data` to the reflector, as the command's output.
    pub async fn send(&self, data: impl AsRef<[u8]>) {
        let _ = self.channel.data_bytes(data.as_ref().to_vec()).await;
    }

    /// Reads what the reflector sends until it sends EOF or closes the channel.
    pub async fn read_to_eof(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        while let Some(message) = self.channel.wait().await {
            match message {
                russh::ChannelMsg::Data { data: chunk } => {
                    self.keep(&chunk);
                    data.extend_from_slice(&chunk);
                }
                russh::ChannelMsg::Eof | russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        data
    }

    /// Ends the command with exit status `status`.
    pub async fn exit(self, status: u32) {
        let _ = self.channel.exit_status(status).await;
        let _ = self.channel.eof().await;
        let _ = self.channel.close().await;
    }

    /// Ends the command with exit status `status`, and closes its channel only `wait` after
    /// it said so, as an upstream whose close is held up on the way does.
    pub async fn exit_and_close_after(self, status: u32, wait: std::time::Duration) {
        let _ = self.channel.exit_status(status).await;
        let _ = self.channel.eof().await;
        tokio::time::sleep(wait).await;
        let _ = self.channel.close().await;
    }

    /// Ends the command without an exit status, as an upstream that breaks down does.
    pub async fn close_without_status(self) {
        let _ = self.channel.close().await;
    }

    /// Keeps the command running forever, reading and keeping what the reflector sends, EOF or
    /// not, as an upstream that ignores EOF does.
    pub async fn hang(mut self) {
        while let Some(message) = self.channel.wait().await {
            if let russh::ChannelMsg::Data { data } = message {
                self.keep(&data);
            }
        }
        std::future::pending::<()>().await;
    }

    /// Keeps `data` as received.
    fn keep(&self, data: &[u8]) {
        self.received
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(data);
    }
}

/// The script for each command.
type Script = std::sync::Arc<
    dyn Fn(RunningCommand) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync,
>;

/// A fake upstream SSH server on a port of its own.
pub struct FakeUpstream {
    /// Where it listens.
    pub addr: std::net::SocketAddr,

    /// Its host key, of Ed25519.
    pub host_key: ssh_key::PublicKey,

    /// Its other host key, of ML-DSA-44 with Ed25519: a host has keys of more than one type.
    pub post_quantum_host_key: ssh_key::PublicKey,

    /// The commands it was asked to run, in order.
    commands: std::sync::Arc<std::sync::Mutex<Vec<String>>>,

    /// Everything the reflector sent to its commands.
    received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,

    /// The environment variables the reflector set, as names and values, in order.
    variables: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,

    /// Its accept loop.
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeUpstream {
    /// Starts an upstream that answers logins as `login` says and commands as `reply` says,
    /// and runs `script` for each command it runs.
    pub async fn start<Future, ScriptFn>(
        login: LoginReply,
        reply: ExecReply,
        script: ScriptFn,
    ) -> Self
    where
        ScriptFn: Fn(RunningCommand) -> Future + Send + Sync + 'static,
        Future: std::future::Future<Output = ()> + Send + 'static,
    {
        let host_key = crate::keys::generate();
        let public = host_key.public_key().clone();
        let post_quantum_host_key = crate::keys::generate_post_quantum();
        let post_quantum_public = post_quantum_host_key.public_key().clone();
        let mut config = russh::server::Config::default();
        config.methods = russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]);
        config.keys = vec![host_key, post_quantum_host_key];
        config.auth_rejection_time = std::time::Duration::ZERO;
        config.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
        let config = std::sync::Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binding the fake upstream");
        let addr = listener.local_addr().expect("the fake upstream's address");
        let commands = std::sync::Arc::default();
        let received = std::sync::Arc::default();
        let variables = std::sync::Arc::default();
        let script: Script = std::sync::Arc::new(move |running| Box::pin(script(running)));
        let task = tokio::spawn({
            let commands = std::sync::Arc::clone(&commands);
            let received = std::sync::Arc::clone(&received);
            let variables = std::sync::Arc::clone(&variables);
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    // Without this, small packets wait on the other end's delayed
                    // acknowledgements, tens of milliseconds a request.
                    let _ = stream.set_nodelay(true);
                    let session = Session {
                        login: login.clone(),
                        reply,
                        script: std::sync::Arc::clone(&script),
                        channels: std::collections::HashMap::new(),
                        commands: std::sync::Arc::clone(&commands),
                        received: std::sync::Arc::clone(&received),
                        variables: std::sync::Arc::clone(&variables),
                    };
                    let config = std::sync::Arc::clone(&config);
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, stream, session).await
                        {
                            let _ = session.await;
                        }
                    });
                }
            }
        });
        Self {
            addr,
            host_key: public,
            post_quantum_host_key: post_quantum_public,
            commands,
            received,
            variables,
            task,
        }
    }

    /// The commands it was asked to run so far.
    pub fn commands(&self) -> Vec<String> {
        self.commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The environment variables the reflector set so far, as names and values.
    pub fn variables(&self) -> Vec<(String, String)> {
        self.variables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Everything the reflector sent to its commands so far.
    pub fn received(&self) -> Vec<u8> {
        self.received
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// One connection to the fake upstream.
struct Session {
    /// How it answers a login.
    login: LoginReply,

    /// How it answers a command.
    reply: ExecReply,

    /// What runs for each command.
    script: Script,

    /// Channels opened and not given a command yet.
    channels: std::collections::HashMap<russh::ChannelId, russh::Channel<russh::server::Msg>>,

    /// The upstream's record of commands.
    commands: std::sync::Arc<std::sync::Mutex<Vec<String>>>,

    /// The upstream's record of what it received.
    received: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,

    /// The upstream's record of the environment variables set.
    variables: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

impl russh::server::Handler for Session {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        match &self.login {
            LoginReply::Accept => Ok(russh::server::Auth::Accept),
            LoginReply::Only(only) if key.public_key.key_data() == only => {
                Ok(russh::server::Auth::Accept)
            }
            LoginReply::Only(_) => Ok(russh::server::Auth::reject()),
            LoginReply::Reject => Ok(russh::server::Auth::reject()),
            LoginReply::Never => std::future::pending().await,
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: russh::ChannelId,
        name: &str,
        value: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.variables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((name.to_owned(), value.to_owned()));
        session.channel_success(channel)
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let Some(open) = self.channels.remove(&channel) else {
            return session.channel_failure(channel);
        };
        let command = String::from_utf8_lossy(data).into_owned();
        self.commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(command.clone());
        match self.reply {
            ExecReply::Refuse => session.channel_failure(channel),
            ExecReply::Never => std::future::pending().await,
            ExecReply::Run => {
                session.channel_success(channel)?;
                let running = RunningCommand {
                    command,
                    channel: open,
                    received: std::sync::Arc::clone(&self.received),
                };
                tokio::spawn((self.script)(running));
                Ok(())
            }
        }
    }
}
