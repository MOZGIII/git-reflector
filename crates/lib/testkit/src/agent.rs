//! A fake SSH agent, on a Unix socket of its own.

/// An SSH agent holding keys a test gives it, some of which it may refuse to sign with, as an
/// agent does for a key that needs a touch or a confirmation nobody gives.
pub struct FakeAgent {
    /// Its socket, for the configuration's `agent`.
    pub socket: std::path::PathBuf,

    /// The directory the socket is in.
    dir: std::path::PathBuf,

    /// The agent.
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What decides whether the agent signs.
#[derive(Clone)]
struct Signer {
    /// The keys it won't sign with.
    refused: std::sync::Arc<Vec<ssh_key::public::KeyData>>,
}

impl russh::keys::agent::server::Agent for Signer {
    fn confirm(
        self,
        key: std::sync::Arc<russh::keys::PrivateKey>,
    ) -> Box<dyn Future<Output = (Self, bool)> + Unpin + Send> {
        let signs = !self.refused.contains(key.public_key().key_data());
        Box::new(Box::pin(async move { (self, signs) }))
    }
}

impl FakeAgent {
    /// Starts an agent holding `keys`, which won't sign with those in `refused`.
    pub async fn start(keys: &[ssh_key::PrivateKey], refused: &[&ssh_key::PrivateKey]) -> Self {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("gr-testkit-agent-{}-{count}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("making the agent's directory");
        let socket = dir.join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("binding the agent");
        let connections = Box::pin(futures::stream::unfold(listener, |listener| async move {
            let accepted = listener.accept().await.map(|(stream, _)| stream);
            Some((accepted, listener))
        }));
        let signer = Signer {
            refused: std::sync::Arc::new(
                refused
                    .iter()
                    .map(|key| key.public_key().key_data().clone())
                    .collect(),
            ),
        };
        let task = tokio::spawn(async move {
            let _ = russh::keys::agent::server::serve(connections, signer).await;
        });
        let mut client = russh::keys::agent::client::AgentClient::connect_uds(&socket)
            .await
            .expect("connecting to the agent");
        for key in keys {
            // The agent asks whether to sign only for keys added as needing a confirmation.
            let needs_confirmation = refused
                .iter()
                .any(|refused| refused.public_key().key_data() == key.public_key().key_data());
            let constraints = if needs_confirmation {
                vec![russh::keys::agent::Constraint::Confirm]
            } else {
                Vec::new()
            };
            client
                .add_identity(key, &constraints)
                .await
                .expect("adding a key to the agent");
        }
        Self { socket, dir, task }
    }
}
