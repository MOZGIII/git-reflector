//! The real reflector, run in the test's process on a port of its own.

use mitsein::prelude::*;

/// The directory the test configurations' relative paths are relative to. Nothing is read
/// from it: the key files are handed over in memory.
pub const CONFIG_DIR: &str = "/gr-testkit";

/// The key files for a setup, from `(name, key)` pairs: `name` is the path the configuration
/// gives, relative to [`CONFIG_DIR`].
pub fn key_files<'a>(
    keys: impl IntoIterator<Item = (&'a str, &'a ssh_key::PrivateKey)>,
) -> gr_ssh_client::KeyFiles {
    keys.into_iter()
        .map(|(name, key)| {
            let path = std::path::Path::new(CONFIG_DIR).join(name);
            (path, std::sync::Arc::new(key.clone()))
        })
        .collect()
}

/// The setup a configuration in TOML gives, with `key_files` as its loaded key files.
///
/// # Panics
///
/// If the configuration isn't valid.
pub fn setup(config: &str, key_files: gr_ssh_client::KeyFiles) -> gr_ssh_server::Setup {
    setup_and_limits(config, key_files).0
}

/// As [`setup`], with the limits the configuration sets.
fn setup_and_limits(
    config: &str,
    key_files: gr_ssh_client::KeyFiles,
) -> (gr_ssh_server::Setup, gr_ssh_server::Limits) {
    let path = std::path::Path::new(CONFIG_DIR).join("config.toml");
    let config = gr_config_loader::load_text(&path, config)
        .unwrap_or_else(|error| panic!("the test configuration is invalid: {error}\n{config}"));
    let setup = gr_ssh_server_config::setup(&config, key_files, None);
    (setup, gr_ssh_server_config::limits(&config.limits))
}

/// A running reflector.
pub struct Reflector {
    /// Where it listens.
    pub addr: std::net::SocketAddr,

    /// Its host key.
    pub host_key: ssh_key::PublicKey,

    /// Its audit log.
    pub audit: crate::MemoryAuditLog,

    /// How it is told to stop.
    pub shutdown: gr_ssh_server::ShutdownTokens,

    /// Where its setup comes from, for reloads.
    setup: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Setup>>,

    /// The server.
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl Drop for Reflector {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Reflector {
    /// Starts a reflector with the configuration `config`, in TOML, and `key_files`.
    pub async fn start(config: &str, key_files: gr_ssh_client::KeyFiles) -> Self {
        let (setup, limits) = setup_and_limits(config, key_files);
        let host_key = crate::keys::generate();
        let public = host_key.public_key().clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binding the reflector");
        let addr = listener.local_addr().expect("the reflector's address");
        let audit = crate::MemoryAuditLog::default();
        let shutdown = gr_ssh_server::ShutdownTokens::default();
        let (sender, receiver) = tokio::sync::watch::channel(std::sync::Arc::new(setup));
        let task = tokio::spawn(gr_ssh_server::serve_on(
            listener,
            receiver,
            Vec1::from_one(host_key),
            limits,
            audit.clone(),
            shutdown.clone(),
        ));
        Self {
            addr,
            host_key: public,
            audit,
            shutdown,
            setup: sender,
            task: Some(task),
        }
    }

    /// Hands the reflector a new setup.
    pub fn reload(&self, config: &str, key_files: gr_ssh_client::KeyFiles) {
        self.setup
            .send_replace(std::sync::Arc::new(setup(config, key_files)));
    }

    /// Stops the reflector at once, cutting off transfers in progress, and waits up to `wait` for
    /// it to finish. Returns whether it did.
    pub async fn abort_within(&mut self, wait: std::time::Duration) -> bool {
        self.shutdown.abort.cancel();
        self.stop_within(wait).await
    }

    /// Stops the reflector gracefully, and waits up to `wait` for it to finish. Returns whether
    /// it did.
    pub async fn stop_within(&mut self, wait: std::time::Duration) -> bool {
        self.shutdown.drain.cancel();
        let Some(task) = self.task.take() else {
            return true;
        };
        tokio::time::timeout(wait, task).await.is_ok()
    }
}
