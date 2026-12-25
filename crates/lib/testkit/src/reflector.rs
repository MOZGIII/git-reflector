//! The real SSH server, brought up from a test configuration in the test's process, on a port
//! of its own.

use mitsein::prelude::*;

/// The directory the test configurations' relative paths are relative to. Nothing is read
/// from it: the key files are handed over in memory.
pub const CONFIG_DIR: &str = "/gr-testkit";

/// The key files for parameters, from `(name, key)` pairs: `name` is the path the configuration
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

/// The parameters a configuration in TOML gives, with `key_files` as its loaded key files.
///
/// # Panics
///
/// If the configuration isn't valid.
fn params(config: &str, key_files: gr_ssh_client::KeyFiles) -> gr_ssh_server::Params {
    params_and_limits(config, key_files).0
}

/// As [`params`], with the limits the configuration sets.
fn params_and_limits(
    config: &str,
    key_files: gr_ssh_client::KeyFiles,
) -> (gr_ssh_server::Params, gr_ssh_server::Limits) {
    let path = std::path::Path::new(CONFIG_DIR).join("config.toml");
    let invalid = |error: &dyn std::fmt::Display| -> ! {
        panic!("the test configuration is invalid: {error}\n{config}")
    };
    let loaded = gr_config_loader::load_text(&path, config).unwrap_or_else(|error| invalid(&error));
    let params = gr_ssh_server_bringup::params(&loaded.config, &loaded.bases, key_files, None)
        .unwrap_or_else(|error| invalid(&error));
    (params, gr_ssh_server_bringup::limits(&loaded.config.limits))
}

/// A running reflector.
pub struct Reflector {
    /// Where it listens.
    pub addr: std::net::SocketAddr,

    /// The public half of the host key it shows clients.
    pub host_key: ssh_key::PublicKey,

    /// The audit log it writes to, kept in memory for a test to read.
    pub audit: crate::MemoryAuditLog,

    /// The recorder that counts what it does, for a test to read.
    pub metrics: std::sync::Arc<gr_metrics_prometheus::Recorder>,

    /// Its state, as the control API shows it.
    pub state: std::sync::Arc<gr_control_store::Store>,

    /// Its transfers in progress, and what ends one.
    pub transfers: gr_control_transfers::Transfers,

    /// The keys it turned away for belonging to no identity.
    pub unknown_keys: std::sync::Arc<gr_control_unknown_keys::UnknownKeys>,

    /// The requests its access rules refused.
    pub access_refusals: std::sync::Arc<gr_control_access_refusals::AccessRefusals>,

    /// The requests that wait to be confirmed, and what answers one.
    pub prompts: gr_control_prompts::Prompts,

    /// How it is told to stop.
    pub shutdown: gr_ssh_server::ShutdownTokens,

    /// Where its parameters come from, for reloads.
    params: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Params>>,

    /// The server.
    task: Option<tokio::task::JoinHandle<()>>,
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
        let (params, limits) = params_and_limits(config, key_files);
        let host_key = crate::keys::generate();
        let public = host_key.public_key().clone();
        let audit = crate::MemoryAuditLog::default();
        let metrics = std::sync::Arc::new(gr_metrics_prometheus::Recorder::new(
            "0.0.0-test",
            std::time::SystemTime::now(),
        ));
        let state = std::sync::Arc::new(gr_control_store::Store::new(
            gr_control_state::InstanceId("test".to_owned()),
        ));
        let transfers = gr_control_transfers::Transfers::new(std::sync::Arc::clone(&state));
        let unknown_keys = std::sync::Arc::new(gr_control_unknown_keys::UnknownKeys::new(
            std::sync::Arc::clone(&state),
        ));
        let access_refusals = std::sync::Arc::new(gr_control_access_refusals::AccessRefusals::new(
            std::sync::Arc::clone(&state),
        ));
        let prompts =
            gr_control_prompts::Prompts::new(std::sync::Arc::clone(&state), crate::WAIT_TIMEOUT);
        let shutdown = gr_ssh_server::ShutdownTokens::default();
        let started = gr_ssh_server_bringup::start(
            params,
            limits,
            Vec1::from_one(host_key),
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            gr_ssh_server::Reports {
                audit: audit.clone(),
                metrics: std::sync::Arc::<gr_metrics_prometheus::Recorder>::clone(&metrics),
                activity: std::sync::Arc::new(transfers.clone()),
                unknown_keys: std::sync::Arc::<gr_control_unknown_keys::UnknownKeys>::clone(
                    &unknown_keys,
                ),
                access_refusals:
                    std::sync::Arc::<gr_control_access_refusals::AccessRefusals>::clone(
                        &access_refusals,
                    ),
                confirmations: std::sync::Arc::new(prompts.clone()),
            },
            shutdown.clone(),
        )
        .await
        .expect("starting the reflector");
        Self {
            addr: started.addr,
            host_key: public,
            audit,
            metrics,
            state,
            transfers,
            unknown_keys,
            access_refusals,
            prompts,
            shutdown,
            params: started.params,
            task: Some(started.task),
        }
    }

    /// Hands the reflector new parameters.
    pub fn reload(&self, config: &str, key_files: gr_ssh_client::KeyFiles) {
        self.params
            .send_replace(std::sync::Arc::new(params(config, key_files)));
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
