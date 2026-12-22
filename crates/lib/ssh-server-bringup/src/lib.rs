//! Bringup for the SSH server: from a checked configuration to a server that runs.

pub mod host_keys;

use mitsein::prelude::*;

/// What a server works from under `config`, with `key_files` and `known_hosts` as the files it
/// names hold them.
pub fn params(
    config: &gr_config::Config,
    key_files: gr_ssh_client::KeyFiles,
    known_hosts: Option<std::sync::Arc<gr_ssh_client::KnownHosts>>,
) -> gr_ssh_server::Params {
    // One chain for every rule that names it, as in the configuration.
    let chains: std::collections::BTreeMap<_, _> = config
        .upstream_credentials
        .iter()
        .map(|(name, chain)| (name, std::sync::Arc::new(server_chain(chain))))
        .collect();
    let policy = config.policy().map_credentials(|chain| {
        let shared = chains.get(&chain.name).map(std::sync::Arc::clone);
        // A rule's chain is one of the configuration's; a chain from elsewhere stands alone.
        shared.unwrap_or_else(|| std::sync::Arc::new(server_chain(chain)))
    });
    // A host with no keys said is one nothing is pinned for.
    let pinned_host_keys = config
        .hosts
        .iter()
        .filter_map(|(host, keys)| {
            let keys: Vec<_> = keys.iter().map(|key| key.key_data().clone()).collect();
            Some((host.clone(), Vec1::try_from(keys).ok()?))
        })
        .collect();
    gr_ssh_server::Params {
        policy,
        key_exchange: config.key_exchange,
        pinned_host_keys,
        known_hosts,
        agent: config.agent.clone().map(Into::into),
        key_files,
        upstream_timeout: config.limits.upstream_timeout,
    }
}

/// The server's credential chain for the configuration's `chain`.
fn server_chain(chain: &gr_config::credential::Chain) -> gr_ssh_server::CredentialChain {
    gr_ssh_server::CredentialChain {
        name: chain.name.to_string(),
        credentials: chain.credentials.clone(),
    }
}

/// The server's limits under `limits`.
pub fn limits(limits: &gr_config::Limits) -> gr_ssh_server::Limits {
    gr_ssh_server::Limits {
        connections: limits.connections,
        connections_per_identity: limits.connections_per_identity,
        login_timeout: limits.login_timeout,
    }
}

/// A server that runs.
#[derive(Debug)]
pub struct Started {
    /// The address it listens on: the one asked for, with the port the system picked if that
    /// was 0.
    pub addr: std::net::SocketAddr,

    /// Where the server gets its parameters. New ones apply to the connections accepted after
    /// them.
    pub params: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Params>>,

    /// The server's task. It ends once the server was told to stop and every connection has
    /// ended.
    pub task: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// The server couldn't listen on its address.
#[derive(Debug, thiserror::Error)]
#[error("listening on {listen}: {error}")]
pub struct StartError {
    /// The address it was to listen on.
    pub listen: std::net::SocketAddr,

    /// What failed.
    pub error: std::io::Error,
}

/// Starts a server on `listen` that works from `params` within `limits`, shows clients
/// `host_keys`, reports to `reports`, and runs until `shutdown` says to stop.
pub async fn start<Log: gr_audit_log::Log>(
    params: gr_ssh_server::Params,
    limits: gr_ssh_server::Limits,
    host_keys: Vec1<ssh_key::PrivateKey>,
    listen: std::net::SocketAddr,
    reports: gr_ssh_server::Reports<Log>,
    shutdown: gr_ssh_server::ShutdownTokens,
) -> Result<Started, StartError> {
    let failed = |error| StartError { listen, error };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(failed)?;
    start_on(listener, params, limits, host_keys, reports, shutdown).map_err(failed)
}

/// Starts a server on `listener`, which is listened on already, as [`start`] starts one on an
/// address.
pub fn start_on<Log: gr_audit_log::Log>(
    listener: tokio::net::TcpListener,
    params: gr_ssh_server::Params,
    limits: gr_ssh_server::Limits,
    host_keys: Vec1<ssh_key::PrivateKey>,
    reports: gr_ssh_server::Reports<Log>,
    shutdown: gr_ssh_server::ShutdownTokens,
) -> std::io::Result<Started> {
    let addr = listener.local_addr()?;
    tracing::info!("listening on {addr}");
    let (params, params_updates) = tokio::sync::watch::channel(std::sync::Arc::new(params));
    let task = tokio::spawn(gr_ssh_server::serve_on(
        listener,
        params_updates,
        host_keys,
        limits,
        reports,
        shutdown,
    ));
    Ok(Started { addr, params, task })
}
