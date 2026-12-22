//! Bringup for the SSH server: from a checked configuration to a server that runs.

pub mod host_keys;

use mitsein::prelude::*;

/// What a server works from under `config`, whose paths lead where `bases` say, with
/// `key_files` and `known_hosts` as the files it names hold them. A configuration whose rules
/// name what it doesn't have gives none.
pub fn params(
    config: &gr_config::Config,
    bases: &gr_config::Bases,
    key_files: gr_ssh_client::KeyFiles,
    known_hosts: Option<std::sync::Arc<gr_ssh_client::KnownHosts>>,
) -> Result<gr_ssh_server::Params, gr_policy_bringup::Error> {
    // One chain for every rule that names it.
    let chains: std::collections::BTreeMap<_, _> =
        gr_ssh_client_bringup::credential_lists(config, bases)
            .into_iter()
            .map(|(name, credentials)| {
                let chain = gr_ssh_server::CredentialChain {
                    name: name.to_string(),
                    credentials,
                };
                (name, std::sync::Arc::new(chain))
            })
            .collect();
    let policy = gr_policy_bringup::policy(config, |name| chains.get(name).cloned())?;
    let pinned_host_keys = pinned_host_keys(config);
    Ok(gr_ssh_server::Params {
        policy,
        key_exchange: match config.key_exchange {
            gr_config::KeyExchange::PostQuantumFirst => {
                gr_ssh_core::KeyExchangePolicy::PostQuantumFirst
            }
            gr_config::KeyExchange::PostQuantumOnly => {
                gr_ssh_core::KeyExchangePolicy::PostQuantumOnly
            }
        },
        pinned_host_keys,
        known_hosts,
        agent: config
            .agent
            .as_ref()
            .map(|agent| agent_location(agent, bases)),
        key_files,
        upstream_timeout: config.limits.upstream_timeout_seconds.duration(),
    })
}

/// The SSH host keys `config` pins for upstream hosts, by host, or host and port. A host with
/// no keys said is one nothing is pinned for.
pub fn pinned_host_keys(
    config: &gr_config::Config,
) -> std::collections::HashMap<gr_repo_url::HostSelector, Vec1<ssh_key::public::KeyData>> {
    let pinned = config.hosts.iter().filter_map(|(host, keys)| {
        let keys: Vec<_> = keys.iter().map(|key| key.key_data().clone()).collect();
        Some((host.clone(), Vec1::try_from(keys).ok()?))
    });
    pinned.collect()
}

/// Where the agent `agent` names is, with paths leading where `bases` say.
pub fn agent_location(
    agent: &gr_config::Agent,
    bases: &gr_config::Bases,
) -> gr_ssh_client_core::AgentLocation {
    match agent {
        gr_config::Agent::Pageant => gr_ssh_client_core::AgentLocation::Pageant,
        gr_config::Agent::Path(path) => {
            gr_ssh_client_core::AgentLocation::Path(bases.resolve(path))
        }
    }
}

/// The server's limits under `limits`.
pub fn limits(limits: &gr_config::Limits) -> gr_ssh_server::Limits {
    gr_ssh_server::Limits {
        connections: limits.connections.get(),
        connections_per_identity: limits.connections_per_identity.get(),
        login_timeout: limits.login_timeout_seconds.duration(),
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
