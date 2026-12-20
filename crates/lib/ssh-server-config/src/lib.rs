//! What the SSH server works from, taken from a checked configuration.

/// The setup for a server under `config`, with `key_files` and `known_hosts` as the files the
/// configuration names hold them.
pub fn setup(
    config: &gr_config::Config,
    key_files: gr_ssh_client::KeyFiles,
    known_hosts: Option<std::sync::Arc<gr_ssh_client::KnownHosts>>,
) -> gr_ssh_server::Setup {
    // One chain for every rule that names it, as in the configuration.
    let chains: std::collections::BTreeMap<_, _> = config
        .credentials
        .iter()
        .map(|(name, chain)| {
            let chain = gr_ssh_server::CredentialChain {
                name: name.to_string(),
                credentials: chain.credentials.clone(),
            };
            (name, std::sync::Arc::new(chain))
        })
        .collect();
    let policy = config.policy.map_credentials(|chain| {
        let shared = chains.get(&chain.name).map(std::sync::Arc::clone);
        // A rule's chain is one of the configuration's; a chain from elsewhere stands alone.
        shared.unwrap_or_else(|| {
            std::sync::Arc::new(gr_ssh_server::CredentialChain {
                name: chain.name.to_string(),
                credentials: chain.credentials.clone(),
            })
        })
    });
    gr_ssh_server::Setup {
        policy,
        key_exchange: config.key_exchange,
        pinned_host_keys: config.upstream_host_keys.clone(),
        known_hosts,
        agent: config.agent.clone(),
        key_files,
        upstream_timeout: config.limits.upstream_timeout,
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
