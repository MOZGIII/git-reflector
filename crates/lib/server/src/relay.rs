//! Deciding a request, and relaying an allowed one to the upstream.

/// A command a logged-in client asked to run.
pub struct Request<L> {
    /// The client's channel.
    pub client: russh::Channel<russh::server::Msg>,

    /// What the client's connection works from.
    pub setup: std::sync::Arc<crate::Setup>,

    /// The audit entry to fill in.
    pub entry: gr_audit::Entry,

    /// The identity the client logged in as.
    pub identity: gr_policy::IdentityName,

    /// The command, as the client sent it.
    pub command: String,

    /// The `GIT_PROTOCOL` the client asked for.
    pub git_protocol: Option<crate::GitProtocol>,

    /// How the server is told to stop.
    pub shutdown: crate::ShutdownTokens,

    /// Where the audit entry goes.
    pub audit: L,
}

/// How long the client gets to acknowledge the end of its channel.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Why a request in progress was cut off.
const ABORTED: &str = "the reflector is shutting down; the request was cut off";

/// What an allowed request does.
struct Plan {
    /// The git service to run upstream.
    service: crate::GitService,

    /// The upstream repository.
    repo: gr_repo::Url,

    /// The credentials to log in to the upstream with, in order.
    credentials: std::sync::Arc<gr_config::CredentialChain>,

    /// How the client's data goes upstream.
    client_data: ClientData,
}

/// How a request's data from the client goes upstream.
enum ClientData {
    /// A fetch's: as it comes.
    Fetch,

    /// A push's that may change any ref: as it comes.
    UncheckedPush,

    /// A push's whose ref updates these rules check: held back until they are.
    CheckedPush(gr_policy::PushRules),
}

/// Decides `request`, relays it if allowed, and records it in the audit log.
pub async fn handle<L: gr_audit::Log>(request: Request<L>) {
    let Request {
        client,
        setup,
        mut entry,
        identity,
        command,
        git_protocol,
        shutdown,
        audit,
    } = request;
    if shutdown.is_stopping() {
        let reason = "the reflector is shutting down".to_owned();
        mark_denied(&mut entry, reason.clone());
        record(&audit, entry).await;
        crate::refuse(&client, reason).await;
        return;
    }
    match decide(&setup.config, &identity, &command, &mut entry) {
        Ok(plan) => {
            relay(
                client,
                &setup,
                &audit,
                entry,
                plan,
                git_protocol,
                &shutdown.abort,
            )
            .await;
        }
        Err(refusal) => {
            mark_denied(&mut entry, refusal.to_string());
            record(&audit, entry).await;
            crate::refuse(&client, format!("access denied: {refusal}")).await;
        }
    }
}

/// Marks `entry` as refused for `reason`.
fn mark_denied(entry: &mut gr_audit::Entry, reason: String) {
    entry.outcome = gr_audit::Outcome::Deny { reason };
    entry.exit_status = Some(1);
}

/// Why a request is refused.
#[derive(Debug, thiserror::Error)]
enum RefusalError {
    /// The command isn't one the reflector runs.
    #[error(transparent)]
    Command(#[from] crate::CommandError),

    /// The request path names no repository.
    #[error(transparent)]
    Resolve(#[from] gr_policy::ResolveError),

    /// No rule lets the identity fetch from the repository.
    #[error(transparent)]
    Read(#[from] gr_policy::NoRuleError),

    /// No rule lets the identity push to the repository.
    #[error(transparent)]
    Write(#[from] gr_policy::AuthorizeWriteError),
}

/// Checks `command` from `identity` against the policy, noting in `entry` what it finds.
/// Returns what to do, or why not.
fn decide(
    config: &gr_config::Config,
    identity: &gr_policy::IdentityName,
    command: &str,
    entry: &mut gr_audit::Entry,
) -> Result<Plan, RefusalError> {
    let command: crate::Command = command.parse()?;
    entry.service = Some(command.service.to_string());
    let repo = config.policy.resolve(command.path.as_str())?;
    entry.url = Some(repo.to_string());
    let (index, credential, client_data) = if command.service.writes() {
        let grant = config.policy.authorize_write(identity, &repo)?;
        let client_data = if grant.push.restricts() {
            ClientData::CheckedPush(grant.push.clone())
        } else {
            ClientData::UncheckedPush
        };
        (grant.index, &grant.rule.upstream_credential, client_data)
    } else {
        let grant = config.policy.authorize_read(identity, &repo)?;
        (
            grant.index,
            &grant.rule.upstream_credential,
            ClientData::Fetch,
        )
    };
    entry.rule = Some(gr_audit::AppliedRule {
        repository_rule: index,
        upstream_credential: credential.name.to_string(),
        upstream_credential_index: None,
    });
    Ok(Plan {
        service: command.service,
        repo,
        credentials: std::sync::Arc::clone(credential),
        client_data,
    })
}

/// Writes `entry` to the log, and to `audit`.
async fn record<L: gr_audit::Log>(audit: &L, entry: gr_audit::Entry) {
    tracing::info!(target: "audit", "{}", entry.to_line());
    audit.append(entry).await;
}

/// Runs `plan` upstream and copies data both ways until the upstream is done, checking a push
/// against its limits on the way.
async fn relay<L: gr_audit::Log>(
    client: russh::Channel<russh::server::Msg>,
    setup: &crate::Setup,
    audit: &L,
    mut entry: gr_audit::Entry,
    plan: Plan,
    git_protocol: Option<crate::GitProtocol>,
    abort: &tokio_util::sync::CancellationToken,
) {
    let target = gr_upstream::Target {
        address: &plan.repo.address,
        host_key_trust: gr_upstream::HostKeyTrust::choose(
            setup.config.pinned_keys(&plan.repo.address),
            setup.known_hosts.as_ref(),
        ),
        agent: setup.config.agent.as_ref(),
        key_exchange: setup.config.key_exchange,
    };
    let connecting = gr_upstream::connect(target, &plan.credentials.credentials, &setup.key_files);
    let connected = tokio::select! {
        connected = connecting => connected,
        () = abort.cancelled() => {
            mark_failed(&mut entry, ABORTED.to_owned());
            record(audit, entry).await;
            crate::refuse(&client, ABORTED.to_owned()).await;
            return;
        }
    };
    let upstream = match connected {
        Ok(upstream) => upstream,
        Err(error) => {
            tracing::warn!("upstream {}: {error}", plan.repo);
            mark_failed(&mut entry, error.to_string());
            record(audit, entry).await;
            crate::refuse(&client, format!("upstream error: {error}")).await;
            return;
        }
    };
    let command = format!("{} '{}'", plan.service, plan.repo.upstream_path());
    let channel = match upstream
        .exec(
            &command,
            git_protocol.as_ref().map(crate::GitProtocol::as_str),
        )
        .await
    {
        Ok(channel) => channel,
        Err(error) => {
            mark_failed(&mut entry, format!("running {command}: {error}"));
            record(audit, entry).await;
            crate::refuse(&client, "the upstream refused the request".to_owned()).await;
            upstream.disconnect().await;
            return;
        }
    };
    if let Some(rule) = &mut entry.rule {
        rule.upstream_credential_index = Some(upstream.credential_index);
    }
    entry.outcome = gr_audit::Outcome::Allow;

    let (mut up_rx, up_tx) = channel.split();
    let (mut client_rx, client_tx) = client.split();
    // The refs a push updates, as far as the inspector got; shared with the upward copy, which
    // may still be running when the downward one ends the relay.
    let refs = std::sync::Mutex::new(Vec::new());

    // Upstream to client, until the upstream closes. Returns its exit status.
    let down = async {
        let mut status = None;
        while let Some(msg) = up_rx.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    if client_tx.data_bytes(data).await.is_err() {
                        break;
                    }
                }
                russh::ChannelMsg::ExtendedData { data, ext } => {
                    // Lost stderr output is no reason to stop the transfer.
                    let _ = client_tx.extended_data_bytes(ext, data).await;
                }
                russh::ChannelMsg::Eof => {
                    let _ = client_tx.eof().await;
                }
                russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        status
    };

    // Client to upstream, until the client closes, with a push held back until its ref
    // updates are checked.
    let up = async {
        let mut inspector = gr_push::Inspector::default();
        while let Some(msg) = client_rx.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    let out = match &plan.client_data {
                        ClientData::CheckedPush(rules) => {
                            let out = inspector.feed(&data, rules);
                            if let Ok(mut refs) = refs.lock() {
                                inspector.refs().clone_into(&mut refs);
                            }
                            out?
                        }
                        ClientData::Fetch | ClientData::UncheckedPush => data.to_vec(),
                    };
                    if !out.is_empty() && up_tx.data_bytes(out).await.is_err() {
                        break;
                    }
                }
                russh::ChannelMsg::Eof => {
                    let held = std::mem::take(&mut inspector).finish();
                    if !held.is_empty() {
                        let _ = up_tx.data_bytes(held).await;
                    }
                    let _ = up_tx.eof().await;
                }
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok::<(), gr_push::InspectError>(())
    };

    tokio::pin!(down);
    tokio::pin!(up);
    let mut up_done = false;
    let status = loop {
        tokio::select! {
            status = &mut down => break status,
            () = abort.cancelled() => {
                // Nothing more goes either way; a push cut off mid-pack leaves the upstream
                // without the update.
                let _ = up_tx.close().await;
                let message = format!("git-reflector: {ABORTED}\n");
                let _ = client_tx.extended_data_bytes(1, message.into_bytes()).await;
                mark_failed(&mut entry, ABORTED.to_owned());
                break Some(1);
            }
            result = &mut up, if !up_done => {
                up_done = true;
                if let Err(error) = result {
                    // Nothing of the push has gone upstream; dropping the channel discards it.
                    let _ = up_tx.close().await;
                    let message = format!("git-reflector: access denied: {error}\n");
                    let _ = client_tx.extended_data_bytes(1, message.into_bytes()).await;
                    mark_denied(&mut entry, error.to_string());
                    break Some(1);
                }
            }
        }
    };

    entry.refs = refs
        .lock()
        .map(|refs| refs.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    let status = status.unwrap_or(match entry.outcome {
        gr_audit::Outcome::Allow => 0,
        gr_audit::Outcome::Pending
        | gr_audit::Outcome::Deny { .. }
        | gr_audit::Outcome::Error { .. } => 1,
    });
    entry.exit_status = Some(status);
    // The client may have gone; the record below is what matters then.
    let _ = client_tx.exit_status(status).await;
    let _ = client_tx.eof().await;
    let _ = client_tx.close().await;
    // The client answers the close once it has everything sent before it. Until then the
    // session must stay up: a disconnect can overtake what is still on its way.
    if !up_done {
        let _ = tokio::time::timeout(CLOSE_GRACE, &mut up).await;
    }
    upstream.disconnect().await;
    record(audit, entry).await;
}

/// Marks `entry` as failed for `reason`.
fn mark_failed(entry: &mut gr_audit::Entry, reason: String) {
    entry.outcome = gr_audit::Outcome::Error { reason };
    entry.exit_status = Some(1);
}
