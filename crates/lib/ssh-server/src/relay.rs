//! Deciding a request, and relaying an allowed one to the upstream.

/// A command a logged-in client asked to run.
pub struct Request<L> {
    /// The client's channel.
    pub client: russh::Channel<russh::server::Msg>,

    /// The channel's place among its connection's open channels, held until the request ends.
    pub place: tokio::sync::OwnedSemaphorePermit,

    /// The setup the command runs under.
    pub setup: std::sync::Arc<crate::Setup>,

    /// The audit entry to fill in.
    pub entry: gr_audit_log::Entry,

    /// The identity the client logged in as.
    pub identity: gr_policy::IdentityName,

    /// The command, as the client sent it.
    pub command: String,

    /// The `GIT_PROTOCOL` the client asked for.
    pub git_protocol: Option<crate::command::GitProtocol>,

    /// How the server is told to stop.
    pub shutdown: crate::ShutdownTokens,

    /// Where the audit entry goes.
    pub audit: L,
}

/// How long the client gets to acknowledge the end of its channel, and how long any last
/// message to either side may take.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// What the client sees when the upstream can't be reached or logged in to. It leaves out why.
const UPSTREAM_UNREACHED_MESSAGE: &str = "the reflector couldn't reach the upstream repository";

/// How the upstream's side of a request ended.
enum UpstreamEnd {
    /// It sent an exit status.
    Exited(u32),

    /// It closed the channel, or the connection went, without an exit status.
    Vanished,

    /// The client went away while the upstream was still sending.
    ClientGone,
}

/// How the client's side of a request ended, when it ended first.
enum ClientEnd {
    /// The client closed its channel, or went away.
    Closed,

    /// The upstream stopped taking what the client sends.
    UpstreamGone,
}

/// What the client sees when the upstream ends a request without finishing it.
const UPSTREAM_UNFINISHED_MESSAGE: &str =
    "git-reflector: the upstream ended the request unfinished\n";

/// The audit reason for a request the upstream ended without finishing it.
const UPSTREAM_VANISHED_REASON: &str = "the upstream ended the request without an exit status";

/// Why a request in progress was cut off.
const ABORTED_REASON: &str = "the reflector is shutting down; the request was cut off";

/// What an allowed request does.
struct Plan {
    /// The git service to run upstream, with what the policy holds it to.
    service: AllowedService,

    /// The upstream repository.
    repo: gr_repo_url::Url,

    /// The credentials to log in to the upstream with, in order.
    credentials: std::sync::Arc<gr_config::credential::Chain>,
}

/// A git service the policy lets a request run, with what the policy holds it to.
enum AllowedService {
    /// `git-upload-pack`, which reads.
    UploadPack,

    /// `git-upload-archive`, which reads.
    UploadArchive,

    /// `git-receive-pack`, with the ref updates these rules allow.
    ReceivePack {
        /// The rules every ref update of the push is checked against.
        push_rules: gr_policy::access::PushRules,
    },
}

impl AllowedService {
    /// The service to run upstream.
    fn service(&self) -> crate::command::GitService {
        match self {
            Self::UploadPack => crate::command::GitService::UploadPack,
            Self::UploadArchive => crate::command::GitService::UploadArchive,
            Self::ReceivePack { .. } => crate::command::GitService::ReceivePack,
        }
    }
}

/// Decides `request`, relays it if allowed, and records it in the audit log.
pub async fn handle<L: gr_audit_log::Log>(request: Request<L>) {
    let Request {
        client,
        place: _place,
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
fn mark_denied(entry: &mut gr_audit_log::Entry, reason: String) {
    entry.outcome = gr_audit_log::Outcome::Deny { reason };
    entry.exit_status = Some(1);
}

/// Why a request is refused.
#[derive(Debug, thiserror::Error)]
enum RefusalError {
    /// The command isn't one the reflector runs.
    #[error(transparent)]
    Command(#[from] crate::command::ParseError),

    /// The request path names no repository.
    #[error(transparent)]
    Resolve(#[from] gr_policy::rewrite::ResolveError),

    /// No rule lets the identity fetch from the repository.
    #[error(transparent)]
    Read(#[from] gr_policy::NoRuleError),

    /// No rule lets the identity push to the repository.
    #[error(transparent)]
    Write(#[from] gr_policy::AuthorizeWriteError),
}

/// Checks `command` from `identity` against the policy, noting in `entry` what it finds.
fn decide(
    config: &gr_config::Config,
    identity: &gr_policy::IdentityName,
    command: &str,
    entry: &mut gr_audit_log::Entry,
) -> Result<Plan, RefusalError> {
    let command: crate::Command = command.parse()?;
    entry.service = Some(command.service.to_string());
    let repo = config.policy.resolve(command.path.as_str())?;
    entry.url = Some(repo.exact_spelling());
    let read = |service| {
        let grant = config.policy.authorize_read(identity, &repo)?;
        Ok::<_, RefusalError>((grant.index, &grant.rule.upstream_credential, service))
    };
    let (index, credential, service) = match command.service {
        crate::command::GitService::UploadPack => read(AllowedService::UploadPack)?,
        crate::command::GitService::UploadArchive => read(AllowedService::UploadArchive)?,
        crate::command::GitService::ReceivePack => {
            let grant = config.policy.authorize_write(identity, &repo)?;
            let service = AllowedService::ReceivePack {
                push_rules: grant.push.clone(),
            };
            (grant.index, &grant.rule.upstream_credential, service)
        }
    };
    entry.rule = Some(gr_audit_log::AppliedRule {
        repository_rule: index,
        upstream_credential: credential.name.to_string(),
        upstream_credential_index: None,
    });
    Ok(Plan {
        service,
        repo,
        credentials: std::sync::Arc::clone(credential),
    })
}

/// Records `entry`, finished, in the reflector's log and in `audit`.
async fn record<L: gr_audit_log::Log>(audit: &L, entry: gr_audit_log::Entry) {
    tracing::info!(target: "audit", "{}", entry.to_line());
    audit.append(entry).await;
}

/// Runs `plan` upstream and copies data both ways until the upstream is done, checking a push
/// against its limits on the way.
async fn relay<L: gr_audit_log::Log>(
    client: russh::Channel<russh::server::Msg>,
    setup: &crate::Setup,
    audit: &L,
    mut entry: gr_audit_log::Entry,
    plan: Plan,
    git_protocol: Option<crate::command::GitProtocol>,
    abort: &tokio_util::sync::CancellationToken,
) {
    let target = gr_ssh_client::Target {
        address: &plan.repo.address,
        host_key_trust: gr_ssh_client::HostKeyTrust::choose(
            setup.config.pinned_keys(&plan.repo.address),
            setup.known_hosts.as_ref(),
        ),
        agent: setup.config.agent.as_ref(),
        key_exchange: setup.config.key_exchange,
        timeout: setup.config.limits.upstream_timeout,
    };
    let connecting =
        gr_ssh_client::connect(target, &plan.credentials.credentials, &setup.key_files);
    let connected = tokio::select! {
        connected = connecting => connected,
        () = abort.cancelled() => {
            mark_failed(&mut entry, ABORTED_REASON.to_owned());
            record(audit, entry).await;
            crate::refuse(&client, ABORTED_REASON.to_owned()).await;
            return;
        }
    };
    let upstream = match connected {
        Ok(upstream) => upstream,
        Err(error) => {
            tracing::warn!("upstream {}: {error}", plan.repo.exact_spelling());
            mark_failed(&mut entry, error.to_string());
            record(audit, entry).await;
            crate::refuse(&client, UPSTREAM_UNREACHED_MESSAGE.to_owned()).await;
            return;
        }
    };
    let command = format!("{} '{}'", plan.service.service(), plan.repo.upstream_path());
    let executing = tokio::time::timeout(
        setup.config.limits.upstream_timeout.get(),
        upstream.exec(
            &command,
            git_protocol
                .as_ref()
                .map(crate::command::GitProtocol::as_str),
        ),
    );
    let started = tokio::select! {
        started = executing => started,
        () = abort.cancelled() => {
            mark_failed(&mut entry, ABORTED_REASON.to_owned());
            record(audit, entry).await;
            crate::refuse(&client, ABORTED_REASON.to_owned()).await;
            within_grace(upstream.disconnect()).await;
            return;
        }
    };
    let channel = match started {
        Ok(Ok(channel)) => channel,
        Ok(Err(error)) => {
            mark_failed(&mut entry, format!("running {command}: {error}"));
            record(audit, entry).await;
            crate::refuse(&client, "the upstream refused the request".to_owned()).await;
            within_grace(upstream.disconnect()).await;
            return;
        }
        Err(_) => {
            mark_failed(&mut entry, format!("running {command}: timed out"));
            record(audit, entry).await;
            crate::refuse(&client, "the upstream didn't start the request".to_owned()).await;
            within_grace(upstream.disconnect()).await;
            return;
        }
    };
    if let Some(rule) = &mut entry.rule {
        rule.upstream_credential_index = Some(upstream.credential_index);
    }
    entry.outcome = gr_audit_log::Outcome::Allow;

    let (mut up_rx, up_tx) = channel.split();
    let (mut client_rx, client_tx) = client.split();
    // The refs a push updates, as far as the inspector got; shared with the upward copy, which
    // may still be running when the downward one ends the relay.
    let refs = std::sync::Mutex::new(Vec::new());

    // Upstream to client, until the upstream closes.
    let down = async {
        let mut status = None;
        while let Some(msg) = up_rx.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    if client_tx.data_bytes(data).await.is_err() {
                        return UpstreamEnd::ClientGone;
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
        status.map_or(UpstreamEnd::Vanished, UpstreamEnd::Exited)
    };

    // Client to upstream, until the client closes, with a push held back until its ref
    // updates are checked.
    let up = async {
        let mut inspector = gr_git_push_inspection::Inspector::default();
        while let Some(msg) = client_rx.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    let out = match &plan.service {
                        AllowedService::ReceivePack { push_rules: rules } => {
                            let out = inspector.feed(&data, rules);
                            // Only what this piece added: copying the whole list each time
                            // would cost a long list its length squared.
                            if let Ok(mut refs) = refs.lock()
                                && let Some(added) = inspector.refs().get(refs.len()..)
                            {
                                refs.extend_from_slice(added);
                            }
                            out?
                        }
                        AllowedService::UploadPack | AllowedService::UploadArchive => data.to_vec(),
                    };
                    if !out.is_empty() && up_tx.data_bytes(out).await.is_err() {
                        return Ok(ClientEnd::UpstreamGone);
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
        Ok::<ClientEnd, gr_git_push_inspection::Error>(ClientEnd::Closed)
    };

    tokio::pin!(down);
    tokio::pin!(up);
    let mut up_done = false;
    let status = tokio::select! {
        end = &mut down => match end {
            UpstreamEnd::Exited(status) => status,
            UpstreamEnd::Vanished => {
                let message = UPSTREAM_UNFINISHED_MESSAGE.as_bytes().to_vec();
                within_grace(client_tx.extended_data_bytes(1, message)).await;
                mark_failed(&mut entry, UPSTREAM_VANISHED_REASON.to_owned());
                1
            }
            UpstreamEnd::ClientGone => {
                within_grace(up_tx.close()).await;
                mark_failed(&mut entry, "the client went away".to_owned());
                1
            }
        },
        () = abort.cancelled() => {
            // Nothing more goes either way; a push cut off mid-pack leaves the upstream
            // without the update.
            within_grace(up_tx.close()).await;
            let message = format!("git-reflector: {ABORTED_REASON}\n");
            within_grace(client_tx.extended_data_bytes(1, message.into_bytes())).await;
            mark_failed(&mut entry, ABORTED_REASON.to_owned());
            1
        }
        result = &mut up => {
            up_done = true;
            match result {
                Err(error) => {
                    // Nothing of the push has gone upstream; dropping the channel discards
                    // it.
                    within_grace(up_tx.close()).await;
                    let message = format!("git-reflector: access denied: {error}\n");
                    within_grace(client_tx.extended_data_bytes(1, message.into_bytes())).await;
                    mark_denied(&mut entry, error.to_string());
                    1
                }
                // The client closed its channel before the upstream was done, so nobody
                // waits for the rest.
                Ok(ClientEnd::Closed) => {
                    within_grace(up_tx.close()).await;
                    mark_failed(&mut entry, "the client went away".to_owned());
                    1
                }
                Ok(ClientEnd::UpstreamGone) => {
                    let message = UPSTREAM_UNFINISHED_MESSAGE.as_bytes().to_vec();
                    within_grace(client_tx.extended_data_bytes(1, message)).await;
                    mark_failed(&mut entry, UPSTREAM_VANISHED_REASON.to_owned());
                    1
                }
            }
        }
    };

    entry.refs = refs
        .lock()
        .map(|refs| refs.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    entry.exit_status = Some(status);
    // The client may have gone; the record below is what matters then.
    within_grace(async {
        let _ = client_tx.exit_status(status).await;
        let _ = client_tx.eof().await;
        let _ = client_tx.close().await;
    })
    .await;
    // The client answers the close once it has everything sent before it. Until then the
    // session must stay up: a disconnect can overtake what is still on its way.
    if !up_done {
        within_grace(&mut up).await;
    }
    within_grace(upstream.disconnect()).await;
    record(audit, entry).await;
}

/// Waits for `future`, but no longer than [`CLOSE_GRACE`]: for a last message to a peer that
/// may have stopped reading.
async fn within_grace<F: Future>(future: F) {
    // Whether it got there or not, the request ends.
    let _ = tokio::time::timeout(CLOSE_GRACE, future).await;
}

/// Marks `entry` as failed for `reason`.
fn mark_failed(entry: &mut gr_audit_log::Entry, reason: String) {
    entry.outcome = gr_audit_log::Outcome::Error { reason };
    entry.exit_status = Some(1);
}
