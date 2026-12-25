//! Deciding a request, and relaying an allowed one to the upstream.

/// A command a logged-in client asked to run.
pub struct Request<Log> {
    /// The client's channel.
    pub client: russh::Channel<russh::server::Msg>,

    /// The channel's place among its connection's open channels, held until the request ends.
    pub place: tokio::sync::OwnedSemaphorePermit,

    /// The parameters the command runs under.
    pub params: std::sync::Arc<crate::Params>,

    /// Where the parameters come from, as they change.
    pub current_params: tokio::sync::watch::Receiver<std::sync::Arc<crate::Params>>,

    /// The key the client logged in with.
    pub key: ssh_key::public::KeyData,

    /// When the command came in.
    pub received_at: std::time::SystemTime,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The identity the client logged in as.
    pub identity: gr_policy::IdentityName,

    /// The command, as the client sent it.
    pub command: String,

    /// The `GIT_PROTOCOL` the client asked for.
    pub git_protocol: Option<crate::command::GitProtocol>,

    /// How the server is told to stop.
    pub shutdown: crate::ShutdownTokens,

    /// Where the audit entry goes.
    pub audit: Log,

    /// What counts the request.
    pub metrics: std::sync::Arc<dyn crate::Metrics>,

    /// What is told of the request, if it becomes a transfer.
    pub activity: std::sync::Arc<dyn crate::Activity>,

    /// What is told of the request, if the access rules refuse it.
    pub access_refusals: std::sync::Arc<dyn crate::AccessRefusals>,

    /// What is asked before the request goes ahead, if its rule wants it confirmed.
    pub confirmations: std::sync::Arc<dyn crate::Confirmations>,
}

/// How long the client gets to acknowledge the end of its channel, and how long any last
/// message to either side may take.
const CLOSE_GRACE: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(2).unwrap();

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

/// Why a request in progress was cut off with the server.
const ABORTED_REASON: &str = "the reflector is shutting down; the request was cut off";

/// Why a request that was to be confirmed didn't go ahead: the answer was no.
const UNCONFIRMED_DENIED_REASON: &str = "the request was to be confirmed, and was denied";

/// Why a request that was to be confirmed didn't go ahead: no answer came in time.
const UNCONFIRMED_UNANSWERED_REASON: &str = "the request was to be confirmed, and nobody answered";

/// Why a request that was to be confirmed didn't go ahead: there was nobody to ask.
const UNCONFIRMED_NOBODY_REASON: &str =
    "the request needs to be confirmed, and nobody is there to ask";

/// Why a request that was confirmed didn't go ahead: the settings changed while it waited, and
/// it no longer leads to what was confirmed.
const UNCONFIRMED_CHANGED_REASON: &str =
    "the request was confirmed for a repository that the settings no longer lead it to";

/// Why a request that was to be confirmed didn't go ahead: its client went away.
const UNCONFIRMED_CLIENT_GONE_REASON: &str =
    "the request was to be confirmed, and its client went away first";

/// Why a request is refused once the server has begun to stop.
const STOPPING_REASON: &str = "the reflector is shutting down";

/// Why a request in progress was cut off on its own.
const TERMINATED_REASON: &str = "the request was terminated";

/// What an allowed request does.
struct Plan {
    /// The git service to run upstream, with what the policy holds it to.
    service: AllowedService,

    /// The upstream repository.
    repo: gr_repo_url::Url,

    /// The credentials to log in to the upstream with, in order.
    credentials: std::sync::Arc<crate::CredentialChain>,

    /// Whether someone is asked before the request goes ahead.
    confirm: bool,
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

/// What the audit log gets to know of every request, whatever becomes of it.
struct ReceivedRequest {
    /// When the command came in.
    at: std::time::SystemTime,

    /// The client's address.
    peer: std::net::SocketAddr,

    /// The identity the client logged in as.
    identity: gr_policy::IdentityName,

    /// The command, as the client sent it.
    command: String,
}

impl ReceivedRequest {
    /// The entry for the request, ended with `outcome`.
    fn ended(self, outcome: gr_audit_log::Outcome) -> gr_audit_log::Entry {
        gr_audit_log::Entry::new(self.at, self.peer, &self.identity, self.command, outcome)
    }

    /// The entry for the request, refused for `reason` when it had got as far as `reached`.
    fn denied(self, reached: gr_audit_log::Reached, reason: String) -> gr_audit_log::Entry {
        self.ended(gr_audit_log::Outcome::Deny { reached, reason })
    }
}

/// How a relayed request ended.
enum Ending {
    /// The upstream ran it to the end, and exited with this status.
    Finished(u32),

    /// It failed on the way, for this reason.
    Failed(String),

    /// The policy refused it after all, for this reason: a push, for the refs it updates.
    Denied(String),
}

/// What the audit log gets to know of a request a rule has allowed.
struct AuthorizedRequest {
    /// What is known of every request.
    received: ReceivedRequest,

    /// What the request asks for.
    asked: gr_audit_log::Asked,

    /// The rule that allowed the request.
    rule: gr_audit_log::AppliedRule,
}

impl AuthorizedRequest {
    /// The entry for the request, which failed for `reason` after a login upstream with the
    /// credential at `credential_index` of the rule's chain, before anything was relayed.
    fn failed_to_start(self, credential_index: usize, reason: String) -> gr_audit_log::Entry {
        let relayed = gr_audit_log::Relayed::new(credential_index, std::iter::empty::<&str>());
        self.relayed(relayed, Ending::Failed(reason))
    }

    /// The entry for the request, which failed for `reason` before a login upstream.
    fn failed(self, reason: String) -> gr_audit_log::Entry {
        let Self {
            received,
            asked,
            rule,
        } = self;
        received.ended(gr_audit_log::Outcome::Error {
            asked,
            rule,
            relayed: None,
            reason,
        })
    }

    /// The entry for the request, relayed as `relayed` says, which came to `ending`.
    fn relayed(self, relayed: gr_audit_log::Relayed, ending: Ending) -> gr_audit_log::Entry {
        let Self {
            received,
            asked,
            rule,
        } = self;
        received.ended(match ending {
            Ending::Finished(exit_status) => gr_audit_log::Outcome::Allow {
                asked,
                rule,
                relayed,
                exit_status,
            },
            Ending::Failed(reason) => gr_audit_log::Outcome::Error {
                asked,
                rule,
                relayed: Some(relayed),
                reason,
            },
            Ending::Denied(reason) => gr_audit_log::Outcome::Deny {
                reached: gr_audit_log::Reached::Upstream {
                    asked,
                    rule,
                    relayed,
                },
                reason,
            },
        })
    }
}

/// Decides `request`, relays it if allowed, and records it in the audit log.
pub async fn handle<Log: gr_audit_log::Log>(request: Request<Log>) {
    let Request {
        mut client,
        place,
        params,
        current_params,
        key,
        received_at,
        peer,
        identity,
        command,
        git_protocol,
        shutdown,
        audit,
        metrics,
        activity,
        access_refusals,
        confirmations,
    } = request;
    // The command is read here, once: everything below goes by this reading of it, so no two
    // of them can take the client's words two ways.
    let parsed = command.parse::<crate::Command>();
    let mut records = Records {
        audit: &audit,
        metrics: metrics.as_ref(),
        // The service is the command's own claim, which is all a refused request has. A
        // command whose path is no path still names one.
        service: match &parsed {
            Ok(command) => Some(command.service),
            Err(error) => error.service(),
        },
        identity: identity.as_ref(),
        started: std::time::Instant::now(),
        shutdown: &shutdown,
        // Cancelled with the server's own signal, or alone.
        terminate: shutdown.abort.child_token(),
        transfer: None,
    };
    let received = ReceivedRequest {
        at: received_at,
        peer,
        identity: identity.clone(),
        command,
    };
    if shutdown.is_stopping() {
        let reason = STOPPING_REASON.to_owned();
        let entry = received.denied(gr_audit_log::Reached::Command, reason.clone());
        records.record(entry).await;
        crate::refuse(&client, reason).await;
        return;
    }
    // A key that was taken from its identity since the login runs nothing more.
    if params.policy.identify(&key) != Some(&identity) {
        let reason = format!("the key no longer logs in as {identity}");
        let entry = received.denied(gr_audit_log::Reached::Command, reason.clone());
        records.record(entry).await;
        crate::refuse(&client, reason).await;
        return;
    }
    let command = match parsed {
        Ok(command) => command,
        Err(error) => {
            let reached = match error.service() {
                Some(service) => gr_audit_log::Reached::service(service),
                None => gr_audit_log::Reached::Command,
            };
            let entry = received.denied(reached, error.to_string());
            records.record(entry).await;
            crate::refuse(&client, format!("access denied: {error}")).await;
            return;
        }
    };
    let mut params = params;
    match decide(&params.policy, &identity, &command) {
        Ok((mut plan, mut asked, mut rule)) => {
            // What the client sends while its request waits to be confirmed, for the relay.
            let mut early = std::collections::VecDeque::new();
            if plan.confirm {
                let waited = {
                    let repository = plan.repo.exact_spelling();
                    let transfer = crate::activity::Transfer {
                        identity: identity.as_ref(),
                        peer,
                        service: plan.service.service(),
                        repository: &repository,
                    };
                    let asking = confirmations.confirm(&transfer);
                    tokio::pin!(asking);
                    let mut early_bytes = 0_usize;
                    // The request waits here for its answer. It stops waiting, and its
                    // question is withdrawn, when the server stops or its client goes.
                    loop {
                        tokio::select! {
                            answer = &mut asking => break Waited::Answered(answer),
                            () = records.terminate.cancelled() => break Waited::CutOff,
                            () = shutdown.drain.cancelled() => break Waited::Stopping,
                            // A client that sends a lot is left to wait for the answer.
                            message = client.wait(), if early_bytes < EARLY_BYTES_LIMIT => {
                                match message {
                                    None | Some(russh::ChannelMsg::Close) => {
                                        break Waited::ClientGone;
                                    }
                                    // Kept for the relay, and counted whatever its size:
                                    // a message with nothing in it takes room all the same.
                                    Some(russh::ChannelMsg::Data { data }) => {
                                        let cost = data.len().saturating_add(EARLY_MESSAGE_COST);
                                        early_bytes = early_bytes.saturating_add(cost);
                                        early.push_back(russh::ChannelMsg::Data { data });
                                    }
                                    Some(russh::ChannelMsg::Eof) => {
                                        early_bytes = early_bytes.saturating_add(EARLY_MESSAGE_COST);
                                        early.push_back(russh::ChannelMsg::Eof);
                                    }
                                    // The relay has no use for anything else a client can
                                    // send, so none of it is kept, however much comes.
                                    Some(_) => {}
                                }
                            }
                        }
                    }
                };
                // What the answer is about: the repository and the service the prompt showed.
                let confirmed = (plan.repo.exact_spelling(), plan.service.service());
                let refused = match waited {
                    Waited::Answered(crate::confirmations::Answer::Allowed) => None,
                    Waited::Answered(crate::confirmations::Answer::Denied) => {
                        Some(UNCONFIRMED_DENIED_REASON)
                    }
                    Waited::Answered(crate::confirmations::Answer::Unanswered) => {
                        Some(UNCONFIRMED_UNANSWERED_REASON)
                    }
                    Waited::Answered(crate::confirmations::Answer::NobodyToAsk) => {
                        Some(UNCONFIRMED_NOBODY_REASON)
                    }
                    Waited::CutOff => Some(records.cut_off_reason()),
                    Waited::Stopping => Some(STOPPING_REASON),
                    Waited::ClientGone => Some(UNCONFIRMED_CLIENT_GONE_REASON),
                };
                if let Some(reason) = refused {
                    let reached = gr_audit_log::Reached::Repository(asked);
                    records
                        .record(received.denied(reached, reason.to_owned()))
                        .await;
                    crate::refuse(&client, format!("access denied: {reason}")).await;
                    return;
                }
                // The answer allows what was asked, under the settings as they are now: what
                // changed while the request waited holds for it too.
                params = std::sync::Arc::clone(&current_params.borrow());
                let still_allowed = if params.policy.identify(&key) == Some(&identity) {
                    decide(&params.policy, &identity, &command).map_err(|refusal| {
                        refusal.tell(access_refusals.as_ref(), &identity, peer);
                        (refusal.reached, refusal.error.to_string())
                    })
                } else {
                    let reason = format!("the key no longer logs in as {identity}");
                    Err((gr_audit_log::Reached::Repository(asked.clone()), reason))
                };
                // An answer is for what was asked. Where the settings now send the request
                // somewhere else, nobody was asked about that.
                let still_allowed = match still_allowed {
                    Ok((now, now_asked, _))
                        if (now.repo.exact_spelling(), now.service.service()) != confirmed =>
                    {
                        let reached = gr_audit_log::Reached::Repository(now_asked);
                        Err((reached, UNCONFIRMED_CHANGED_REASON.to_owned()))
                    }
                    decided => decided,
                };
                match still_allowed {
                    Ok(decided) => (plan, asked, rule) = decided,
                    Err((reached, reason)) => {
                        records
                            .record(received.denied(reached, reason.clone()))
                            .await;
                        crate::refuse(&client, format!("access denied: {reason}")).await;
                        return;
                    }
                }
            }
            let repository = plan.repo.exact_spelling();
            let transfer = crate::activity::Transfer {
                identity: identity.as_ref(),
                peer,
                service: plan.service.service(),
                repository: &repository,
            };
            let authorized = AuthorizedRequest {
                received,
                asked,
                rule,
            };
            records.transfer =
                Some(activity.transfer_started(&transfer, records.terminate.clone()));
            relay(
                ClientChannel {
                    client,
                    place,
                    early,
                },
                &params,
                &records,
                authorized,
                plan,
                git_protocol,
            )
            .await;
        }
        Err(refusal) => {
            refusal.tell(access_refusals.as_ref(), &identity, peer);
            let Refusal { reached, error } = *refusal;
            records
                .record(received.denied(reached, error.to_string()))
                .await;
            crate::refuse(&client, format!("access denied: {error}")).await;
        }
    }
}

/// Why a request is refused.
#[derive(Debug, thiserror::Error)]
enum RefusalError {
    /// The policy refuses the fetch.
    #[error(transparent)]
    Read(#[from] gr_policy::DecideReadError),

    /// The policy refuses the push.
    #[error(transparent)]
    Write(#[from] gr_policy::DecideWriteError),
}

/// A refused request: how far it had got, and why it went no further.
struct Refusal {
    /// How far the request had got.
    reached: gr_audit_log::Reached,

    /// Why it is refused.
    error: RefusalError,
}

impl Refusal {
    /// Tells `access_refusals` of the refusal, if it is the access rules' and so of a
    /// repository: one a rule that names `identity` for the repository would end.
    fn tell(
        &self,
        access_refusals: &dyn crate::AccessRefusals,
        identity: &gr_policy::IdentityName,
        peer: std::net::SocketAddr,
    ) {
        use crate::access_refusals::Access;
        let (repository, access, reason) = match &self.error {
            RefusalError::Read(gr_policy::DecideReadError::Authorize(error)) => {
                (error.repo(), Access::Read, error.into())
            }
            RefusalError::Write(gr_policy::DecideWriteError::Authorize(error)) => {
                (error.repo(), Access::Write, error.into())
            }
            // A path that names no repository leaves no rule to write.
            RefusalError::Read(gr_policy::DecideReadError::Resolve(_))
            | RefusalError::Write(gr_policy::DecideWriteError::Resolve(_)) => return,
        };
        access_refusals.seen(&crate::access_refusals::Attempt {
            identity,
            peer,
            repository,
            access,
            reason,
        });
    }
}

/// Checks `command` from `identity` against the policy. An allowed request comes with what it
/// asks for and the rule that allowed it.
fn decide(
    policy: &gr_policy::Policy<std::sync::Arc<crate::CredentialChain>>,
    identity: &gr_policy::IdentityName,
    command: &crate::Command,
) -> Result<(Plan, gr_audit_log::Asked, gr_audit_log::AppliedRule), Box<Refusal>> {
    let refused = |reached, error| Box::new(Refusal { reached, error });
    let path = &command.path;
    let asked =
        |repo: &gr_repo_url::Url| gr_audit_log::Asked::new(command.service, repo.exact_spelling());
    // How far a request the policy refuses had got: to a repository, if its path named one.
    let reached = |repo: Option<&gr_repo_url::Url>| match repo {
        Some(repo) => gr_audit_log::Reached::Repository(asked(repo)),
        None => gr_audit_log::Reached::service(command.service),
    };
    let read = |service| match policy.decide_read(identity, path) {
        Ok((repo, grant)) => Ok((repo, grant.index, grant.rule, service)),
        Err(error) => Err(refused(reached(error.repo()), error.into())),
    };
    let (repo, index, access_rule, service) = match command.service {
        crate::command::GitService::UploadPack => read(AllowedService::UploadPack)?,
        crate::command::GitService::UploadArchive => read(AllowedService::UploadArchive)?,
        crate::command::GitService::ReceivePack => match policy.decide_write(identity, path) {
            Ok((repo, grant)) => {
                let service = AllowedService::ReceivePack {
                    push_rules: grant.push.clone(),
                };
                (repo, grant.index, grant.rule, service)
            }
            Err(error) => return Err(refused(reached(error.repo()), error.into())),
        },
    };
    let asked = asked(&repo);
    let credential = &access_rule.upstream_credential;
    let rule = gr_audit_log::AppliedRule::new(index, &credential.name);
    let plan = Plan {
        service,
        repo,
        credentials: std::sync::Arc::clone(credential),
        confirm: access_rule.confirm,
    };
    Ok((plan, asked, rule))
}

/// Where a request's outcome goes, with what of the request the metrics count it by.
struct Records<'a, Log> {
    /// The audit log.
    audit: &'a Log,

    /// What counts the request.
    metrics: &'a dyn crate::Metrics,

    /// The git service the request's command named, if it named one.
    service: Option<crate::command::GitService>,

    /// The identity that made the request.
    identity: &'a str,

    /// When the request came in.
    started: std::time::Instant,

    /// How the server is told to stop: its `abort` cuts every request off.
    shutdown: &'a crate::ShutdownTokens,

    /// Cancelled to cut this request off, with the others or alone.
    terminate: tokio_util::sync::CancellationToken,

    /// What is told of the request as a transfer, once the policy allowed it.
    transfer: Option<Box<dyn crate::activity::RunningTransfer>>,
}

impl<Log: gr_audit_log::Log> Records<'_, Log> {
    /// Records `entry`, the request's outcome, in the reflector's log, in the audit log and in
    /// the metrics.
    async fn record(&self, entry: gr_audit_log::Entry) {
        tracing::info!(target: "audit", "{}", entry.to_line());
        self.metrics.request_finished(&crate::metrics::Request {
            service: self.service,
            decision: match &entry.outcome {
                gr_audit_log::Outcome::Allow { .. } => crate::metrics::Decision::Allow,
                gr_audit_log::Outcome::Deny { .. } => crate::metrics::Decision::Deny,
                gr_audit_log::Outcome::Error { .. } => crate::metrics::Decision::Error,
            },
            identity: self.identity,
            took: self.started.elapsed(),
        });
        if let Some(transfer) = &self.transfer {
            transfer.ended(&match &entry.outcome {
                gr_audit_log::Outcome::Allow { exit_status, .. } => {
                    crate::activity::Ending::Finished(*exit_status)
                }
                gr_audit_log::Outcome::Deny { reason, .. } => {
                    crate::activity::Ending::Denied(reason.clone())
                }
                gr_audit_log::Outcome::Error { .. } if self.terminated_alone() => {
                    crate::activity::Ending::Terminated
                }
                gr_audit_log::Outcome::Error { reason, .. } => {
                    crate::activity::Ending::Failed(reason.clone())
                }
            });
        }
        self.audit.append(entry).await;
    }

    /// Whether the request was cut off on its own, and not with the server.
    fn terminated_alone(&self) -> bool {
        self.terminate.is_cancelled() && !self.shutdown.abort.is_cancelled()
    }

    /// Why the request is cut off, once its `terminate` is cancelled.
    fn cut_off_reason(&self) -> &'static str {
        if self.terminated_alone() {
            TERMINATED_REASON
        } else {
            ABORTED_REASON
        }
    }

    /// Counts `bytes` of the request's data that went on in `direction`.
    fn relayed(&self, direction: crate::metrics::Direction, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.metrics.bytes_relayed(direction, bytes);
        if let Some(transfer) = &self.transfer {
            transfer.relayed(direction, bytes);
        }
    }
}

/// A client's channel, with what it holds while its request runs.
struct ClientChannel {
    /// The channel.
    client: russh::Channel<russh::server::Msg>,

    /// The channel's place among its connection's open channels.
    place: tokio::sync::OwnedSemaphorePermit,

    /// What the client sent on the channel before the relay began, in order.
    early: std::collections::VecDeque<russh::ChannelMsg>,
}

/// What became of a request's wait to be confirmed.
enum Waited {
    /// It got its answer.
    Answered(crate::confirmations::Answer),

    /// It was cut off, with the server or alone.
    CutOff,

    /// The server began to stop.
    Stopping,

    /// Its client went away.
    ClientGone,
}

/// How much a client may send while its request waits to be confirmed before the server stops
/// reading from it until the answer is there.
const EARLY_BYTES_LIMIT: usize = 1024 * 1024;

/// What a message that is kept while its request waits counts as, on top of its data: about
/// the room it takes, so that messages with little or nothing in them have a limit too.
const EARLY_MESSAGE_COST: usize = 64;

/// Runs `plan` upstream and copies data both ways until the upstream is done, checking a push
/// against the rule's push rules on the way, and records the outcome.
async fn relay<Log: gr_audit_log::Log>(
    channel: ClientChannel,
    params: &crate::Params,
    records: &Records<'_, Log>,
    authorized: AuthorizedRequest,
    plan: Plan,
    git_protocol: Option<crate::command::GitProtocol>,
) {
    let ClientChannel {
        client,
        place,
        mut early,
    } = channel;
    let metrics = records.metrics;
    let abort = &records.terminate;
    let target = gr_ssh_client::Target {
        address: &plan.repo.address,
        host_key_trust: gr_ssh_client::host_key::Trust::choose(
            params.pinned_keys(&plan.repo.address),
            params.known_hosts.as_ref(),
        ),
        agent: params.agent.as_ref(),
        key_exchange: params.key_exchange,
        timeout: params.upstream_timeout,
    };
    let connecting_since = std::time::Instant::now();
    let connecting =
        gr_ssh_client::connect(target, &plan.credentials.credentials, &params.key_files);
    let connected = tokio::select! {
        connected = connecting => connected,
        () = abort.cancelled() => {
            let reason = records.cut_off_reason();
            records.record(authorized.failed(reason.to_owned())).await;
            crate::refuse(&client, reason.to_owned()).await;
            return;
        }
    };
    let upstream = match connected {
        Ok(upstream) => {
            metrics.upstream_connected(connecting_since.elapsed());
            upstream
        }
        Err(error) => {
            tracing::warn!("upstream {}: {error}", plan.repo.exact_spelling());
            metrics.upstream_failed(match &error {
                gr_ssh_client::ConnectError::Timeout(_) => {
                    crate::metrics::UpstreamFailure::TimedOut
                }
                gr_ssh_client::ConnectError::Connect { .. } => {
                    crate::metrics::UpstreamFailure::Unreached
                }
                gr_ssh_client::ConnectError::HostKey(_) => crate::metrics::UpstreamFailure::HostKey,
                gr_ssh_client::ConnectError::Login(_) => crate::metrics::UpstreamFailure::Login,
            });
            records.record(authorized.failed(error.to_string())).await;
            crate::refuse(&client, UPSTREAM_UNREACHED_MESSAGE.to_owned()).await;
            return;
        }
    };
    let command = format!("{} '{}'", plan.service.service(), plan.repo.upstream_path());
    let executing = tokio::time::timeout(
        params.upstream_timeout.get(),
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
            let reason = records.cut_off_reason();
            let entry = authorized.failed_to_start(upstream.credential_index, reason.to_owned());
            records.record(entry).await;
            crate::refuse(&client, reason.to_owned()).await;
            within_grace(upstream.disconnect()).await;
            return;
        }
    };
    let channel = match started {
        Ok(Ok(channel)) => channel,
        Ok(Err(error)) => {
            let reason = format!("running {command}: {error}");
            let entry = authorized.failed_to_start(upstream.credential_index, reason);
            metrics.upstream_failed(crate::metrics::UpstreamFailure::NotStarted);
            records.record(entry).await;
            crate::refuse(&client, "the upstream refused the request".to_owned()).await;
            within_grace(upstream.disconnect()).await;
            return;
        }
        Err(_) => {
            let reason = format!("running {command}: timed out");
            let entry = authorized.failed_to_start(upstream.credential_index, reason);
            metrics.upstream_failed(crate::metrics::UpstreamFailure::TimedOut);
            records.record(entry).await;
            crate::refuse(&client, "the upstream didn't start the request".to_owned()).await;
            within_grace(upstream.disconnect()).await;
            return;
        }
    };
    let (mut up_rx, up_tx) = channel.split();
    let (mut client_rx, client_tx) = client.split();
    // The refs a push updates, as far as the inspector got; shared with the upward copy, which
    // may still be running when the downward one ends the relay.
    let refs = std::sync::Mutex::new(Vec::new());

    // Upstream to client, until the upstream is done: it has closed, or it has said both that
    // nothing more comes and how its command exited.
    let down = async {
        let mut status = None;
        let mut upstream_eof = false;
        while let Some(msg) = up_rx.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    let bytes = data.len();
                    if client_tx.data_bytes(data).await.is_err() {
                        return UpstreamEnd::ClientGone;
                    }
                    records.relayed(crate::metrics::Direction::ToClient, bytes);
                }
                russh::ChannelMsg::ExtendedData { data, ext } => {
                    // Lost stderr output is no reason to stop the transfer.
                    let _ = client_tx.extended_data_bytes(ext, data).await;
                }
                // The client isn't told that nothing more comes until it is told how the
                // command exited: a client that has nothing more to send may close on the
                // one without waiting for the other, and would take a finished request for
                // a broken one. The exit status goes first, when the request is wound down.
                russh::ChannelMsg::Eof => {
                    upstream_eof = true;
                    if status.is_some() {
                        break;
                    }
                }
                russh::ChannelMsg::ExitStatus { exit_status } => {
                    status = Some(exit_status);
                    if upstream_eof {
                        break;
                    }
                }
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
        // What came before the relay began goes first.
        while let Some(msg) = match early.pop_front() {
            Some(msg) => Some(msg),
            None => client_rx.wait().await,
        } {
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
                    let bytes = out.len();
                    if !out.is_empty() && up_tx.data_bytes(out).await.is_err() {
                        return Ok(ClientEnd::UpstreamGone);
                    }
                    records.relayed(crate::metrics::Direction::ToUpstream, bytes);
                }
                russh::ChannelMsg::Eof => {
                    let held = std::mem::take(&mut inspector).finish();
                    let bytes = held.len();
                    if !held.is_empty() && up_tx.data_bytes(held).await.is_ok() {
                        records.relayed(crate::metrics::Direction::ToUpstream, bytes);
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
    let mut wind_down = WindDown::Each;
    let ending = tokio::select! {
        end = &mut down => match end {
            UpstreamEnd::Exited(status) => Ending::Finished(status),
            UpstreamEnd::Vanished => {
                metrics.upstream_failed(crate::metrics::UpstreamFailure::Vanished);
                let message = UPSTREAM_UNFINISHED_MESSAGE.as_bytes().to_vec();
                within_grace(client_tx.extended_data_bytes(1, message)).await;
                Ending::Failed(UPSTREAM_VANISHED_REASON.to_owned())
            }
            UpstreamEnd::ClientGone => {
                within_grace(up_tx.close()).await;
                Ending::Failed("the client went away".to_owned())
            }
        },
        () = abort.cancelled() => {
            // A request that is cut off gets one grace period for all of its winding down,
            // not one for each last message: whoever cut it off waits for no client.
            // Cut off with the server, it is the server's one grace period, which the session
            // then has what is left of.
            wind_down = WindDown::Until(if records.shutdown.abort.is_cancelled() {
                records.shutdown.cut_off_by()
            } else {
                tokio::time::Instant::now() + CLOSE_GRACE.get()
            });
            // Nothing more goes either way; a push cut off mid-pack leaves the upstream
            // without the update.
            wind_down.wait(up_tx.close()).await;
            let reason = records.cut_off_reason();
            let message = format!("git-reflector: {reason}\n");
            wind_down
                .wait(client_tx.extended_data_bytes(1, message.into_bytes()))
                .await;
            Ending::Failed(reason.to_owned())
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
                    Ending::Denied(error.to_string())
                }
                // The client closed its channel before the upstream was done, so nobody
                // waits for the rest.
                Ok(ClientEnd::Closed) => {
                    within_grace(up_tx.close()).await;
                    Ending::Failed("the client went away".to_owned())
                }
                Ok(ClientEnd::UpstreamGone) => {
                    metrics.upstream_failed(crate::metrics::UpstreamFailure::Vanished);
                    let message = UPSTREAM_UNFINISHED_MESSAGE.as_bytes().to_vec();
                    within_grace(client_tx.extended_data_bytes(1, message)).await;
                    Ending::Failed(UPSTREAM_VANISHED_REASON.to_owned())
                }
            }
        }
    };

    let refs = refs.lock().map(|refs| refs.clone()).unwrap_or_default();
    let relayed = gr_audit_log::Relayed::new(upstream.credential_index, &refs);
    let entry = authorized.relayed(relayed, ending);
    let status = entry.exit_status();
    // The outcome is settled, so it is recorded now: what follows only winds the request down.
    records.record(entry).await;
    // The client may have gone already.
    wind_down
        .wait(async {
            let _ = client_tx.exit_status(status).await;
            let _ = client_tx.eof().await;
            let _ = client_tx.close().await;
        })
        .await;
    // The channel is closed on this side, so what it held goes now: its place among the
    // connection's open channels, and the upstream connection.
    drop(place);
    wind_down.wait(upstream.disconnect()).await;
    // The relay itself counts as running a while longer, because the server ends its sessions
    // once its relays are done, and a disconnect can overtake what is still on its way to the
    // client. The SSH library doesn't pass on the client's answer to a close the reflector
    // sent first, so the wait ends early only when the client's connection does.
    if !up_done {
        wind_down
            .wait(async {
                if !matches!((&mut up).await, Ok(ClientEnd::Closed)) {
                    // The copy ended on the upstream going, which says nothing of the client.
                    std::future::pending::<()>().await;
                }
            })
            .await;
    }
}

/// How long the last messages of a request may take, to peers that may have stopped reading.
#[derive(Debug, Clone, Copy)]
enum WindDown {
    /// [`CLOSE_GRACE`] each: for a request that ended by itself, whose client is owed what is
    /// on its way.
    Each,

    /// Until this moment, all of them together: for a request that was cut off.
    Until(tokio::time::Instant),
}

impl WindDown {
    /// Waits for `future`, for as long as a last message may take.
    async fn wait<Future: std::future::Future>(self, future: Future) {
        // Whether it got there or not, the request ends.
        match self {
            Self::Each => within_grace(future).await,
            Self::Until(deadline) => {
                let _ = tokio::time::timeout_at(deadline, future).await;
            }
        }
    }
}

/// Waits for `future`, but no longer than [`CLOSE_GRACE`]: for a last message to a peer that
/// may have stopped reading.
async fn within_grace<Future: std::future::Future>(future: Future) {
    // Whether it got there or not, the request ends.
    let _ = tokio::time::timeout(CLOSE_GRACE.get(), future).await;
}
