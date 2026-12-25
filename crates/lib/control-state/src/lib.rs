//! The reflector's state as its control API shows it: one document, the changes that can
//! happen to it, and the messages that carry both to a client.
//!
//! The reflector owns the document. Each change to it has a revision, one more than the change
//! before. A client is sent a snapshot, the whole document at some revision, and after it
//! every change in order, and so holds the document as the reflector has it: applying the
//! changes to the snapshot with [`State::apply`] gives the reflector's state at each revision.
//! A client that sees a revision skipped has lost a change, and asks for a new snapshot.

use mitsein::prelude::*;

#[cfg(test)]
mod tests;

/// Defines a name for a thing of one kind among those of one run of the reflector: a number
/// inside, and in JSON a string, which a client keeps as it is and doesn't read into.
macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident, $noun:literal) => {
        $(#[$doc])*
        ///
        /// In JSON it is a string, which a client keeps as it is and doesn't read into.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u64);

        impl serde::Serialize for $name {
            fn serialize<Serializer: serde::Serializer>(
                &self,
                serializer: Serializer,
            ) -> Result<Serializer::Ok, Serializer::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<Deserializer: serde::Deserializer<'de>>(
                deserializer: Deserializer,
            ) -> Result<Self, Deserializer::Error> {
                let text =
                    <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(deserializer)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }

        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "type": "string",
                    "description": concat!(
                        "Names a ", $noun, " among those of one run of the reflector. A client ",
                        "keeps it as it is and doesn't read into it."
                    ),
                })
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }

        impl std::str::FromStr for $name {
            type Err = std::num::ParseIntError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                s.parse().map(Self)
            }
        }
    };
}

/// The reflector's state.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct State {
    /// The transfers in progress.
    pub transfers: std::collections::BTreeMap<TransferId, Transfer>,

    /// The settings the reflector runs from.
    #[serde(default)]
    pub settings: Settings,

    /// The keys clients offered of late that belong to no identity, for someone to decide
    /// whether one should.
    #[serde(default)]
    pub unknown_keys: std::collections::BTreeMap<UnknownKeyId, UnknownKey>,

    /// The requests the access rules refused of late, for someone to decide whether a rule
    /// should allow them.
    #[serde(default)]
    pub access_refusals: std::collections::BTreeMap<AccessRefusalId, AccessRefusal>,

    /// The requests that wait for someone to say whether they may go ahead.
    #[serde(default)]
    pub prompts: std::collections::BTreeMap<PromptId, Prompt>,
}

id_type! {
    /// Names a prompt among those of one run of the reflector.
    PromptId, "prompt"
}

/// A request that a rule allows if someone confirms it, while it waits for the answer.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Prompt {
    /// The identity that asked.
    pub identity: String,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The git service asked for, as the program git runs for it.
    pub service: GitService,

    /// The upstream repository, as the policy spells it.
    pub repository: String,

    /// When the request began to wait, in seconds of Unix time.
    pub asked_at: u64,

    /// When the request stops waiting and is refused, in seconds of Unix time.
    pub expires_at: u64,

    /// Whether a client that answers prompts said it has the prompt.
    #[serde(default)]
    pub seen: bool,
}

/// A git service, as the program git runs for it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub enum GitService {
    /// What a fetch or a clone asks for.
    #[serde(rename = "git-upload-pack")]
    UploadPack,

    /// What `git archive --remote` asks for.
    #[serde(rename = "git-upload-archive")]
    UploadArchive,

    /// What a push asks for.
    #[serde(rename = "git-receive-pack")]
    ReceivePack,
}

/// What became of a prompt.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PromptOutcome {
    /// Someone allowed the request, and it goes ahead.
    Allowed,

    /// Someone denied the request.
    Denied,

    /// Nobody answered in time, and the request was refused.
    Unanswered,

    /// No client said it has the prompt, and the request was refused as with nobody to ask.
    Unseen,

    /// The request no longer waits: the reflector stops, or cut it off.
    Withdrawn,
}

id_type! {
    /// Names an unknown key among those of one run of the reflector.
    UnknownKeyId, "unknown key"
}

/// A key a client offered that belongs to no identity.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct UnknownKey {
    /// The public key, in OpenSSH form: what adding it to an identity takes.
    pub key: String,

    /// The key's SHA-256 fingerprint, as `ssh-keygen -l` prints it.
    pub fingerprint: String,

    /// How many times it was offered.
    pub attempts: u64,

    /// When it was first offered, in seconds of Unix time.
    pub first_seen: u64,

    /// When it was last offered, in seconds of Unix time.
    pub last_seen: u64,

    /// The address it was last offered from.
    pub last_peer: std::net::SocketAddr,

    /// The user name it was last offered with.
    pub last_user: String,
}

id_type! {
    /// Names an access refusal among those of one run of the reflector.
    AccessRefusalId, "access refusal"
}

/// What the access rules refused an identity at a repository, however many times it asked.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct AccessRefusal {
    /// The identity that asked.
    pub identity: String,

    /// The upstream repository, as the policy spells it: what a rule that allows it names.
    pub repository: String,

    /// Why the access rules refused.
    pub reason: AccessRefusalReason,

    /// Whether a fetch was among what was refused.
    pub read: bool,

    /// Whether a push was among what was refused. With `read`, it says which way the rule
    /// that decides doesn't allow.
    pub write: bool,

    /// How many times it was refused.
    pub attempts: u64,

    /// When it was first refused, in seconds of Unix time.
    pub first_seen: u64,

    /// When it was last refused, in seconds of Unix time.
    pub last_seen: u64,

    /// The address it was last asked for from.
    pub last_peer: std::net::SocketAddr,
}

/// Why the access rules refused a request.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AccessRefusalReason {
    /// No access rule names the identity for the repository.
    UnknownRepository,

    /// The rule that decides doesn't allow what was asked: a push where it allows fetching
    /// only, or a fetch where it allows pushing only.
    NotAllowed,
}

/// The settings the reflector runs from, as its configuration file has them.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Settings {
    /// The configuration file they are read from.
    #[serde(default)]
    pub config_file: String,

    /// The identities, by name, each with its public keys in OpenSSH form.
    pub identities: std::collections::BTreeMap<String, Vec<String>>,

    /// The access rules, in the order they are tried: the first that names the identity and
    /// the repository decides.
    pub repositories: Vec<RepositoryRule>,

    /// The rewrites from request paths to upstream URLs, in the order they are tried: the
    /// first whose path matches decides.
    #[serde(default)]
    pub rewrites: Vec<Rewrite>,

    /// What the reflector knows about upstream hosts, by name.
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, Host>,

    /// How upstreams treat repository paths, in order: the first entry whose `url` covers a
    /// repository says how its path is matched.
    #[serde(default)]
    pub upstream_paths: Vec<UpstreamPaths>,

    /// The lists of upstream credentials, by name, each in the order its credentials are
    /// tried. They name keys, and hold none.
    #[serde(default)]
    pub upstream_credentials: std::collections::BTreeMap<String, Vec1<Credential>>,
}

/// What kind of upstream some repositories are on, and with it how their paths are treated.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct UpstreamPaths {
    /// A pattern over the URLs of the repositories the entry is for.
    pub url: String,

    /// What kind of upstream they are on.
    pub mode: UpstreamMode,

    /// Whether the case of their paths counts; it doesn't if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case: Option<Case>,

    /// Whether `x` and `x.git` are different repositories among them; they aren't if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_suffix: Option<GitSuffix>,
}

/// Whether a `.git` suffix tells two repositories apart on an upstream.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum GitSuffix {
    /// It does: `x` and `x.git` are different repositories.
    Significant,

    /// It doesn't: they are the same repository.
    Ignored,
}

/// What kind of upstream repositories are on.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamMode {
    /// A forge: a leading `/` in a path makes no difference.
    Forge,

    /// A git server over a file system: `host:path` is under the login directory, and
    /// `host:/path` is under the root.
    Filesystem,
}

/// What the reflector knows about an upstream host.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Host {
    /// The host's SSH host keys, in OpenSSH form.
    #[serde(default)]
    pub keys: Vec<String>,
}

/// Whether the case of repository paths counts on an upstream.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Case {
    /// It matters.
    Sensitive,

    /// It doesn't.
    Insensitive,
}

/// One way the reflector logs in to an upstream. It names the key, and holds none.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(untagged)]
pub enum Credential {
    /// A key the SSH agent holds.
    Agent {
        /// Which of the agent's keys.
        agent: AgentKey,
    },

    /// A key file.
    KeyFile {
        /// The path of a private key file in OpenSSH form.
        key_file: String,

        /// The name of the environment variable that holds the key file's passphrase; absent
        /// for a key file that has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase_env: Option<String>,
    },
}

/// Which of the keys the SSH agent holds the reflector logs in with.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub enum AgentKey {
    /// Any key in the agent.
    #[serde(rename = "*")]
    Any,

    /// One key, by its `SHA256:` fingerprint.
    #[serde(untagged)]
    Fingerprint(String),
}

/// A rewrite from the path a client asks for to an upstream repository's URL.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Rewrite {
    /// The request path: `/name`, `/prefix/*`, or `/*`.
    pub path: String,

    /// A repository URL, or for a wildcard path a URL whose path is `*` or ends in `/*`.
    pub url: String,
}

/// An access rule: who may use which repositories how.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct RepositoryRule {
    /// The identities the rule is for.
    pub identities: Vec1<String>,

    /// Patterns over the URLs of the repositories the rule is for: it is for a repository that
    /// any of them matches.
    pub urls: Vec1<String>,

    /// The name of the upstream credential list the reflector logs in with.
    pub upstream_credential: String,

    /// Whether the identities may fetch.
    pub fetch: bool,

    /// What the identities may push, in order: the first entry that is for a ref says what a
    /// push may do to it, and a ref that none is for may not be pushed to. Empty if they may
    /// push nothing.
    #[serde(default)]
    pub push: Vec<PushRule>,

    /// Whether someone is asked before a request the rule allows goes ahead; nobody is if
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
}

/// Refs, and what a push may do to them.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct PushRule {
    /// Globs over the refs; `*` is any ref.
    pub refs: Vec1<String>,

    /// Whether a push may create one of them.
    pub create: bool,

    /// Whether a push may move one of them.
    pub update: bool,

    /// Whether a push may delete one of them.
    pub delete: bool,
}

id_type! {
    /// Names a transfer among those of one run of the reflector.
    TransferId, "transfer"
}

/// A request the policy allowed, while the reflector relays it.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Transfer {
    /// The identity that asked.
    pub identity: String,

    /// The client's address.
    pub peer: std::net::SocketAddr,

    /// The git service asked for, as the program git runs for it.
    pub service: GitService,

    /// The upstream repository, as the policy spells it.
    pub repository: String,

    /// When the transfer started, in seconds of Unix time.
    pub started_at: u64,

    /// How much of its data has gone either way so far.
    pub relayed: RelayedBytes,
}

/// How much of a transfer's data has gone either way.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
pub struct RelayedBytes {
    /// The bytes sent on to the upstream.
    pub bytes_to_upstream: u64,

    /// The bytes sent on to the client.
    pub bytes_to_client: u64,
}

/// How a transfer ended.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Ending {
    /// The upstream ran it to the end.
    Finished {
        /// The exit status the upstream gave.
        exit_status: u32,
    },

    /// The reflector stopped it: a push the rule's limits don't allow.
    Denied {
        /// Why.
        reason: String,
    },

    /// It failed on the way.
    Failed {
        /// Why.
        reason: String,
    },

    /// It was terminated through the control API.
    Terminated,
}

/// A change to the [`State`].
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    /// A transfer started. The state gains it, under `id`.
    TransferStarted {
        /// The new transfer's name.
        id: TransferId,

        /// What the state has under `id` from here on.
        transfer: Transfer,
    },

    /// More of a transfer's data has gone on. The transfer's `relayed` becomes `relayed`.
    TransferProgressed {
        /// The transfer.
        id: TransferId,

        /// How much has gone either way in all.
        relayed: RelayedBytes,
    },

    /// The settings changed. The state's settings become `settings`.
    SettingsChanged {
        /// The settings from here on.
        settings: Settings,
    },

    /// A key that belongs to no identity was offered. The state has `unknown_key` under `id`
    /// from here on, in place of what it had there, if anything.
    UnknownKeySeen {
        /// The key's name.
        id: UnknownKeyId,

        /// The key, with when and from where it was offered.
        unknown_key: UnknownKey,
    },

    /// An unknown key is no longer kept: it was dismissed, it belongs to an identity now, or
    /// newer ones pushed it out. The state loses it.
    UnknownKeyForgotten {
        /// The key's name.
        id: UnknownKeyId,
    },

    /// The access rules refused a request. The state has `access_refusal` under `id` from
    /// here on, in place of what it had there, if anything.
    AccessRefusalSeen {
        /// The refusal's name.
        id: AccessRefusalId,

        /// The refusal, with when and from where it was asked for.
        access_refusal: AccessRefusal,
    },

    /// An access refusal is no longer kept: it was dismissed, the rules allow it now, or
    /// newer ones pushed it out. The state loses it.
    AccessRefusalForgotten {
        /// The refusal's name.
        id: AccessRefusalId,
    },

    /// A request began to wait for someone to confirm it. The state gains the prompt, under
    /// `id`.
    PromptOpened {
        /// The new prompt's name.
        id: PromptId,

        /// What the state has under `id` from here on.
        prompt: Prompt,
    },

    /// A client that answers prompts said it has the prompt. The prompt is seen from here on.
    PromptSeen {
        /// The prompt.
        id: PromptId,
    },

    /// A prompt got its answer, or stopped waiting for one. The state loses it.
    PromptClosed {
        /// The prompt.
        id: PromptId,

        /// What became of it.
        outcome: PromptOutcome,
    },

    /// A transfer ended. The state loses it.
    TransferEnded {
        /// The transfer.
        id: TransferId,

        /// How much went either way in all.
        relayed: RelayedBytes,

        /// How it ended.
        ending: Ending,
    },
}

/// A [`Change`] that doesn't fit the [`State`] it was applied to. With the reflector's changes
/// applied in order from a snapshot this doesn't happen; it shows a client that some were lost.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// A transfer that is there already was to start.
    #[error("transfer {0} started twice")]
    TransferExists(TransferId),

    /// A transfer that isn't there was to progress or end.
    #[error("there is no transfer {0}")]
    NoTransfer(TransferId),

    /// An unknown key that isn't there was to be forgotten.
    #[error("there is no unknown key {0}")]
    NoUnknownKey(UnknownKeyId),

    /// An access refusal that isn't there was to be forgotten.
    #[error("there is no access refusal {0}")]
    NoAccessRefusal(AccessRefusalId),

    /// A prompt that is there already was to open.
    #[error("prompt {0} opened twice")]
    PromptExists(PromptId),

    /// A prompt that isn't there was to close, or to be seen.
    #[error("there is no prompt {0}")]
    NoPrompt(PromptId),
}

impl State {
    /// Makes `change` to the state. A change that doesn't fit leaves the state as it was.
    pub fn apply(&mut self, change: &Change) -> Result<(), ApplyError> {
        match change {
            Change::TransferStarted { id, transfer } => match self.transfers.entry(*id) {
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(ApplyError::TransferExists(*id));
                }
                std::collections::btree_map::Entry::Vacant(place) => {
                    place.insert(transfer.clone());
                }
            },
            Change::TransferProgressed { id, relayed } => {
                let transfer = self
                    .transfers
                    .get_mut(id)
                    .ok_or(ApplyError::NoTransfer(*id))?;
                transfer.relayed = *relayed;
            }
            Change::SettingsChanged { settings } => {
                self.settings = settings.clone();
            }
            Change::UnknownKeySeen { id, unknown_key } => {
                self.unknown_keys.insert(*id, unknown_key.clone());
            }
            Change::UnknownKeyForgotten { id } => {
                self.unknown_keys
                    .remove(id)
                    .ok_or(ApplyError::NoUnknownKey(*id))?;
            }
            Change::AccessRefusalSeen { id, access_refusal } => {
                self.access_refusals.insert(*id, access_refusal.clone());
            }
            Change::AccessRefusalForgotten { id } => {
                self.access_refusals
                    .remove(id)
                    .ok_or(ApplyError::NoAccessRefusal(*id))?;
            }
            Change::PromptOpened { id, prompt } => match self.prompts.entry(*id) {
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(ApplyError::PromptExists(*id));
                }
                std::collections::btree_map::Entry::Vacant(place) => {
                    place.insert(prompt.clone());
                }
            },
            Change::PromptSeen { id } => {
                let prompt = self.prompts.get_mut(id).ok_or(ApplyError::NoPrompt(*id))?;
                prompt.seen = true;
            }
            Change::PromptClosed { id, .. } => {
                self.prompts.remove(id).ok_or(ApplyError::NoPrompt(*id))?;
            }
            Change::TransferEnded { id, .. } => {
                self.transfers
                    .remove(id)
                    .ok_or(ApplyError::NoTransfer(*id))?;
            }
        }
        Ok(())
    }
}

/// Counts the changes to a [`State`]: the state at revision `n` is the one `n` changes made.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(transparent)]
pub struct Revision(pub u64);

impl Revision {
    /// The revision one change on from this one.
    #[must_use]
    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl std::fmt::Display for Revision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Names one run of the reflector. Revisions and transfer names of two runs have nothing to do
/// with each other, so a client that sees another instance drops what it held.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(transparent)]
pub struct InstanceId(pub String);

/// The whole [`State`] at one revision.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Snapshot {
    /// The run of the reflector the state is of.
    pub instance: InstanceId,

    /// The revision the state is at.
    pub revision: Revision,

    /// The whole state, as the changes up to `revision` left it.
    pub state: State,
}

/// A [`Change`], with the revision it takes the state to.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct RevisedChange {
    /// The state's revision once the change is made.
    pub revision: Revision,

    /// What changed between the revision before and this one.
    #[serde(flatten)]
    pub change: Change,
}

/// One message of the stream that keeps a client's state in step: a snapshot first, and then
/// the changes after it.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// The whole state.
    Snapshot(Snapshot),

    /// A change to it.
    #[serde(untagged)]
    Change(RevisedChange),
}
