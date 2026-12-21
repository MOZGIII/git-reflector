//! The reflector's state as its control API shows it: one document, the changes that can
//! happen to it, and the messages that carry both to a client.
//!
//! The reflector owns the document. Each change to it has a revision, one more than the change
//! before. A client is sent a snapshot, the whole document at some revision, and after it
//! every change in order, and so holds the document as the reflector has it: applying the
//! changes to the snapshot with [`State::apply`] gives the reflector's state at each revision.
//! A client that sees a revision skipped has lost a change, and asks for a new snapshot.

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
    /// whether one should. Only so many are kept: a new one pushes the one not seen for the
    /// longest out.
    #[serde(default)]
    pub unknown_keys: std::collections::BTreeMap<UnknownKeyId, UnknownKey>,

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

    /// The git service asked for, as the program git runs for it: `git-upload-pack` for a
    /// fetch, `git-receive-pack` for a push.
    pub service: String,

    /// The upstream repository, as the policy spells it.
    pub repository: String,

    /// When the request began to wait, in seconds of Unix time.
    pub asked_at: u64,

    /// When the request stops waiting and is refused, in seconds of Unix time.
    pub expires_at: u64,

    /// Whether a client that answers prompts said it has the prompt. One that no client has
    /// within a few seconds is closed as unseen: its clients don't take in what they are sent.
    #[serde(default)]
    pub seen: bool,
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

/// The settings the reflector runs from: what its layers come to together, with the layer each
/// item is from.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Settings {
    /// The layers, lowest first. A layer above adds to the ones below, and its access rules
    /// come before theirs.
    pub layers: Vec<Layer>,

    /// The identities, by name, each with its keys.
    pub identities: std::collections::BTreeMap<String, Vec<IdentityKey>>,

    /// The access rules, in the order they are tried: the first that names the identity and
    /// the repository decides.
    pub repositories: Vec<LayeredRepositoryRule>,

    /// The rewrites from request paths to upstream URLs, in the order they are tried: the
    /// first whose path matches decides.
    #[serde(default)]
    pub rewrites: Vec<LayeredRewrite>,

    /// What the reflector knows about upstream hosts, by name.
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, LayeredHost>,

    /// The lists of upstream credentials, by name. They name keys, and hold none.
    #[serde(default)]
    pub upstream_credentials: std::collections::BTreeMap<String, LayeredCredentials>,
}

/// An upstream host, with the layer its entry is from.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct LayeredHost {
    /// The name of the layer the entry is from.
    pub layer: String,

    /// What is known about the host.
    pub host: Host,
}

/// What the reflector knows about an upstream host.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// Whether repository paths match regardless of case there; they don't if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case: Option<Case>,

    /// Whether `host:path` and `host:/path` are the same repository there; they aren't if
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_slash: Option<Significance>,

    /// Whether `x` and `x.git` are the same repository there; they aren't if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_suffix: Option<Significance>,

    /// The host's SSH host keys, in OpenSSH form. A host without keys is checked against the
    /// `known_hosts` file.
    #[serde(default)]
    pub keys: Vec<String>,
}

/// Whether the case of repository paths matters at a host.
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

/// Whether a part of a repository's path tells repositories apart at a host.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Significance {
    /// It does: with and without it are different repositories.
    Significant,

    /// It doesn't: with and without it are the same repository.
    Ignored,
}

/// A list of upstream credentials, with the layer it is from.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct LayeredCredentials {
    /// The name of the layer the list is from.
    pub layer: String,

    /// The credentials, in the order they are tried.
    pub credentials: Vec<Credential>,
}

/// One way the reflector logs in to an upstream: a key the SSH agent holds, or a key file. It
/// names the key, and holds none.
#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    /// `*` for any key in the agent, or the `SHA256:` fingerprint of one key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,

    /// The path of a private key file in OpenSSH form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,

    /// The name of the environment variable that holds the key file's passphrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_env: Option<String>,
}

/// A rewrite, with the layer it is from.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct LayeredRewrite {
    /// Names the rewrite within its layer, for a request that takes it out. It is made of
    /// what the rewrite says, as an access rule's is, and a client keeps it as it is and
    /// doesn't read into it.
    pub id: String,

    /// The name of the layer the rewrite is from.
    pub layer: String,

    /// The rewrite.
    #[serde(flatten)]
    pub rewrite: Rewrite,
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

/// A layer of the settings.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct Layer {
    /// The layer's name, which requests name it by.
    pub name: String,

    /// What the layer is driven by.
    #[serde(flatten)]
    pub source: LayerSource,

    /// How many keys and access rules the layer holds.
    pub items: usize,

    /// Whether requests to the control API may change the layer. The configuration file is
    /// read and never written, so its layer isn't one they change.
    #[serde(default = "editable")]
    pub editable: bool,
}

/// What a layer is, of being editable, unless said otherwise.
fn editable() -> bool {
    true
}

/// What drives a layer of the settings.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum LayerSource {
    /// A configuration file: the layer is what the file says, and changes when the file does.
    File {
        /// The file.
        path: String,
    },

    /// Requests to the control API: the layer lasts until it is cleared or the reflector stops.
    Runtime,
}

/// A public key of an identity.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct IdentityKey {
    /// The key, in OpenSSH form.
    pub key: String,

    /// The name of the layer the key is from.
    pub layer: String,
}

/// An access rule, with the layer it is from.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct LayeredRepositoryRule {
    /// Names the rule within its layer, for a request that takes it out. It is made of what
    /// the rule says, so it stays the same as other rules come and go, and two rules of a
    /// layer that say the same have the same one. A client keeps it as it is and doesn't
    /// read into it.
    pub id: String,

    /// The name of the layer the rule is from.
    pub layer: String,

    /// The rule.
    #[serde(flatten)]
    pub rule: RepositoryRule,
}

/// An access rule: who may use which repositories how.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct RepositoryRule {
    /// The identities the rule is for.
    pub identities: Vec<String>,

    /// A pattern over the URLs of the repositories the rule is for.
    pub url: String,

    /// What the rule allows.
    pub allow: Permission,

    /// The name of the upstream credential list the reflector logs in with.
    pub upstream_credential: String,

    /// Globs over the refs a push may change; any ref if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_refs: Option<Vec<String>>,

    /// Whether a push may delete refs; it may not if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_delete: Option<bool>,

    /// Whether someone is asked before a request the rule allows goes ahead; nobody is if
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
}

/// What an access rule allows.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Fetching only.
    Ro,

    /// Fetching and pushing.
    Rw,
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

    /// The git service asked for, as the program git runs for it: `git-upload-pack` for a
    /// fetch, `git-receive-pack` for a push.
    pub service: String,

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

        /// The transfer.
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

    /// A request began to wait for someone to confirm it. The state gains the prompt, under
    /// `id`.
    PromptOpened {
        /// The new prompt's name.
        id: PromptId,

        /// The prompt.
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

    /// The state.
    pub state: State,
}

/// A [`Change`], with the revision it takes the state to.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct RevisedChange {
    /// The state's revision once the change is made.
    pub revision: Revision,

    /// The change.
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
