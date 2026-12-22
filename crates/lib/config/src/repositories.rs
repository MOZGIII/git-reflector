//! What `repositories` holds: access rules as their keys say them, with the forms `push`
//! takes, and entries that include the rules of other files.

use mitsein::prelude::*;

/// An entry of `repositories`: an access rule, or the rules of other files in its place,
/// which are `Inclusion`. It is the second if it has the key `include`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(
    from = "gr_serde_keyed::Keyed<IncludeKey, Inclusion, Box<Repository>>",
    bound(deserialize = "Inclusion: serde::Deserialize<'de>")
)]
pub enum RepositoryEntry<Inclusion = RepositoriesInclude> {
    /// An access rule.
    Rule(Box<Repository>),

    /// The rules of other files, which go where this entry is.
    Include(Inclusion),
}

/// The key `include`.
#[derive(Debug)]
pub struct IncludeKey;

impl gr_serde_keyed::Key for IncludeKey {
    const KEY: &'static str = "include";
}

impl<Inclusion> From<gr_serde_keyed::Keyed<IncludeKey, Inclusion, Box<Repository>>>
    for RepositoryEntry<Inclusion>
{
    fn from(read: gr_serde_keyed::Keyed<IncludeKey, Inclusion, Box<Repository>>) -> Self {
        match read.value {
            gr_serde_keyed::Either::With(include) => Self::Include(include),
            gr_serde_keyed::Either::Without(rule) => Self::Rule(rule),
        }
    }
}

/// What an entry of `repositories` that includes files holds as it is written: their names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoriesInclude {
    /// The files.
    pub include: gr_serde_one_or_many::OneOrMany<crate::PathText>,
}

/// What an entry of `repositories` that includes files holds once they are read: what each
/// holds, in their order. Reading them is not for the types that hold what a file says, so
/// whoever reads the configuration file makes these of its [`RepositoriesInclude`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludedRepositories(pub Vec1<FromFile<Vec<RepositoryEntry<IncludedRepositories>>>>);

/// What a file holds, with the file it is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromFile<Held> {
    /// The file, by its whole path.
    pub path: std::path::PathBuf,

    /// What it holds.
    pub held: Held,
}

/// A file that is included: it holds access rules, its own or those of files it includes, and
/// nothing else.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoriesFile {
    /// The rules, in order.
    #[serde(default)]
    pub repositories: Vec<RepositoryEntry>,
}

/// An access rule: who may use which repositories how, with which upstream credentials.
/// What it names, the identities, the credential list and the push presets, are names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "Keys")]
pub struct Repository {
    /// The identities the rule is for.
    pub identities: Vec1<gr_policy::IdentityName>,

    /// Patterns over the URLs of the repositories the rule is for: it is for a repository
    /// that any of them matches.
    pub urls: Vec1<gr_repo_url::Pattern>,

    /// The name of the upstream credential list.
    pub upstream_credential: crate::credential::Name,

    /// What the identities may do.
    pub allows: Allows,

    /// Whether someone is asked, through the control API, before a request the rule allows
    /// goes ahead.
    pub confirm: bool,
}

/// What a rule lets its identities do: fetch, push, or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allows {
    /// Fetch, and push nothing.
    Fetch,

    /// Push this, and fetch nothing.
    Push(Pushes),

    /// Fetch, and push this.
    FetchAndPush(Pushes),
}

/// What a rule lets its identities push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pushes {
    /// What the preset of this name says.
    Preset(String),

    /// What these say, in order: the first that is for a ref says what a push may do to it.
    Parts(Vec1<PushPart>),
}

/// A part of what a rule lets its identities push.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "PushEntryForms")]
pub enum PushPart {
    /// Refs, and what a push may do to them.
    Rule(gr_policy::access::PushRule),

    /// The entries of the preset of this name, in this part's place.
    Preset(String),
}

/// An access rule as it is written, key by key.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "crate::deserialize_present")])]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    /// The identities the rule is for.
    identities: Vec1<crate::Parsed<gr_policy::IdentityName>>,

    /// The patterns. One is written as itself, and the key can then be `url`.
    #[serde(alias = "url")]
    urls: gr_serde_one_or_many::OneOrMany<crate::Parsed<gr_repo_url::Pattern>>,

    /// The name of the upstream credential list.
    upstream_credential: crate::Parsed<crate::credential::Name>,

    /// Whether the identities may fetch; they may if absent.
    fetch: Option<bool>,

    /// What the identities may push; nothing if absent.
    push: Option<PushForms>,

    /// Whether someone is asked before a request the rule allows goes ahead; nobody is if
    /// absent.
    confirm: Option<bool>,
}

/// The forms `push` is written in: `true` for anything and `false` for nothing, a table that
/// names a preset, or a list of entries.
type PushForms = gr_serde_shaped::Shaped<bool, gr_serde_shaped::No, Vec1<PushPart>, PresetRef>;

/// The forms an entry of `push` is written in: text, which is a glob over refs a push may do
/// anything to, or a table, which names a preset if it has the key `preset` and says what a
/// push may do to refs if not.
type PushEntryForms = gr_serde_shaped::Shaped<
    gr_serde_shaped::No,
    crate::Parsed<gr_policy::RefGlob>,
    gr_serde_shaped::No,
    gr_serde_keyed::Keyed<PresetKey, PresetRef, PushRuleKeys>,
>;

/// The key `preset`.
#[derive(Debug)]
struct PresetKey;

impl gr_serde_keyed::Key for PresetKey {
    const KEY: &'static str = "preset";
}

/// The name of a push preset, where one is named in place of what a push may do.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PresetRef {
    /// The preset's name.
    preset: String,
}

/// Refs and what a push may do to them, as an entry of `push` writes it.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "crate::deserialize_present")])]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PushRuleKeys {
    /// Globs over ref names.
    refs: Vec1<crate::Parsed<gr_policy::RefGlob>>,

    /// Whether a push may create a ref; it may if absent.
    create: Option<bool>,

    /// Whether a push may move a ref; it may if absent.
    update: Option<bool>,

    /// Both of `create` and `update`, in one key.
    write: Option<bool>,

    /// Whether a push may delete a ref; it may if absent.
    delete: Option<bool>,

    /// Whether a push may do nothing to the refs, said in place of the four above.
    readonly: Option<bool>,
}

/// What is wrong with an access rule, as its keys say it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepositoryError {
    /// The rule allows neither fetching nor any push.
    #[error("the rule allows nothing: it has `fetch = false` and no `push`")]
    AllowsNothing,
}

/// What is wrong with an entry of `push`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// `write` is set next to one of the two it stands for.
    #[error("`write` says both `create` and `update`: set it, or them")]
    WriteAndItsParts,

    /// The entry of a preset names a preset.
    #[error("a preset's entries name no other preset")]
    PresetInPreset,

    /// `readonly` is on next to a key that says what a push may do.
    #[error(
        "`readonly = true` says a push may do nothing to these refs: leave out `create`, \
         `update`, `write` and `delete`"
    )]
    ReadonlyAndChanges,

    /// The entry lets a push do nothing to its refs, one thing at a time.
    #[error(
        "the entry allows nothing; say `readonly = true` to keep pushes from these refs, which \
         also keeps them from an entry after this one"
    )]
    AllowsNothing,
}

impl TryFrom<Keys> for Repository {
    type Error = RepositoryError;

    fn try_from(keys: Keys) -> Result<Self, Self::Error> {
        let push = match keys.push {
            None | Some(gr_serde_shaped::Shaped::Flag(false)) => None,
            Some(gr_serde_shaped::Shaped::Flag(true)) => {
                let anything = gr_policy::access::PushRules::anything().0;
                let parts = anything.into_iter1().map(PushPart::Rule);
                Some(Pushes::Parts(parts.collect1()))
            }
            Some(gr_serde_shaped::Shaped::Table(named)) => Some(Pushes::Preset(named.preset)),
            Some(gr_serde_shaped::Shaped::List(parts)) => Some(Pushes::Parts(parts)),
            Some(gr_serde_shaped::Shaped::Text(never)) => match never {},
        };
        let allows = match (keys.fetch.unwrap_or(true), push) {
            (true, None) => Allows::Fetch,
            (true, Some(push)) => Allows::FetchAndPush(push),
            (false, Some(push)) => Allows::Push(push),
            (false, None) => return Err(RepositoryError::AllowsNothing),
        };
        let identities = keys.identities.into_iter1().map(|name| name.0);
        let urls = keys.urls.0.into_iter1().map(|url| url.0);
        Ok(Self {
            identities: identities.collect1(),
            urls: urls.collect1(),
            upstream_credential: keys.upstream_credential.0,
            allows,
            confirm: keys.confirm.unwrap_or(false),
        })
    }
}

impl TryFrom<PushEntryForms> for PushPart {
    type Error = PushError;

    fn try_from(entry: PushEntryForms) -> Result<Self, Self::Error> {
        push_part(entry)
    }
}

/// What an entry of `push` says: refs and what a push may do to them, or a preset by name.
fn push_part(entry: PushEntryForms) -> Result<PushPart, PushError> {
    let table = match entry {
        gr_serde_shaped::Shaped::Text(glob) => {
            let refs = gr_policy::access::RefFilter::Matching(Vec1::from_one(glob.0));
            return Ok(PushPart::Rule(gr_policy::access::PushRule::anything(refs)));
        }
        gr_serde_shaped::Shaped::Table(table) => table.value,
        gr_serde_shaped::Shaped::Flag(never) | gr_serde_shaped::Shaped::List(never) => {
            match never {}
        }
    };
    let raw = match table {
        gr_serde_keyed::Either::With(named) => return Ok(PushPart::Preset(named.preset)),
        gr_serde_keyed::Either::Without(raw) => raw,
    };
    let globs = raw.refs.into_iter1().map(|glob| glob.0);
    let refs = gr_policy::access::RefFilter::Matching(globs.collect1());
    // Read-only is said in place of what a push may do, not beside it.
    if raw.readonly == Some(true) {
        let parts = [raw.create, raw.update, raw.write, raw.delete];
        if parts.iter().any(Option::is_some) {
            return Err(PushError::ReadonlyAndChanges);
        }
        return Ok(PushPart::Rule(gr_policy::access::PushRule::refusing(refs)));
    }
    let (create, update) = match (raw.write, raw.create, raw.update) {
        (Some(write), None, None) => (write, write),
        (None, create, update) => (create.unwrap_or(true), update.unwrap_or(true)),
        (Some(_), _, _) => return Err(PushError::WriteAndItsParts),
    };
    let delete = raw.delete.unwrap_or(true);
    let changes =
        gr_policy::access::Changes::new(create, update, delete).ok_or(PushError::AllowsNothing)?;
    Ok(PushPart::Rule(gr_policy::access::PushRule {
        refs,
        pushes: gr_policy::access::Pushes::Allowed(changes),
    }))
}

/// What may be pushed, under the names rules refer to it by: each a list of refs with what a
/// push may do to them, as a rule's `push` is one, and none of them naming another.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(from = "std::collections::BTreeMap<String, Vec1<PresetEntry>>")]
pub struct PushPresets(std::collections::BTreeMap<String, Vec1<gr_policy::access::PushRule>>);

/// An entry of a push preset as it is read: refs with what a push may do to them.
#[derive(serde::Deserialize)]
#[serde(try_from = "PushEntryForms")]
struct PresetEntry(gr_policy::access::PushRule);

impl TryFrom<PushEntryForms> for PresetEntry {
    type Error = PushError;

    fn try_from(entry: PushEntryForms) -> Result<Self, Self::Error> {
        match push_part(entry)? {
            PushPart::Rule(rule) => Ok(Self(rule)),
            // A preset is made of entries of its own, and names no other.
            PushPart::Preset(_) => Err(PushError::PresetInPreset),
        }
    }
}

impl From<std::collections::BTreeMap<String, Vec1<PresetEntry>>> for PushPresets {
    fn from(read: std::collections::BTreeMap<String, Vec1<PresetEntry>>) -> Self {
        let presets = read.into_iter().map(|(name, entries)| {
            let rules = entries.into_iter1().map(|entry| entry.0);
            (name, rules.collect1())
        });
        Self(presets.collect())
    }
}

impl std::ops::Deref for PushPresets {
    type Target = std::collections::BTreeMap<String, Vec1<gr_policy::access::PushRule>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
