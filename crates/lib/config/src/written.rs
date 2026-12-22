//! The configuration as it is written: the stage a configuration is at when a file is read,
//! and what its access rules hold there, before `gr-config-build` makes of them what the
//! reflector runs by.

use mitsein::prelude::*;

/// The whole file: a configuration at the stage it is written at. `Inclusion` is what an entry
/// of `repositories` that includes files holds: their names, [`RepositoriesInclude`], as the
/// file is read, and what they hold, [`IncludedRepositories`], once they have been read too.
pub type Config<Inclusion = RepositoriesInclude> = crate::Config<Written<Inclusion>>;

/// The stage a configuration is at as it is written: what a configuration file holds, key by
/// key.
#[derive(Debug)]
pub struct Written<Inclusion = RepositoriesInclude>(std::marker::PhantomData<Inclusion>);

impl<Inclusion: crate::Held> crate::Stage for Written<Inclusion> {
    type Path = PathText;
    type Repositories = Vec<RepositoryEntry<Inclusion>>;
}

/// A path as a file says one: text, and not none of it. Where it leads is not said yet: a
/// relative one is relative to the file it is in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct PathText(String);

/// A path that is said is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the path is empty")]
pub struct EmptyPathError;

impl TryFrom<String> for PathText {
    type Error = EmptyPathError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        // An empty path is none: joined to a directory it would be the directory itself.
        if text.is_empty() {
            return Err(EmptyPathError);
        }
        Ok(Self(text))
    }
}

impl PathText {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PathText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An entry of `repositories`: an access rule, or the rules of other files in its place,
/// which are `Inclusion`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(
    try_from = "ReadEntry<Inclusion>",
    bound(deserialize = "Inclusion: serde::Deserialize<'de>")
)]
pub enum RepositoryEntry<Inclusion = RepositoriesInclude> {
    /// An access rule.
    Rule(Box<Repository>),

    /// The rules of other files, which go where this entry is.
    Include(Inclusion),
}

/// An entry of `repositories` as it is read: the first of these that it fits. Read as one of
/// several, an entry that fits none would only be said to fit none, so the last of these
/// fits any entry and keeps what is wrong with it as a rule, to be said then.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum ReadEntry<Inclusion> {
    /// The rules of other files.
    Include(Inclusion),

    /// An entry that has `include` and isn't that.
    NotInclude(HasInclude),

    /// An access rule, or why the entry isn't one.
    Rule(#[serde(deserialize_with = "with_its_error")] Result<Box<Repository>, String>),
}

/// An entry that has the `include` key, whatever else it has.
#[derive(serde::Deserialize)]
struct HasInclude {
    /// The key.
    #[serde(rename = "include")]
    _include: serde::de::IgnoredAny,
}

/// Reads a value, and keeps why it couldn't be read in place of failing: what is wrong, after
/// the key it is wrong at.
fn with_its_error<'de, Deserializer, Value>(
    deserializer: Deserializer,
) -> Result<Result<Value, String>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    Value: serde::Deserialize<'de>,
{
    Ok(
        serde_path_to_error::deserialize(deserializer).map_err(|error| {
            let path = error.path().to_string();
            let error = error.into_inner().to_string();
            match (path.as_str(), error.starts_with('[')) {
                (".", _) => error,
                // What is wrong is at a place in a list that is at the key.
                (_, true) => format!("{path}{error}"),
                (_, false) => format!("{path}: {error}"),
            }
        }),
    )
}

/// Reads a value that is written as text, and keeps why the text isn't one in place of
/// failing. What isn't text is not read.
fn text_with_its_error<'de, Deserializer, Value>(
    deserializer: Deserializer,
) -> Result<Result<crate::Parsed<Value>, String>, Deserializer::Error>
where
    Deserializer: serde::Deserializer<'de>,
    Value: std::str::FromStr<Err: std::fmt::Display>,
{
    let text = <String as serde::Deserialize>::deserialize(deserializer)?;
    Ok(text
        .parse()
        .map(crate::Parsed)
        .map_err(|error: Value::Err| error.to_string()))
}

/// What can't be read, as it was kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
struct KeptError(String);

/// Why an entry of `repositories` is neither a rule nor an include.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum ReadEntryError {
    /// It has `include` and isn't an include.
    #[error(
        "an entry with `include` holds a file there, or a list of files that isn't empty, \
         and no other key"
    )]
    NotInclude,

    /// It isn't a rule.
    #[error("{0}")]
    NotRule(String),
}

impl<Inclusion> TryFrom<ReadEntry<Inclusion>> for RepositoryEntry<Inclusion> {
    type Error = ReadEntryError;

    fn try_from(read: ReadEntry<Inclusion>) -> Result<Self, Self::Error> {
        match read {
            ReadEntry::Include(include) => Ok(Self::Include(include)),
            ReadEntry::NotInclude(_) => Err(ReadEntryError::NotInclude),
            ReadEntry::Rule(Ok(rule)) => Ok(Self::Rule(rule)),
            ReadEntry::Rule(Err(error)) => Err(ReadEntryError::NotRule(error)),
        }
    }
}

/// What an entry of `repositories` that includes files holds as it is written: their names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoriesInclude {
    /// The files.
    pub include: IncludeFiles,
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

/// The files an `include` names: one, or several.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum IncludeFiles {
    /// One file.
    One(PathText),

    /// Several, in order.
    Several(Vec1<PathText>),
}

impl IncludeFiles {
    /// The files, in order.
    pub fn files(&self) -> &Slice1<PathText> {
        match self {
            Self::One(file) => mitsein::slice1::from_ref(file),
            Self::Several(files) => files.as_slice1(),
        }
    }
}

/// An access rule, as an entry of `repositories` says one: what its keys say together, with
/// what it leaves out filled in. What it names, the identities, the credential list and the
/// push presets, are names still.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "ReadRepository")]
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

/// An entry of a rule's `push`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushPart {
    /// Refs, and what a push may do to them.
    Rule(gr_policy::access::PushRule),

    /// The entries of the preset of this name, in this entry's place.
    Preset(String),
}

/// What is wrong with an access rule, as its keys say it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepositoryError {
    /// The rule names no identities.
    #[error("identities is empty")]
    NoIdentities,

    /// The rule names no repository.
    #[error("the rule names no repository: set `url`, or `urls` for several")]
    NoUrl,

    /// The rule names its repositories in both keys.
    #[error("`url` is for one pattern and `urls` for several: set one of them")]
    UrlAndUrls,

    /// `urls` lists nothing.
    #[error("urls is empty")]
    NoUrls,

    /// The rule says what it allows in a key that no longer says it.
    #[error(
        "`{key}` is no longer a key of a rule. A rule lets its identities fetch unless it says \
         `fetch = false`, and lets them push what `push` says: `push = true` for any ref, or a \
         list such as `push = [\"refs/heads/agent/*\"]`. To keep a push from deleting, an \
         entry of the list says so: `{{ refs = [\"refs/heads/agent/*\"], delete = false }}`"
    )]
    Moved {
        /// The key.
        key: &'static str,
    },

    /// The rule allows neither fetching nor any push.
    #[error("the rule allows nothing: it has `fetch = false` and no `push`")]
    AllowsNothing,

    /// `push` lists nothing, so no push could change anything.
    #[error("push is empty; leave it out to allow no push, or say `push = true` for any ref")]
    EmptyPush,

    /// An entry of `push` is invalid.
    #[error("push[{index}]: {error}")]
    Push {
        /// The entry's place in the list, counted from 0.
        index: usize,

        /// What is wrong with it.
        error: PushError,
    },
}

impl TryFrom<ReadRepository> for Repository {
    type Error = RepositoryError;

    fn try_from(raw: ReadRepository) -> Result<Self, Self::Error> {
        let identities: Vec<_> = raw.identities.into_iter().map(|name| name.0).collect();
        let identities = identities
            .try_into()
            .map_err(|_| RepositoryError::NoIdentities)?;
        // The repositories are said in one of two keys: one pattern, or a list of them.
        let urls = match (raw.url, raw.urls) {
            (Some(crate::Parsed(url)), None) => Vec1::from_one(url),
            (None, Some(urls)) => {
                let urls: Vec<_> = urls.into_iter().map(|url| url.0).collect();
                urls.try_into().map_err(|_| RepositoryError::NoUrls)?
            }
            (Some(_), Some(_)) => return Err(RepositoryError::UrlAndUrls),
            (None, None) => return Err(RepositoryError::NoUrl),
        };
        // What a rule allows was said in other keys once. A file that still has one of them
        // is told what says it now, and isn't read as if it had said nothing.
        let moved = [
            ("allow", raw.allow.is_some()),
            ("push_refs", raw.push_refs.is_some()),
            ("allow_delete", raw.allow_delete.is_some()),
        ];
        if let Some((key, _)) = moved.into_iter().find(|(_, set)| *set) {
            return Err(RepositoryError::Moved { key });
        }
        let push = match raw.push {
            None | Some(Push::Any(false)) => None,
            Some(Push::Any(true)) => {
                let anything = gr_policy::access::PushRules::anything().0;
                let parts = anything.into_iter1().map(PushPart::Rule);
                Some(Pushes::Parts(parts.collect1()))
            }
            Some(Push::Preset(named)) => Some(Pushes::Preset(named.preset)),
            Some(Push::Rules(entries)) => {
                let mut parts = Vec::new();
                for (index, entry) in entries.into_iter().enumerate() {
                    parts.push(match entry {
                        PushEntry::Preset(named) => PushPart::Preset(named.preset),
                        entry => PushPart::Rule(
                            entry
                                .rule()
                                .map_err(|error| RepositoryError::Push { index, error })?,
                        ),
                    });
                }
                let parts = Vec1::try_from(parts).map_err(|_| RepositoryError::EmptyPush)?;
                Some(Pushes::Parts(parts))
            }
        };
        let allows = match (raw.fetch.unwrap_or(true), push) {
            (true, None) => Allows::Fetch,
            (true, Some(push)) => Allows::FetchAndPush(push),
            (false, Some(push)) => Allows::Push(push),
            (false, None) => return Err(RepositoryError::AllowsNothing),
        };
        Ok(Self {
            identities,
            urls,
            upstream_credential: raw.upstream_credential.0,
            allows,
            confirm: raw.confirm.unwrap_or(false),
        })
    }
}

/// An access rule as it is written, key by key.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "crate::deserialize_present")])]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRepository {
    /// The identities the rule is for.
    identities: Vec<crate::Parsed<gr_policy::IdentityName>>,

    /// A pattern over the URLs of the repositories the entry is for, where it is one.
    url: Option<crate::Parsed<gr_repo_url::Pattern>>,

    /// Patterns over the URLs of the repositories the entry is for, in place of `url`, where
    /// they are several: the entry is for a repository that any of them matches.
    urls: Option<Vec<crate::Parsed<gr_repo_url::Pattern>>>,

    /// The name of the upstream credential list.
    upstream_credential: crate::Parsed<crate::credential::Name>,

    /// Whether the identities may fetch; they may if absent.
    fetch: Option<bool>,

    /// What the identities may push; nothing if absent.
    push: Option<Push>,

    /// Where a rule said read-only or read-write, before `fetch` and `push`. Read so that a
    /// file that still has it can be told what says it now.
    allow: Option<Permission>,

    /// Where a rule had the refs a push may change, read for the same reason.
    push_refs: Option<Vec<String>>,

    /// Where a rule said whether a push may delete refs, read for the same reason.
    allow_delete: Option<bool>,

    /// Whether someone is asked, through the control API, before a request the rule allows
    /// goes ahead; nobody is if absent.
    confirm: Option<bool>,
}

/// What a rule's `push` says.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "ReadPush")]
pub enum Push {
    /// `true` for any push to any ref, `false` for none.
    Any(bool),

    /// The entries of a push preset.
    Preset(PresetRef),

    /// Entries, the first of which that names a ref decides for it.
    Rules(Vec<PushEntry>),
}

/// A rule's `push` as it is read: the first of these that it fits, the last of which fits
/// anything and keeps what is wrong with it.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum ReadPush {
    /// `true` or `false`.
    Any(bool),

    /// A push preset.
    Preset(PresetRef),

    /// Entries, or why they aren't.
    Rules(#[serde(deserialize_with = "with_its_error")] Result<Vec<PushEntry>, String>),
}

impl TryFrom<ReadPush> for Push {
    type Error = KeptError;

    fn try_from(read: ReadPush) -> Result<Self, Self::Error> {
        match read {
            ReadPush::Any(any) => Ok(Self::Any(any)),
            ReadPush::Preset(preset) => Ok(Self::Preset(preset)),
            ReadPush::Rules(rules) => rules.map(Self::Rules).map_err(KeptError),
        }
    }
}

/// An entry of a rule's `push`, or of a push preset.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "ReadPushEntry")]
pub enum PushEntry {
    /// A glob over ref names: a push to a ref it matches may do anything.
    Refs(crate::Parsed<gr_policy::RefGlob>),

    /// The entries of a push preset, which go where this entry is.
    Preset(PresetRef),

    /// Refs, and what a push to them may do.
    Rule(PushRule),
}

/// An entry of `push` as it is read: the first of these that it fits, the last of which fits
/// anything and keeps what is wrong with it.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum ReadPushEntry {
    /// Text: a glob, or why it isn't one.
    Refs(
        #[serde(deserialize_with = "text_with_its_error")]
        Result<crate::Parsed<gr_policy::RefGlob>, String>,
    ),

    /// A push preset.
    Preset(PresetRef),

    /// Refs and what a push to them may do, or why the entry isn't that.
    Rule(#[serde(deserialize_with = "with_its_error")] Result<PushRule, String>),
}

impl TryFrom<ReadPushEntry> for PushEntry {
    type Error = KeptError;

    fn try_from(read: ReadPushEntry) -> Result<Self, Self::Error> {
        match read {
            ReadPushEntry::Refs(glob) => glob.map(Self::Refs).map_err(KeptError),
            ReadPushEntry::Preset(preset) => Ok(Self::Preset(preset)),
            ReadPushEntry::Rule(rule) => rule.map(Self::Rule).map_err(KeptError),
        }
    }
}

/// The name of one of the configuration's `push_presets`, said as a table with the one key
/// `preset`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "std::collections::BTreeMap<String, String>")]
pub struct PresetRef {
    /// The name.
    pub preset: String,
}

/// A table that names no preset: it has other keys than `preset`, or not that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected a table with the one key `preset`")]
pub struct NoPresetRefError;

/// Read from a table, and from nothing else: a list of one string is not a preset's name,
/// which is what a struct would also be read from.
impl TryFrom<std::collections::BTreeMap<String, String>> for PresetRef {
    type Error = NoPresetRefError;

    fn try_from(
        mut table: std::collections::BTreeMap<String, String>,
    ) -> Result<Self, Self::Error> {
        match (table.remove("preset"), table.is_empty()) {
            (Some(preset), true) => Ok(Self { preset }),
            _ => Err(NoPresetRefError),
        }
    }
}

/// Refs, and what a push may do to them. What it doesn't say a push may not do, it may.
#[serde_with::apply(Option => #[serde(default, deserialize_with = "crate::deserialize_present")])]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRule {
    /// Globs over the refs.
    pub refs: Vec<crate::Parsed<gr_policy::RefGlob>>,

    /// Whether a push may create one of them.
    pub create: Option<bool>,

    /// Whether a push may move one of them.
    pub update: Option<bool>,

    /// Whether a push may create or move one of them: both of the two above at once, in
    /// place of them.
    pub write: Option<bool>,

    /// Whether a push may delete one of them.
    pub delete: Option<bool>,

    /// Whether no push may touch them, in place of the four above: `true` also takes them out
    /// of what an entry after this one is for.
    pub readonly: Option<bool>,
}

/// What an access rule allowed, when a rule said it in one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    /// Fetching only.
    Ro,

    /// Fetching and pushing.
    Rw,
}

/// What is wrong with an entry of a rule's `push`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The entry is for no refs.
    #[error("refs is empty")]
    NoRefs,

    /// `write` is set next to one of the two it stands for.
    #[error("`write` says both `create` and `update`: set it, or them")]
    WriteAndItsParts,

    /// The entry names a preset the configuration doesn't have.
    #[error("there is no push preset {0:?}")]
    UnknownPreset(String),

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

impl PushEntry {
    /// What the entry says of the refs it is for, if it says it itself: an entry that names a
    /// preset says what the preset does.
    pub fn rule(self) -> Result<gr_policy::access::PushRule, PushError> {
        let entry = self;
        let matching = |globs: Vec<crate::Parsed<gr_policy::RefGlob>>| {
            let globs: Vec<_> = globs.into_iter().map(|glob| glob.0).collect();
            let globs = globs.try_into().map_err(|_| PushError::NoRefs)?;
            Ok::<_, PushError>(gr_policy::access::RefFilter::Matching(globs))
        };
        let raw = match entry {
            PushEntry::Refs(glob) => {
                return Ok(gr_policy::access::PushRule::anything(matching(vec![glob])?));
            }
            // A preset is made of entries of its own, and names no other.
            PushEntry::Preset(_) => return Err(PushError::PresetInPreset),
            PushEntry::Rule(raw) => raw,
        };
        let refs = matching(raw.refs)?;
        // Read-only is said in place of what a push may do, not beside it.
        if raw.readonly == Some(true) {
            let parts = [raw.create, raw.update, raw.write, raw.delete];
            if parts.iter().any(Option::is_some) {
                return Err(PushError::ReadonlyAndChanges);
            }
            return Ok(gr_policy::access::PushRule::refusing(refs));
        }
        let (create, update) = match (raw.write, raw.create, raw.update) {
            (Some(write), None, None) => (write, write),
            (None, create, update) => (create.unwrap_or(true), update.unwrap_or(true)),
            (Some(_), _, _) => return Err(PushError::WriteAndItsParts),
        };
        let delete = raw.delete.unwrap_or(true);
        let changes = gr_policy::access::Changes::new(create, update, delete)
            .ok_or(PushError::AllowsNothing)?;
        Ok(gr_policy::access::PushRule {
            refs,
            pushes: gr_policy::access::Pushes::Allowed(changes),
        })
    }
}
