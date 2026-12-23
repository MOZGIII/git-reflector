//! Loading the reflector's configuration: finding the file, reading it as a
//! [`gr_config::FileConfig`] in the format its extension names, and reading the files it
//! includes into it.

pub mod edit;

/// The file names looked for in a configuration directory, in the order they are tried.
pub const FILE_NAMES: [&str; 5] = [
    "config.json",
    "config.toml",
    "config.yaml",
    "config.yml",
    "config.jsonc",
];

/// A configuration file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
#[strum(serialize_all = "UPPERCASE")]
pub enum Format {
    /// JSON with comments and trailing commas: `.json` or `.jsonc`. Plain JSON is JSONC too.
    Jsonc,

    /// TOML: `.toml`.
    Toml,

    /// YAML: `.yaml` or `.yml`.
    Yaml,
}

/// Why a configuration file isn't of the configuration's shape.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// It isn't JSONC of the configuration's shape.
    #[error(transparent)]
    Jsonc(jsonc_parser::errors::ParseError),

    /// A JSONC object has the same key twice, which JSONC takes as the last one silently.
    #[error("{0} appears twice")]
    JsoncDuplicateKey(String),

    /// It isn't TOML of the configuration's shape.
    #[error(transparent)]
    Toml(Box<toml::de::Error>),

    /// It isn't YAML of the configuration's shape.
    #[error(transparent)]
    Yaml(Box<serde_saphyr::Error>),

    /// What is wrong is at a key of the file.
    #[error("{at}: {error}")]
    At {
        /// The key, with the keys and the places in lists that lead to it, as in
        /// `repositories[2].urls[1]`.
        at: String,

        /// What is wrong there, as the format's parser says it, with where it is in the text.
        error: Box<ParseError>,
    },
}

thread_local! {
    /// The key at which the text this thread read last was wrong, if it was wrong at one.
    ///
    /// A parser is handed a type to read and gives back what it read or its own error, and
    /// takes nothing else along: this is how the key gets out from under it, with the error
    /// left as the parser made it, which is how it has its place in the text.
    static WRONG_AT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// A value that is read with the key it goes wrong at kept track of.
struct Tracked<Value>(Value);

impl<'de, Value: serde::Deserialize<'de>> serde::Deserialize<'de> for Tracked<Value> {
    fn deserialize<Deserializer: serde::Deserializer<'de>>(
        deserializer: Deserializer,
    ) -> Result<Self, Deserializer::Error> {
        let read = serde_path_to_error::deserialize(deserializer);
        let (at, read) = match read {
            Ok(value) => (None, Ok(Self(value))),
            Err(error) => {
                let at = error.path().to_string();
                // What is wrong with the whole of the text is at no key.
                ((at != ".").then_some(at), Err(error.into_inner()))
            }
        };
        WRONG_AT.set(at);
        read
    }
}

impl Format {
    /// The format a file's extension names, if any.
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?.to_ascii_lowercase();
        match extension.as_str() {
            "json" | "jsonc" => Some(Self::Jsonc),
            "toml" => Some(Self::Toml),
            "yaml" | "yml" => Some(Self::Yaml),
            _ => None,
        }
    }

    /// Parses `text` in this format, as a configuration file.
    pub fn parse(self, text: &str) -> Result<gr_config::FileConfig, ParseError> {
        self.parse_any(text)
    }

    /// Parses `text` in this format, as a configuration file or as one that one includes.
    fn parse_any<Parsed: serde::de::DeserializeOwned>(
        self,
        text: &str,
    ) -> Result<Parsed, ParseError> {
        WRONG_AT.set(None);
        let read: Result<Tracked<Parsed>, ParseError> = match self {
            Self::Jsonc => {
                let root = jsonc_parser::cst::CstRootNode::parse(text, &jsonc_options())
                    .map_err(ParseError::Jsonc)?;
                if let Some(key) = root.value().and_then(|value| duplicate_key(&value, "")) {
                    return Err(ParseError::JsoncDuplicateKey(key));
                }
                jsonc_parser::parse_to_serde_value(text, &jsonc_options())
                    .map_err(ParseError::Jsonc)
            }
            Self::Toml => toml::from_str(text).map_err(|e| ParseError::Toml(Box::new(e))),
            Self::Yaml => serde_saphyr::from_str(text).map_err(|e| ParseError::Yaml(Box::new(e))),
        };
        read.map(|read| read.0)
            .map_err(|error| match WRONG_AT.take() {
                Some(at) => ParseError::At {
                    at,
                    error: Box::new(error),
                },
                None => error,
            })
    }
}

/// The first key that appears twice in an object in `node`, as a path from `at`, if any does.
fn duplicate_key(node: &jsonc_parser::cst::CstNode, at: &str) -> Option<String> {
    if let Some(object) = node.as_object() {
        let mut seen = std::collections::HashSet::new();
        for property in object.properties() {
            // Loose property names are off, so every name is a string literal.
            let name = property
                .name()
                .and_then(|name| name.as_string_lit())
                .and_then(|literal| literal.decoded_value().ok());
            let path = match &name {
                Some(name) if at.is_empty() => name.clone(),
                Some(name) => format!("{at}.{name}"),
                None => at.to_owned(),
            };
            if let Some(name) = name
                && !seen.insert(name)
            {
                return Some(path);
            }
            if let Some(found) = property
                .value()
                .and_then(|value| duplicate_key(&value, &path))
            {
                return Some(found);
            }
        }
    } else if let Some(array) = node.as_array() {
        for (index, element) in array.elements().iter().enumerate() {
            if let Some(found) = duplicate_key(element, &format!("{at}[{index}]")) {
                return Some(found);
            }
        }
    }
    None
}

/// JSONC as editors know it: JSON plus comments and trailing commas, and none of JSON5's other
/// extensions.
fn jsonc_options() -> jsonc_parser::ParseOptions {
    jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    }
}

/// The configuration file found in a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedFile {
    /// The file to use: the first of [`FILE_NAMES`] that exists.
    pub path: std::path::PathBuf,

    /// Files of later names that exist too, and are ignored.
    pub shadowed: Vec<std::path::PathBuf>,
}

/// The directory the configuration is in unless told otherwise: `git-reflector` in the
/// platform's configuration directory.
pub fn default_dir() -> Option<std::path::PathBuf> {
    dirs::config_dir().map(|dir| dir.join("git-reflector"))
}

/// The name of the control API's socket in the place a client looks in without being told.
const CONTROL_SOCKET_NAME: &str = "control.sock";

/// The place of the control API's socket that a client looks in without being told: the user's
/// runtime directory, where the platform has one, and else the configuration directory.
fn default_control_socket() -> Option<std::path::PathBuf> {
    dirs::runtime_dir()
        .map(|dir| dir.join("git-reflector"))
        .or_else(default_dir)
        .map(|dir| dir.join(CONTROL_SOCKET_NAME))
}

/// The control API's socket was to go in the default place, and the platform has none.
#[derive(Debug, thiserror::Error)]
#[error("there is no default place for the control socket on this platform; give a path")]
pub struct NoDefaultControlSocketError;

/// Where the control API's socket is under `loaded`, if it is to be served.
pub fn control_socket(
    loaded: &Loaded,
) -> Result<Option<std::path::PathBuf>, NoDefaultControlSocketError> {
    match &loaded.config.control_socket {
        gr_config::ControlSocket::Nowhere => Ok(None),
        gr_config::ControlSocket::Default => default_control_socket()
            .map(Some)
            .ok_or(NoDefaultControlSocketError),
        gr_config::ControlSocket::Path(path) => Ok(Some(loaded.bases.resolve(path))),
    }
}

/// Finds the configuration file in `dir`, trying [`FILE_NAMES`] in order.
pub fn locate(dir: &std::path::Path) -> Option<LocatedFile> {
    let mut found = FILE_NAMES
        .iter()
        .map(|name| dir.join(name))
        .filter(|path| path.is_file());
    let path = found.next()?;
    Some(LocatedFile {
        path,
        shadowed: found.collect(),
    })
}

/// Why the configuration file couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file couldn't be read.
    #[error("reading {}: {error}", path.display())]
    Read {
        /// The configuration file that was to be read.
        path: std::path::PathBuf,

        /// What the file system said.
        error: std::io::Error,
    },

    /// What the file holds is invalid.
    #[error(transparent)]
    Text(#[from] TextError),
}

/// Why a file that a configuration file includes, itself or through others, couldn't be had.
#[derive(Debug, thiserror::Error)]
pub enum IncludeError {
    /// The included file couldn't be read, or doesn't hold what one holds.
    #[error(transparent)]
    File(#[from] ReadIncludedError),

    /// The files include each other in a way they may not.
    #[error(transparent)]
    Walk(#[from] gr_config_build::include_repositories::Error),

    /// Files that are included were left unread.
    #[error(transparent)]
    Unfinished(#[from] gr_config_build::include_repositories::UnfinishedError),
}

/// Why one file that is included couldn't be read as one.
#[derive(Debug, thiserror::Error)]
pub enum ReadIncludedError {
    /// The file couldn't be read.
    #[error(
        "reading {}, which {} includes at repositories[{index}]: {error}",
        file.display(),
        path.display()
    )]
    Read {
        /// The file the `include` is in.
        path: std::path::PathBuf,

        /// The place there, counted from 0, of the entry that includes the file.
        index: usize,

        /// The included file.
        file: std::path::PathBuf,

        /// What the file system said.
        error: std::io::Error,
    },

    /// What the file holds isn't access rules as they are written.
    #[error(transparent)]
    Parse(#[from] ParseTextError),
}

/// Why a configuration file's text is invalid.
#[derive(Debug, thiserror::Error)]
pub enum TextError {
    /// The text isn't a configuration as one is written.
    #[error(transparent)]
    Parse(#[from] ParseTextError),

    /// A file it includes couldn't be had.
    #[error(transparent)]
    Include(#[from] IncludeError),
}

/// Why a configuration file's text isn't a configuration as one is written.
#[derive(Debug, thiserror::Error)]
pub enum ParseTextError {
    /// The file's extension names no format.
    #[error(
        "{}: unknown configuration format; name the file *.json, *.jsonc, *.toml, *.yaml or *.yml",
        path.display()
    )]
    UnknownFormat {
        /// The file whose name ends in none of the extensions that are known.
        path: std::path::PathBuf,
    },

    /// The text isn't of the configuration's shape.
    #[error("{}: {error}", path.display())]
    Parse {
        /// The file whose text is wrong.
        path: std::path::PathBuf,

        /// What is wrong with it.
        error: ParseError,
    },
}

/// A configuration as it is loaded: what its file and the files that one includes say, with
/// what tells where its paths lead.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// What the file and the files it includes say, as one configuration.
    pub config: gr_config::Config,

    /// Where the paths it names lead: relative ones to the file's directory, and `~/` to the
    /// home directory.
    pub bases: gr_config::Bases,

    /// The files the configuration file includes, by their whole paths.
    pub included_files: Vec<std::path::PathBuf>,
}

/// Reads the configuration file at `path` in the format its extension names, with the files
/// it includes.
pub fn load(path: &std::path::Path) -> Result<Loaded, LoadError> {
    let text = std::fs::read_to_string(path).map_err(|error| LoadError::Read {
        path: path.to_owned(),
        error,
    })?;
    Ok(load_text(path, &text)?)
}

/// Reads `text` as the content of the configuration file at `path`, in the format its
/// extension names. The files it includes are read, as they are when the file itself is.
pub fn load_text(path: &std::path::Path, text: &str) -> Result<Loaded, TextError> {
    let built = build(path, parse_text(path, text)?)?;
    Ok(Loaded {
        config: built.config,
        bases: path_bases(path, dirs::home_dir()),
        included_files: built.included_files,
    })
}

/// Where the paths that the file at `path` names lead: relative ones to its directory, and
/// `~/` to `home`.
fn path_bases(path: &std::path::Path, home: Option<std::path::PathBuf>) -> gr_config::Bases {
    gr_config::Bases {
        dir: path.parent().map(ToOwned::to_owned).unwrap_or_default(),
        home,
    }
}

/// Makes the configuration of `file`, the configuration file at `path` as it is written, and
/// of the files it includes, each read in the format its extension names.
///
/// Which files are wanted, and what is made of them, is the build's to say; reading them is
/// all that is done here, those wanted at one time each on a thread of its own.
fn build(
    path: &std::path::Path,
    file: gr_config::FileConfig,
) -> Result<gr_config_build::Built, IncludeError> {
    let home = dirs::home_dir();
    let mut build = gr_config_build::Build::start(file, path.to_owned(), identity(path));
    loop {
        let wanted = build.wanted();
        if wanted.is_empty() {
            return Ok(build.finish()?);
        }
        // Where each is, before any is read: a file that wouldn't be taken isn't read.
        let mut found = Vec::new();
        for wanted in &wanted {
            // A path an entry names is relative to the directory of the file the entry is in.
            let path = path_bases(&wanted.from, home.clone()).resolve(&wanted.named);
            let identity = identity(&path);
            build.admits(&wanted.ticket, &path, &identity)?;
            found.push((wanted, path, identity));
        }
        let read: Vec<_> = if let [(wanted, path, identity)] = found.as_slice() {
            vec![read_wanted(wanted, path, identity)]
        } else {
            std::thread::scope(|scope| {
                let reading: Vec<_> = found
                    .iter()
                    .map(|(wanted, path, identity)| {
                        scope.spawn(move || read_wanted(wanted, path, identity))
                    })
                    .collect();
                let read = reading.into_iter().map(|reading| {
                    reading
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                });
                read.collect()
            })
        };
        // In the order they are named, so that what is wrong is the same each time.
        for (wanted, read) in wanted.into_iter().zip(read) {
            build.supply(wanted.ticket, read?)?;
        }
    }
}

/// What tells the file at `path` from others: a file is the one it is whatever path names
/// it, so files are told apart as they resolve.
fn identity(path: &std::path::Path) -> std::path::PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Reads the file at `path`, which a walk wants and `identity` tells from others, in the
/// format its extension names.
fn read_wanted(
    wanted: &gr_config_build::include_repositories::Wanted,
    path: &std::path::Path,
    identity: &std::path::Path,
) -> Result<gr_config_build::include_repositories::Read, ReadIncludedError> {
    let text = std::fs::read_to_string(path).map_err(|error| ReadIncludedError::Read {
        path: wanted.from.clone(),
        index: wanted.index,
        file: path.to_owned(),
        error,
    })?;
    let held: gr_config::repositories::File = parse_as(path, &text)?;
    Ok(gr_config_build::include_repositories::Read {
        path: path.to_owned(),
        identity: identity.to_owned(),
        entries: held.repositories,
    })
}

/// Reads `text` as the content of the configuration file at `path`, in the format its
/// extension names. The files it includes are not read.
pub fn parse_text(
    path: &std::path::Path,
    text: &str,
) -> Result<gr_config::FileConfig, ParseTextError> {
    parse_as(path, text)
}

/// Reads `text` as the content of the file at `path`, in the format its extension names.
fn parse_as<Parsed: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    text: &str,
) -> Result<Parsed, ParseTextError> {
    let format = Format::from_path(path).ok_or_else(|| ParseTextError::UnknownFormat {
        path: path.to_owned(),
    })?;
    format
        .parse_any(text)
        .map_err(|error| ParseTextError::Parse {
            path: path.to_owned(),
            error,
        })
}

#[cfg(test)]
mod tests;
