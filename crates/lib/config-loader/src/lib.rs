//! Loading the reflector's configuration: finding the file, parsing it into
//! [`gr_config::file::Config`] in the format its extension names, and checking it.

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

    /// Parses `text` in this format.
    pub fn parse(self, text: &str) -> Result<gr_config::file::Config, ParseError> {
        match self {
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
        }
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

/// The path of the control API's socket under `config`, if it has one.
pub fn control_socket(
    config: &gr_config::Config,
) -> Result<Option<std::path::PathBuf>, NoDefaultControlSocketError> {
    match &config.control_socket {
        None => Ok(None),
        Some(gr_config::ControlSocket::Default) => default_control_socket()
            .map(Some)
            .ok_or(NoDefaultControlSocketError),
        Some(gr_config::ControlSocket::Path(path)) => Ok(Some(path.clone())),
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
        /// The file.
        path: std::path::PathBuf,

        /// Why.
        error: std::io::Error,
    },

    /// What the file holds is invalid.
    #[error(transparent)]
    Text(#[from] TextError),
}

/// Why a configuration file's text is invalid.
#[derive(Debug, thiserror::Error)]
pub enum TextError {
    /// The text isn't a configuration as one is written.
    #[error(transparent)]
    Parse(#[from] ParseTextError),

    /// The configuration in the text is invalid.
    #[error(transparent)]
    Check(#[from] CheckFileError),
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
        /// The file.
        path: std::path::PathBuf,
    },

    /// The text isn't of the configuration's shape.
    #[error("{}: {error}", path.display())]
    Parse {
        /// The file.
        path: std::path::PathBuf,

        /// What is wrong with it.
        error: ParseError,
    },
}

/// The configuration a file holds is invalid.
#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", path.display())]
pub struct CheckFileError {
    /// The file.
    pub path: std::path::PathBuf,

    /// What is wrong with it.
    pub error: Box<gr_config::CheckError>,
}

/// Why a configuration file couldn't be read as it is written.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The file couldn't be read.
    #[error("reading {}: {error}", path.display())]
    Read {
        /// The file.
        path: std::path::PathBuf,

        /// Why.
        error: std::io::Error,
    },

    /// What the file holds isn't a configuration as one is written.
    #[error(transparent)]
    Parse(#[from] ParseTextError),
}

/// Reads the configuration file at `path` in the format its extension names, and checks it.
/// Relative paths in it are relative to its directory.
pub fn load(path: &std::path::Path) -> Result<gr_config::Config, LoadError> {
    let text = std::fs::read_to_string(path).map_err(|error| LoadError::Read {
        path: path.to_owned(),
        error,
    })?;
    Ok(load_text(path, &text)?)
}

/// Checks `text` as the content of the configuration file at `path`: in the format its
/// extension names, with relative paths relative to its directory.
pub fn load_text(path: &std::path::Path, text: &str) -> Result<gr_config::Config, TextError> {
    Ok(check(path, parse_text(path, text)?)?)
}

/// Reads the configuration file at `path` as it is written, in the format its extension
/// names, without checking it.
pub fn read(path: &std::path::Path) -> Result<gr_config::file::Config, ReadError> {
    let text = std::fs::read_to_string(path).map_err(|error| ReadError::Read {
        path: path.to_owned(),
        error,
    })?;
    Ok(parse_text(path, &text)?)
}

/// Reads `text` as the content of the configuration file at `path`, in the format its
/// extension names, without checking it.
pub fn parse_text(
    path: &std::path::Path,
    text: &str,
) -> Result<gr_config::file::Config, ParseTextError> {
    let format = Format::from_path(path).ok_or_else(|| ParseTextError::UnknownFormat {
        path: path.to_owned(),
    })?;
    format.parse(text).map_err(|error| ParseTextError::Parse {
        path: path.to_owned(),
        error,
    })
}

/// Checks `file`, a configuration as written that is the file at `path` or was made from it:
/// relative paths are relative to the file's directory.
pub fn check(
    path: &std::path::Path,
    file: gr_config::file::Config,
) -> Result<gr_config::Config, CheckFileError> {
    let home = dirs::home_dir();
    let bases = gr_config::PathBases {
        dir: path.parent().unwrap_or_else(|| std::path::Path::new("")),
        home: home.as_deref(),
    };
    gr_config::Config::check(file, bases).map_err(|error| CheckFileError {
        path: path.to_owned(),
        error: Box::new(error),
    })
}

#[cfg(test)]
mod tests;
