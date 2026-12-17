//! Loading the reflector's configuration: finding the file, parsing it into
//! [`git_reflector_config::file::Config`] in the format its extension names, and checking it.

/// A configuration to start from, in TOML.
pub const STARTER: &str = include_str!("starter.toml");

/// The name [`STARTER`] goes under in a configuration directory.
pub const STARTER_FILE_NAME: &str = "config.toml";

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
    pub fn parse(self, text: &str) -> Result<git_reflector_config::file::Config, ParseError> {
        match self {
            Self::Jsonc => jsonc_parser::parse_to_serde_value(text, &jsonc_options())
                .map_err(ParseError::Jsonc),
            Self::Toml => toml::from_str(text).map_err(|e| ParseError::Toml(Box::new(e))),
            Self::Yaml => serde_saphyr::from_str(text).map_err(|e| ParseError::Yaml(Box::new(e))),
        }
    }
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

    /// The configuration in the text is invalid.
    #[error("{}: {error}", path.display())]
    Check {
        /// The file.
        path: std::path::PathBuf,

        /// What is wrong with it.
        error: Box<git_reflector_config::CheckError>,
    },
}

/// Reads the configuration file at `path` in the format its extension names, and checks it.
/// Relative paths in it are relative to its directory.
pub fn load(path: &std::path::Path) -> Result<git_reflector_config::Config, LoadError> {
    let text = std::fs::read_to_string(path).map_err(|error| LoadError::Read {
        path: path.to_owned(),
        error,
    })?;
    Ok(load_text(path, &text)?)
}

/// Checks `text` as the content of the configuration file at `path`: in the format its
/// extension names, with relative paths relative to its directory.
pub fn load_text(
    path: &std::path::Path,
    text: &str,
) -> Result<git_reflector_config::Config, TextError> {
    let format = Format::from_path(path).ok_or_else(|| TextError::UnknownFormat {
        path: path.to_owned(),
    })?;
    let file = format.parse(text).map_err(|error| TextError::Parse {
        path: path.to_owned(),
        error,
    })?;
    let home = dirs::home_dir();
    let paths = git_reflector_config::Paths {
        dir: path.parent().unwrap_or_else(|| std::path::Path::new("")),
        home: home.as_deref(),
    };
    git_reflector_config::Config::check(file, paths).map_err(|error| TextError::Check {
        path: path.to_owned(),
        error: Box::new(error),
    })
}

/// Something in a configuration that is allowed but likely a mistake.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoadWarning {
    /// The configuration itself shows it.
    #[error(transparent)]
    Config(#[from] git_reflector_config::Warning),

    /// A credential's key file doesn't exist.
    #[error("upstream_credentials.{name}[{index}]: {} does not exist", path.display())]
    MissingKeyFile {
        /// The chain the credential is in.
        name: git_reflector_config::CredentialName,

        /// The credential's index in the chain.
        index: usize,

        /// The key file.
        path: std::path::PathBuf,
    },
}

/// What in `config` is allowed but likely a mistake: [`Config::warnings`], and what a look at
/// the file system finds, such as key files that don't exist.
///
/// [`Config::warnings`]: git_reflector_config::Config::warnings
pub fn warnings(config: &git_reflector_config::Config) -> Vec<LoadWarning> {
    let mut warnings: Vec<LoadWarning> = config.warnings().into_iter().map(Into::into).collect();
    for (name, chain) in &config.credentials {
        for (index, credential) in chain.credentials.iter().enumerate() {
            if let git_reflector_config::Credential::KeyFile(key_file) = credential
                && !key_file.path.exists()
            {
                warnings.push(LoadWarning::MissingKeyFile {
                    name: name.clone(),
                    index,
                    path: key_file.path.clone(),
                });
            }
        }
    }
    warnings
}

mod edit;

pub use self::edit::{EditError, EditTextError, add_identity_key};

#[cfg(test)]
mod tests;
