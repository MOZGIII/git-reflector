//! The configuration file as written, before any checks beyond its TOML shape.

/// The whole file.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    /// The address the SSH server listens on.
    #[serde(default = "default_listen")]
    pub listen: std::net::SocketAddr,

    /// The SSH host key of the reflector itself.
    #[serde(default = "default_host_key")]
    pub host_key: String,

    /// Where to append the audit log, if anywhere.
    pub audit_log: Option<String>,

    /// A `known_hosts` file with more upstream host keys.
    pub known_hosts: Option<String>,

    /// The SSH agent: a socket, a Windows named pipe, or `pageant`.
    pub agent: Option<String>,

    /// Identity names and their public keys, in OpenSSH form.
    #[serde(default)]
    pub identities: std::collections::BTreeMap<String, Vec<String>>,

    /// Named lists of upstream credentials, each tried in order.
    #[serde(default)]
    pub upstream_credentials: std::collections::BTreeMap<String, Vec<RawCredential>>,

    /// Upstream hosts, by host name or address as repository URLs spell it.
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, RawHost>,

    /// Rewrites from request paths to upstream URLs, in order.
    #[serde(default)]
    pub rewrites: Vec<RawRewrite>,

    /// Repositories and who may use them how: access rules, in order.
    #[serde(default)]
    pub repositories: Vec<RawRepository>,
}

/// The `listen` address when the file names none.
fn default_listen() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 2222))
}

/// The `host_key` path when the file names none.
fn default_host_key() -> String {
    "host_ed25519_key".to_owned()
}

/// An upstream credential: `agent`, or `key_file` with an optional `passphrase_env`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCredential {
    /// `*` for any key in the agent, or the `SHA256:` fingerprint of one key.
    pub agent: Option<String>,

    /// A private key file in OpenSSH form.
    pub key_file: Option<String>,

    /// The environment variable that holds the key file's passphrase.
    pub passphrase_env: Option<String>,
}

/// What the reflector knows about one upstream host.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHost {
    /// Whether the host treats repository paths case-insensitively.
    #[serde(default)]
    pub case: RawCase,

    /// Whether `host:path` and `host:/path` are different repositories there.
    #[serde(default)]
    pub leading_slash: RawLeadingSlash,

    /// The host's SSH host keys, in OpenSSH form.
    #[serde(default)]
    pub keys: Vec<String>,
}

/// How a host treats the case of repository paths.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RawCase {
    /// Case matters.
    #[default]
    Sensitive,

    /// Case doesn't matter.
    Insensitive,
}

/// Whether a leading `/` changes which repository a path names on a host.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RawLeadingSlash {
    /// It does: `host:path` and `host:/path` are different repositories.
    #[default]
    Significant,

    /// It doesn't: they are the same repository.
    Ignored,
}

/// A rewrite from request paths to upstream URLs.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRewrite {
    /// The request path: `/name`, `/prefix/*`, or `/*`.
    pub path: String,

    /// A repository URL, or for a wildcard path a URL whose path is `*` or ends in `/*`.
    pub url: String,
}

/// An entry of `repositories`: an access rule.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRepository {
    /// The identities the rule is for.
    pub identities: Vec<String>,

    /// A pattern over the URLs of the repositories the entry is for.
    pub url: String,

    /// Read-only or read-write.
    pub allow: RawAllow,

    /// The name of the upstream credential list.
    pub upstream_credential: String,

    /// Globs over the refs a push may change; any ref if absent.
    pub push_refs: Option<Vec<String>>,

    /// Whether a push may delete refs; it may not if absent.
    pub allow_delete: Option<bool>,
}

/// What an access rule allows.
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RawAllow {
    /// Fetching only.
    Ro,

    /// Fetching and pushing.
    Rw,
}
