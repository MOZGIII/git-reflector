//! A git proxy for git over SSH: gives identities (VMs, agents, CI jobs) policy-controlled access
//! to upstream repositories, using credentials that only the host holds.

/// The command line.
#[derive(Debug, clap::Parser)]
#[command(
    version,
    about = "A git proxy for git over SSH: gives identities policy-controlled access to \
             upstream repositories, using credentials only this host holds"
)]
struct Cli {
    /// The configuration file [default: git-reflector/config.toml in the OS configuration
    /// directory].
    #[arg(long, short, env = "GIT_REFLECTOR_CONFIG", global = true)]
    config: Option<std::path::PathBuf>,

    /// More logging: -v for debug, -vv for trace. GIT_REFLECTOR_LOG overrides it.
    #[arg(long, short, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// What to do; `serve` if left out.
    #[command(subcommand)]
    command: Option<Subcommand>,
}

/// What to do.
#[derive(Debug, clap::Subcommand)]
enum Subcommand {
    /// Run the reflector.
    Serve {
        /// Listen here instead of on the configured address.
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
    },

    /// Write a starter configuration, unless one exists, and generate the host key.
    Init,

    /// Check the configuration and report likely mistakes.
    Validate,

    /// Show what the policy does when IDENTITY asks for PATH, as a client would send it.
    Check {
        /// The identity that asks.
        identity: String,

        /// The request path, such as /github/myorg/backend.git.
        path: String,

        /// Whether it fetches or pushes.
        operation: Operation,

        /// Also check a push to this ref, such as refs/heads/main.
        #[arg(long = "ref")]
        refname: Option<String>,
    },

    /// Print the reflector's host key as a known_hosts line, for clients.
    HostKey {
        /// The host name or address clients reach the reflector at, such as "[10.0.2.2]:2222".
        #[arg(default_value = "git-reflector")]
        name: String,
    },

    /// List the keys in the SSH agent, with the fingerprints credentials refer to them by.
    AgentKeys,
}

/// What a checked request does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Operation {
    /// Fetch or clone.
    Read,

    /// Push.
    Write,
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
enum CliError {
    /// No configuration file was named, and the platform has no configuration directory.
    #[error("no configuration directory on this platform; pass --config")]
    NoConfigPath,

    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] Box<git_reflector_config::LoadError>),

    /// A file couldn't be read or written.
    #[error("{}: {error}", path.display())]
    Io {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The host key couldn't be loaded, generated or encoded.
    #[error("host key {}: {error}", path.display())]
    HostKey {
        /// The key file.
        path: std::path::PathBuf,

        /// What failed.
        error: ssh_key::Error,
    },

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The server stopped with an error.
    #[error("serving on {listen}: {error}")]
    Serve {
        /// The address it listened on.
        listen: std::net::SocketAddr,

        /// What failed.
        error: std::io::Error,
    },

    /// The SSH agent couldn't be used.
    #[error(transparent)]
    Agent(#[from] git_reflector_upstream::AgentError),

    /// The identity to check has an invalid name.
    #[error(transparent)]
    IdentityName(#[from] git_reflector_policy::ParseIdentityNameError),

    /// The identity to check isn't in the configuration.
    #[error("unknown identity {0}")]
    UnknownIdentity(git_reflector_policy::IdentityName),
}

fn main() -> std::process::ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    let level = match cli.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_env("GIT_REFLECTOR_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(format!("{level},russh=warn")));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("git-reflector: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Runs the command `cli` names.
fn run(cli: Cli) -> Result<std::process::ExitCode, CliError> {
    let config_path = match cli.config {
        Some(path) => path,
        None => git_reflector_config::default_path().ok_or(CliError::NoConfigPath)?,
    };
    match cli.command.unwrap_or(Subcommand::Serve { listen: None }) {
        Subcommand::Serve { listen } => serve(config_path, listen),
        Subcommand::Init => init(&config_path),
        Subcommand::Validate => validate(&config_path),
        Subcommand::Check {
            identity,
            path,
            operation,
            refname,
        } => check(
            &config_path,
            &identity,
            &path,
            operation,
            refname.as_deref(),
        ),
        Subcommand::HostKey { name } => host_key(&config_path, &name),
        Subcommand::AgentKeys => agent_keys(&config_path),
    }
}

/// The `serve` command.
fn serve(
    config_path: std::path::PathBuf,
    listen: Option<std::net::SocketAddr>,
) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config::Config::load(&config_path).map_err(Box::new)?;
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }
    let key = load_or_create_host_key(&config.host_key)?;
    let listen = listen.unwrap_or(config.listen);
    let runtime = tokio::runtime::Runtime::new().map_err(CliError::Runtime)?;
    runtime.block_on(async {
        tokio::select! {
            result = git_reflector_server::run(config_path, key, listen) => {
                result.map_err(|error| CliError::Serve { listen, error })
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutting down");
                Ok(())
            }
        }
    })?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `init` command.
fn init(config_path: &std::path::Path) -> Result<std::process::ExitCode, CliError> {
    if config_path.exists() {
        println!("config already exists: {}", config_path.display());
    } else {
        let io = |error| CliError::Io {
            path: config_path.to_owned(),
            error,
        };
        if let Some(dir) = config_path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        std::fs::write(config_path, git_reflector_config::STARTER).map_err(io)?;
        println!("wrote a starter config: {}", config_path.display());
    }
    let config = git_reflector_config::Config::load(config_path).map_err(Box::new)?;
    let key = load_or_create_host_key(&config.host_key)?;
    println!(
        "host key: {} ({})",
        config.host_key.display(),
        key.public_key().fingerprint(ssh_key::HashAlg::Sha256)
    );
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `validate` command.
fn validate(config_path: &std::path::Path) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config::Config::load(config_path).map_err(Box::new)?;
    println!(
        "ok: {} identities, {} upstream credentials, {} hosts, {} rewrites, {} repository rules",
        config.identities.len(),
        config.credentials.len(),
        config.policy.hosts.len(),
        config.policy.rewrites.len(),
        config.policy.access.len(),
    );
    for warning in config.warnings() {
        println!("warning: {warning}");
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `check` command.
fn check(
    config_path: &std::path::Path,
    identity: &str,
    path: &str,
    operation: Operation,
    refname: Option<&str>,
) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config::Config::load(config_path).map_err(Box::new)?;
    let identity: git_reflector_policy::IdentityName = identity.parse()?;
    if !config.identities.contains(&identity) {
        return Err(CliError::UnknownIdentity(identity));
    }
    let policy = &config.policy;
    let decision = policy
        .resolve(path)
        .map_err(|e| e.to_string())
        .and_then(|repo| {
            let (index, rule) = match operation {
                Operation::Read => {
                    let grant = policy
                        .authorize_read(&identity, &repo)
                        .map_err(|e| e.to_string())?;
                    (grant.index, grant.rule)
                }
                Operation::Write => {
                    let grant = policy
                        .authorize_write(&identity, &repo)
                        .map_err(|e| e.to_string())?;
                    if let Some(refname) = refname {
                        grant
                            .push
                            .check(refname, git_reflector_policy::RefChange::Set)
                            .map_err(|e| e.to_string())?;
                    }
                    (grant.index, grant.rule)
                }
            };
            Ok((repo, index, rule))
        });
    let operation = match operation {
        Operation::Read => "read",
        Operation::Write => "write",
    };
    match decision {
        Ok((repo, index, rule)) => {
            println!("ALLOW {identity} {operation} {repo}");
            let permission = match &rule.permission {
                git_reflector_policy::Permission::Read => "ro",
                git_reflector_policy::Permission::Write(_) => "rw",
            };
            println!(
                "  repositories[{index}]: {} {permission}, upstream_credential = {}",
                rule.url, rule.upstream_credential.name
            );
            if let git_reflector_policy::Permission::Write(push) = &rule.permission {
                let refs = match &push.refs {
                    git_reflector_policy::RefFilter::Any => "any".to_owned(),
                    git_reflector_policy::RefFilter::Matching(globs) => globs.join(", "),
                };
                println!("  push_refs: {refs}; allow_delete = {}", push.allow_delete);
            }
            Ok(std::process::ExitCode::SUCCESS)
        }
        Err(reason) => {
            println!("DENY  {identity} {operation} {path}: {reason}");
            Ok(std::process::ExitCode::FAILURE)
        }
    }
}

/// The `host-key` command.
fn host_key(config_path: &std::path::Path, name: &str) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config::Config::load(config_path).map_err(Box::new)?;
    let key = load_or_create_host_key(&config.host_key)?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|error| CliError::HostKey {
            path: config.host_key.clone(),
            error,
        })?;
    // `<algorithm> <base64>`, without the comment.
    let key_part: Vec<&str> = public.split_whitespace().take(2).collect();
    println!("{name} {}", key_part.join(" "));
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `agent-keys` command.
fn agent_keys(config_path: &std::path::Path) -> Result<std::process::ExitCode, CliError> {
    // The configuration may name the agent; without one, the default agent will do.
    let agent = git_reflector_config::Config::load(config_path)
        .ok()
        .and_then(|config| config.agent);
    let runtime = tokio::runtime::Runtime::new().map_err(CliError::Runtime)?;
    let keys = runtime.block_on(git_reflector_upstream::agent_keys(agent.as_ref()))?;
    if keys.is_empty() {
        println!("(the agent has no keys)");
    }
    for (key, comment) in keys {
        println!(
            "{}  {}  {comment}",
            key.fingerprint(ssh_key::HashAlg::Sha256),
            key.algorithm()
        );
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// Loads the host key at `path`, or generates an Ed25519 key there if there is none.
fn load_or_create_host_key(path: &std::path::Path) -> Result<ssh_key::PrivateKey, CliError> {
    let key_error = |error| CliError::HostKey {
        path: path.to_owned(),
        error,
    };
    if path.exists() {
        return ssh_key::PrivateKey::read_openssh_file(path).map_err(key_error);
    }
    let key = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
        .map_err(key_error)?;
    let io = |path: &std::path::Path| {
        let path = path.to_owned();
        move |error| CliError::Io { path, error }
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io(dir))?;
    }
    let private = key.to_openssh(ssh_key::LineEnding::LF).map_err(key_error)?;
    write_private(path, private.as_bytes()).map_err(io(path))?;
    let public = key.public_key().to_openssh().map_err(key_error)?;
    let public_path = path.with_extension("pub");
    std::fs::write(&public_path, format!("{public}\n")).map_err(io(&public_path))?;
    tracing::info!("generated host key {}", path.display());
    Ok(key)
}

/// Writes a new file that only the owner can read.
#[cfg(unix)]
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)
}

/// Writes a new file. The directory's permissions decide who can read it.
#[cfg(not(unix))]
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(data)
}
