//! A git proxy for git over SSH: gives identities (other hosts, containers, CI jobs, …)
//! policy-controlled access to upstream repositories, using credentials only the host holds.

mod client_git_config;
mod reload;
mod service;
mod setup;

use mitsein::prelude::*;

use self::service::Service;

/// The command line: the options every subcommand takes, and the subcommand.
#[derive(Debug, clap::Parser)]
#[command(
    version,
    about = "A git proxy for git over SSH: gives identities policy-controlled access to \
             upstream repositories, using credentials only this host holds"
)]
struct Cli {
    /// The configuration file, in the format its extension names: .json or .jsonc for JSONC, .toml,
    /// .yaml or .yml [default: the first of config.json, config.toml, config.yaml, config.yml and
    /// config.jsonc in git-reflector in the OS configuration directory].
    #[arg(long, short, env = "GIT_REFLECTOR_CONFIG", global = true)]
    config: Option<std::path::PathBuf>,

    /// More logging: -v for debug, -vv for trace and the SSH library's packet-level debug output,
    /// -vvv for its traces too.
    /// GIT_REFLECTOR_LOG, a tracing filter such as "debug,russh=trace", overrides it.
    #[arg(long, short, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// What to do; `serve` if left out.
    #[command(subcommand)]
    command: Option<Subcommand>,
}

/// What to do.
#[derive(Debug, clap::Subcommand)]
enum Subcommand {
    /// Runs the reflector.
    Serve {
        /// The address to listen on, instead of the configured one.
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
    },

    /// Writes a starter configuration, unless one exists, and generates the host keys.
    Init,

    /// Checks the configuration and reports likely mistakes.
    Validate,

    /// Shows what the policy does when IDENTITY asks for PATH, as a client would send it.
    Check {
        /// The identity that asks.
        identity: gr_policy::IdentityName,

        /// The request path, such as /github/myorg/backend.git.
        path: String,

        /// Whether it fetches or pushes.
        operation: Operation,

        /// A ref to check a push to as well, such as refs/heads/main.
        #[arg(long = "ref")]
        refname: Option<gr_policy::RefName>,
    },

    /// Prints the reflector's host keys as known_hosts lines, for clients.
    HostKey {
        /// The host name or address clients reach the reflector at, such as "[192.0.2.10]:2222".
        #[arg(default_value = "git-reflector")]
        name: String,
    },

    /// Lists the keys in the SSH agent, with the fingerprints credentials refer to them by.
    AgentKeys,

    /// Manages the reflector as a service of this user's service manager: a systemd user unit
    /// on Linux, a launchd agent on macOS.
    Service {
        /// What to do.
        #[command(subcommand)]
        command: ServiceCommand,
    },

    /// Manages identities in the configuration.
    Identities {
        /// What to do.
        #[command(subcommand)]
        command: IdentitiesCommand,
    },

    /// Prints git commands for a client that send upstream URLs to the reflector instead, by
    /// `insteadOf` rules that reverse the rewrites.
    ClientGitConfig {
        /// The host or address the client reaches the reflector at, such as 192.0.2.10 [default:
        /// the configured listen address, unless it is 0.0.0.0 or ::].
        #[arg(long, value_parser = parse_reflector_host)]
        host: Option<gr_repo_url::address::Host>,

        /// The port the client reaches the reflector at [default: the configured listen port].
        #[arg(long)]
        port: Option<std::num::NonZeroU16>,

        /// Whether `https://host/…` URLs of upstreams on SSH's default port go to the reflector
        /// too. This assumes the host serves the same paths over HTTPS as over SSH, as GitHub,
        /// GitLab and Bitbucket do.
        #[arg(long)]
        https: bool,
    },
}

/// What to do with identities.
#[derive(Debug, clap::Subcommand)]
enum IdentitiesCommand {
    /// Adds a client's public key to an identity, creating the identity if needed. The rest of
    /// the configuration file, comments included, stays as it is.
    Add {
        /// The identity to add the key to.
        name: gr_policy::IdentityName,

        /// The public key file, such as ~/.ssh/id_ed25519.pub, or - to read the key from stdin.
        key: KeySource,
    },
}

/// Where `identities add` reads the public key from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeySource {
    /// Standard input, which the command line spells `-`.
    Stdin,

    /// A file.
    File(std::path::PathBuf),
}

impl From<std::ffi::OsString> for KeySource {
    fn from(argument: std::ffi::OsString) -> Self {
        if argument == "-" {
            Self::Stdin
        } else {
            Self::File(argument.into())
        }
    }
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stdin => f.write_str("stdin"),
            Self::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// What to do with the service.
#[derive(Debug, Clone, Copy, clap::Subcommand)]
enum ServiceCommand {
    /// Installs the service for this binary and configuration, and starts it. Running it again
    /// updates the service and restarts it.
    Install,

    /// Stops the service and removes it.
    Uninstall,

    /// Shows the service manager's view of the service.
    Status,
}

/// What a checked request does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, strum::Display)]
#[strum(serialize_all = "lowercase")]
enum Operation {
    /// Fetches or clones.
    Read,

    /// Pushes.
    Write,
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
enum CliError {
    /// There is no configuration file to use.
    #[error(transparent)]
    FindConfig(#[from] FindConfigError),

    /// `serve` failed.
    #[error(transparent)]
    Serve(#[from] ServeCommandError),

    /// `init` failed.
    #[error(transparent)]
    Init(#[from] InitCommandError),

    /// `validate` found the configuration, or a file it names, invalid.
    #[error(transparent)]
    Validate(#[from] setup::LoadError),

    /// `check` failed.
    #[error(transparent)]
    Check(#[from] CheckCommandError),

    /// `host-key` failed.
    #[error(transparent)]
    HostKey(#[from] HostKeyCommandError),

    /// `agent-keys` failed.
    #[error(transparent)]
    AgentKeys(#[from] AgentKeysCommandError),

    /// `service` failed.
    #[error(transparent)]
    Service(#[from] ServiceCommandError),

    /// `identities add` failed.
    #[error(transparent)]
    IdentitiesAdd(#[from] IdentitiesAddCommandError),

    /// `client-git-config` failed.
    #[error(transparent)]
    ClientGitConfig(#[from] ClientGitConfigCommandError),
}

/// Why there is no configuration file to use.
#[derive(Debug, thiserror::Error)]
enum FindConfigError {
    /// No configuration file was named, and the platform has no configuration directory.
    #[error("no configuration directory on this platform; pass --config")]
    NoConfigDir,

    /// No configuration file was named, and the configuration directory has none.
    #[error(
        "no configuration in {} (looked for {}); run `git-reflector init`, or pass --config",
        dir.display(),
        gr_config_loader::FILE_NAMES.join(", ")
    )]
    NoConfig {
        /// The configuration directory.
        dir: std::path::PathBuf,
    },
}

/// Why the reflector's host key couldn't be loaded or generated.
#[derive(Debug, thiserror::Error)]
enum HostKeyFileError {
    /// The key couldn't be read, generated or encoded.
    #[error("host key {}: {error}", path.display())]
    Key {
        /// The key file.
        path: std::path::PathBuf,

        /// What failed.
        error: ssh_key::Error,
    },

    /// A missing key's file name doesn't say what type of key to generate.
    #[error(
        "host key {} doesn't exist, and its name doesn't say what type of key to generate: \
         put mldsa44, mldsa87, ed25519, ecdsa or rsa in it, as in ssh_host_ed25519_key",
        path.display()
    )]
    UnknownType {
        /// The key file.
        path: std::path::PathBuf,
    },

    /// A new key's file couldn't be written.
    #[error("{}: {error}", path.display())]
    Write {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },
}

/// Why `serve` failed.
#[derive(Debug, thiserror::Error)]
enum ServeCommandError {
    /// The configuration file's path couldn't be made absolute.
    #[error("resolving the configuration path: {0}")]
    ConfigPath(std::io::Error),

    /// The configuration, or a file it names, couldn't be loaded.
    #[error(transparent)]
    Setup(#[from] setup::LoadError),

    /// The host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKey(#[from] HostKeyFileError),

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The server couldn't start.
    #[error(transparent)]
    Start(#[from] gr_ssh_server_bringup::StartError),

    /// The server stopped with an error.
    #[error("serving on {listen}: {error}")]
    Server {
        /// The address it listened on.
        listen: std::net::SocketAddr,

        /// What failed.
        error: std::io::Error,
    },

    /// The server's task was cut off, or panicked.
    #[error("the server's task ended early: {0}")]
    ServerTask(tokio::task::JoinError),
}

/// Why `init` failed.
#[derive(Debug, thiserror::Error)]
enum InitCommandError {
    /// No configuration file was named, and the platform has no configuration directory.
    #[error("no configuration directory on this platform; pass --config")]
    NoConfigDir,

    /// The starter configuration, which is TOML, was to go under another format's extension.
    #[error(
        "the starter configuration is TOML; name the file *.toml, or write {} by hand",
        path.display()
    )]
    StarterNotToml {
        /// The file `init` was asked to write.
        path: std::path::PathBuf,
    },

    /// The starter configuration couldn't be written.
    #[error("{}: {error}", path.display())]
    Write {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKey(#[from] HostKeyFileError),
}

/// Why `check` failed.
#[derive(Debug, thiserror::Error)]
enum CheckCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The identity isn't in the configuration.
    #[error("unknown identity {0}")]
    UnknownIdentity(gr_policy::IdentityName),
}

/// Why `host-key` failed.
#[derive(Debug, thiserror::Error)]
enum HostKeyCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKey(#[from] HostKeyFileError),

    /// The public key couldn't be encoded.
    #[error("encoding the host key: {0}")]
    Encode(ssh_key::Error),
}

/// Why `agent-keys` failed.
#[derive(Debug, thiserror::Error)]
enum AgentKeysCommandError {
    /// The configuration, which may name the agent, couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The agent's keys couldn't be listed.
    #[error(transparent)]
    Agent(#[from] gr_ssh_client::agent::KeysError),
}

/// Why `service` failed.
#[derive(Debug, thiserror::Error)]
enum ServiceCommandError {
    /// The platform has no service manager the reflector supports.
    #[error("running as a service isn't supported on this platform")]
    Unsupported,

    /// The home or configuration directory the service goes in is unknown.
    #[error("no home directory to put the service in")]
    NoServiceDir,

    /// What the service is to run couldn't be worked out.
    #[error(transparent)]
    Definition(#[from] ServiceDefinitionError),

    /// The service file couldn't be written or removed.
    #[error(transparent)]
    File(#[from] ServiceFileError),

    /// A service manager command couldn't run or failed.
    #[error(transparent)]
    Command(#[from] RunCommandError),

    /// The current user's ID couldn't be found.
    #[error(transparent)]
    UserId(#[from] UserIdError),
}

/// Why what the service is to run couldn't be worked out.
#[derive(Debug, thiserror::Error)]
enum ServiceDefinitionError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The running binary's path couldn't be found.
    #[error("finding the git-reflector binary: {0}")]
    CurrentExe(std::io::Error),

    /// The configuration file has no absolute path.
    #[error(transparent)]
    File(#[from] ServiceFileError),

    /// A path the service names has a control character, which no service file can hold.
    #[error("{0:?} has a control character, which a service file can't hold")]
    ControlCharacter(std::path::PathBuf),
}

/// A file the service involves couldn't be found, written or removed.
#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", path.display())]
struct ServiceFileError {
    /// The file.
    path: std::path::PathBuf,

    /// What failed.
    error: std::io::Error,
}

/// An external command couldn't run or failed.
#[derive(Debug, thiserror::Error)]
enum RunCommandError {
    /// The command couldn't be started.
    #[error("`{command}` didn't run: {error}")]
    NotRun {
        /// The command.
        command: String,

        /// What failed.
        error: std::io::Error,
    },

    /// The command ran and failed.
    #[error("`{command}` failed: {status}")]
    Failed {
        /// The command.
        command: String,

        /// How it ended.
        status: std::process::ExitStatus,
    },
}

/// Why the current user's ID couldn't be found.
#[derive(Debug, thiserror::Error)]
enum UserIdError {
    /// `id -u` couldn't run or failed.
    #[error(transparent)]
    Command(#[from] RunCommandError),

    /// `id -u` printed something other than a number.
    #[error("`id -u` printed {0:?}, not a user ID")]
    Output(String),
}

/// Why `identities add` failed.
#[derive(Debug, thiserror::Error)]
enum IdentitiesAddCommandError {
    /// The key couldn't be read.
    #[error("reading {origin}: {error}")]
    ReadKey {
        /// Where the key was to come from.
        origin: KeySource,

        /// What failed.
        error: std::io::Error,
    },

    /// What was read holds no key: it is empty, or blank lines only.
    #[error("{origin}: no public key in it")]
    NoKey {
        /// Where the key was to come from.
        origin: KeySource,
    },

    /// The key isn't an OpenSSH public key.
    #[error("{origin}: not an OpenSSH public key: {error}")]
    PublicKey {
        /// Where the key came from.
        origin: KeySource,

        /// Why it isn't one.
        error: ssh_key::Error,
    },

    /// The key belongs to another identity already.
    #[error("the key is listed for identity {0} already")]
    KeyTaken(gr_policy::IdentityName),

    /// The configuration file couldn't be read or replaced.
    #[error("{}: {error}", path.display())]
    Io {
        /// The file.
        path: std::path::PathBuf,

        /// What failed.
        error: std::io::Error,
    },

    /// The configuration file can't be edited in its format.
    #[error("{error}; add the key by hand, under identities:\n  {identity}:\n    - \"{key}\"")]
    Edit {
        /// Why it can't.
        error: gr_config_loader::edit::Error,

        /// The identity.
        identity: gr_policy::IdentityName,

        /// The key line.
        key: String,
    },

    /// The configuration file is invalid as it is.
    #[error(transparent)]
    Config(gr_config_loader::TextError),

    /// The configuration would be invalid with the key added.
    #[error("adding the key would leave the configuration invalid: {0}")]
    Invalid(gr_config_loader::TextError),
}

/// Why `client-git-config` failed.
#[derive(Debug, thiserror::Error)]
enum ClientGitConfigCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The host for clients is invalid.
    #[error(transparent)]
    Host(#[from] gr_repo_url::address::ParseHostError),

    /// The configuration listens on every address, so it doesn't say which one clients use.
    #[error("the reflector listens on {0}; pass --host with the address clients reach it at")]
    HostNeeded(std::net::IpAddr),

    /// The configured listen port is 0, so it doesn't say which one clients use.
    #[error("the reflector listens on port 0; pass --port with the port clients reach it at")]
    PortNeeded,
}

fn main() -> std::process::ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_env("GIT_REFLECTOR_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_filter(cli.verbose)));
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

/// The log filter for `-v` given `verbose` times.
///
/// The SSH library stays a step behind the rest: its debug output is one line per packet, which
/// would bury everything else at `-v`.
fn log_filter(verbose: u8) -> &'static str {
    match verbose {
        0 => "info",
        1 => "debug,russh=info",
        2 => "trace,russh=debug",
        _ => "trace",
    }
}

/// Runs the command `cli` names.
fn run(cli: Cli) -> Result<std::process::ExitCode, CliError> {
    let config = cli.config;
    Ok(
        match cli.command.unwrap_or(Subcommand::Serve { listen: None }) {
            Subcommand::Init => init(config)?,
            Subcommand::Serve { listen } => serve(find_config(config)?, listen)?,
            Subcommand::Validate => validate(&find_config(config)?)?,
            Subcommand::Check {
                identity,
                path,
                operation,
                refname,
            } => check(
                &find_config(config)?,
                &identity,
                &path,
                operation,
                refname.as_ref(),
            )?,
            Subcommand::HostKey { name } => print_host_keys(&find_config(config)?, &name)?,
            Subcommand::ClientGitConfig { host, port, https } => {
                print_client_git_config(&find_config(config)?, host, port, https)?
            }
            // The agent's keys are worth listing without a configuration, too.
            Subcommand::AgentKeys => print_agent_keys(find_config(config).ok().as_deref())?,
            Subcommand::Identities {
                command: IdentitiesCommand::Add { name, key },
            } => identities_add(&find_config(config)?, &name, &key)?,
            Subcommand::Service { command } => service(&find_config(config)?, command)?,
        },
    )
}

/// The configuration file: `explicit` if given, else the first that exists in the default
/// directory.
fn find_config(
    explicit: Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, FindConfigError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let dir = gr_config_loader::default_dir().ok_or(FindConfigError::NoConfigDir)?;
    let located = gr_config_loader::locate(&dir).ok_or(FindConfigError::NoConfig { dir })?;
    for shadowed in &located.shadowed {
        tracing::warn!(
            "ignoring {}: {} comes first",
            shadowed.display(),
            located.path.display()
        );
    }
    Ok(located.path)
}

/// The `serve` command: runs the reflector until it is told to stop.
fn serve(
    config_path: std::path::PathBuf,
    listen: Option<std::net::SocketAddr>,
) -> Result<std::process::ExitCode, ServeCommandError> {
    // Absolute, so the paths resolved from it are too, as change notifications name them.
    let config_path = std::path::absolute(&config_path).map_err(ServeCommandError::ConfigPath)?;
    let (setup::Loaded { config, params }, warnings) = setup::load(&config_path)?;
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    let keys = load_or_create_host_keys(&config.host_keys)?;
    let listen = listen.unwrap_or(config.listen);
    let limits = gr_ssh_server_bringup::limits(&config.limits);
    let runtime = tokio::runtime::Runtime::new().map_err(ServeCommandError::Runtime)?;
    runtime.block_on(async {
        let shutdown = gr_ssh_server::ShutdownTokens::default();
        let signals = tokio::spawn(stop_on_signals(shutdown.clone()));
        let (audit_path, audit_path_receiver) =
            tokio::sync::watch::channel(config.audit_log.clone());
        let (audit, audit_writer) = gr_audit_log_file::Appender::start(audit_path_receiver);
        let started =
            gr_ssh_server_bringup::start(params, limits, keys, listen, audit, shutdown).await;
        let started = match started {
            Ok(started) => started,
            Err(error) => {
                signals.abort();
                return Err(ServeCommandError::Start(error));
            }
        };
        let (config, _) = tokio::sync::watch::channel(std::sync::Arc::new(config));
        let targets = std::sync::Arc::new(reload::Targets {
            config_path,
            config,
            params: started.params,
            audit_path,
            reloading: tokio::sync::Mutex::default(),
        });
        let hangups = tokio::spawn(reload::on_hangup(std::sync::Arc::clone(&targets)));
        let changes = tokio::spawn(reload::on_changes(targets));
        let result = started.task.await;
        signals.abort();
        hangups.abort();
        changes.abort();
        // The writer stops once the server has let go of every copy of `audit`, with every entry
        // written.
        if let Err(error) = audit_writer.await {
            tracing::warn!("the audit log writer failed: {error}");
        }
        result
            .map_err(ServeCommandError::ServerTask)?
            .map_err(|error| ServeCommandError::Server { listen, error })
    })?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// How long transfers in progress get to finish after the first stop signal.
const SHUTDOWN_GRACE: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap();

/// Turns stop signals into `shutdown`: the first one drains the server, and a second one, or
/// [`SHUTDOWN_GRACE`] later, aborts what is still running.
async fn stop_on_signals(shutdown: gr_ssh_server::ShutdownTokens) {
    if let Err(error) = stop_signal().await {
        tracing::warn!("listening for stop signals: {error}");
        return;
    }
    tracing::info!(
        "stopping: taking no new requests; transfers in progress get {}s to finish, or stop \
         again to cut them off",
        SHUTDOWN_GRACE.get().as_secs()
    );
    shutdown.drain.cancel();
    tokio::select! {
        _ = stop_signal() => tracing::info!("stopping now"),
        () = tokio::time::sleep(SHUTDOWN_GRACE.get()) => {
            tracing::info!("the grace period is over: cutting off transfers in progress");
        }
    }
    shutdown.abort.cancel();
}

/// Resolves on the next stop signal: Ctrl-C, or on Unix also SIGTERM, which service managers
/// send.
async fn stop_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// The `init` command: writes the starter configuration to `explicit`, or into the default
/// directory unless it has a configuration already.
fn init(explicit: Option<std::path::PathBuf>) -> Result<std::process::ExitCode, InitCommandError> {
    let config_path = match explicit {
        Some(path) => path,
        None => {
            let dir = gr_config_loader::default_dir().ok_or(InitCommandError::NoConfigDir)?;
            gr_config_loader::locate(&dir).map_or_else(
                || dir.join(gr_config_loader::STARTER_FILE_NAME),
                |located| located.path,
            )
        }
    };
    let config_path = config_path.as_path();
    if config_path.exists() {
        println!("config already exists: {}", config_path.display());
    } else {
        let format = gr_config_loader::Format::from_path(config_path);
        if format != Some(gr_config_loader::Format::Toml) {
            return Err(InitCommandError::StarterNotToml {
                path: config_path.to_owned(),
            });
        }
        let io = |error| InitCommandError::Write {
            path: config_path.to_owned(),
            error,
        };
        if let Some(dir) = config_path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        std::fs::write(config_path, gr_config_loader::STARTER_TEXT).map_err(io)?;
        println!("wrote a starter config: {}", config_path.display());
    }
    let config = gr_config_loader::load(config_path)?;
    let keys = load_or_create_host_keys(&config.host_keys)?;
    for (path, key) in config.host_keys.iter().zip(keys.iter()) {
        println!(
            "host key: {} ({})",
            path.display(),
            key.public_key().fingerprint(ssh_key::HashAlg::Sha256)
        );
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `validate` command: loads the setup as `serve` would, and prints what it holds and its
/// warnings.
fn validate(config_path: &std::path::Path) -> Result<std::process::ExitCode, setup::LoadError> {
    let (setup::Loaded { config, .. }, warnings) = setup::load(config_path)?;
    println!(
        "ok: {} identities, {} upstream credentials, {} hosts, {} rewrites, {} repository rules",
        config.identities.len(),
        config.credentials.len(),
        config.policy.hosts.len(),
        config.policy.rewrites.len(),
        config.policy.access.len(),
    );
    for warning in warnings {
        println!("warning: {warning}");
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// Why the policy refuses what `check` asks about.
#[derive(Debug, thiserror::Error)]
enum DenialError {
    /// The request path names no repository.
    #[error(transparent)]
    Resolve(#[from] gr_policy::rewrite::ResolveError),

    /// No rule lets the identity fetch from the repository.
    #[error(transparent)]
    Read(#[from] gr_policy::NoRuleError),

    /// No rule lets the identity push to the repository.
    #[error(transparent)]
    Write(#[from] gr_policy::AuthorizeWriteError),

    /// The rule doesn't let the push change the ref.
    #[error(transparent)]
    Ref(#[from] gr_policy::access::RefUpdateError),
}

/// The host or address a client reaches the reflector at, from `--host`: a host as URLs spell
/// it, or a bare IPv6 address, which gets its brackets.
fn parse_reflector_host(
    s: &str,
) -> Result<gr_repo_url::address::Host, gr_repo_url::address::ParseHostError> {
    match s.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]").parse(),
        Err(_) => s.parse(),
    }
}

/// The `check` command: prints what the policy decides for a request, without making it. The
/// exit code says whether the request is allowed.
fn check(
    config_path: &std::path::Path,
    identity: &gr_policy::IdentityName,
    path: &str,
    operation: Operation,
    refname: Option<&gr_policy::RefName>,
) -> Result<std::process::ExitCode, CheckCommandError> {
    let config = gr_config_loader::load(config_path)?;
    if !config.identities.contains(identity) {
        return Err(CheckCommandError::UnknownIdentity(identity.clone()));
    }
    let policy = &config.policy;
    let decision = (|| {
        let repo = policy.resolve(path)?;
        let (index, rule) = match operation {
            Operation::Read => {
                let grant = policy.authorize_read(identity, &repo)?;
                (grant.index, grant.rule)
            }
            Operation::Write => {
                let grant = policy.authorize_write(identity, &repo)?;
                if let Some(refname) = refname {
                    grant
                        .push
                        .check(refname, gr_policy::access::RefChange::Set)?;
                }
                (grant.index, grant.rule)
            }
        };
        Ok::<_, DenialError>((repo, index, rule))
    })();
    match decision {
        Ok((repo, index, rule)) => {
            println!("ALLOW {identity} {operation} {}", repo.exact_spelling());
            let permission = match &rule.permission {
                gr_policy::access::Permission::Read => "ro",
                gr_policy::access::Permission::Write(_) => "rw",
            };
            println!(
                "  repositories[{index}]: {} {permission}, upstream_credential = {}",
                rule.url, rule.upstream_credential.name
            );
            if let gr_policy::access::Permission::Write(push) = &rule.permission {
                let refs = match &push.refs {
                    gr_policy::access::RefFilter::Any => "any".to_owned(),
                    gr_policy::access::RefFilter::Matching(globs) => globs
                        .iter()
                        .map(gr_policy::RefGlob::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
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

/// The `host-key` command: prints the reflector's host keys as `known_hosts` lines for `name`,
/// generating the missing ones.
fn print_host_keys(
    config_path: &std::path::Path,
    name: &str,
) -> Result<std::process::ExitCode, HostKeyCommandError> {
    let config = gr_config_loader::load(config_path)?;
    for key in load_or_create_host_keys(&config.host_keys)? {
        let public = key
            .public_key()
            .to_openssh()
            .map_err(HostKeyCommandError::Encode)?;
        // `<algorithm> <base64>`, without the comment.
        let key_part: Vec<&str> = public.split_whitespace().take(2).collect();
        println!("{name} {}", key_part.join(" "));
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `client-git-config` command: prints the `git config` commands that send a client's
/// upstream URLs to the reflector.
fn print_client_git_config(
    config_path: &std::path::Path,
    host: Option<gr_repo_url::address::Host>,
    port: Option<std::num::NonZeroU16>,
    https: bool,
) -> Result<std::process::ExitCode, ClientGitConfigCommandError> {
    let config = gr_config_loader::load(config_path)?;
    let host: gr_repo_url::address::Host = match host {
        Some(host) => host,
        None => {
            let ip = config.listen.ip();
            if ip.is_unspecified() {
                return Err(ClientGitConfigCommandError::HostNeeded(ip));
            }
            match ip {
                std::net::IpAddr::V4(ip) => ip.to_string().parse()?,
                std::net::IpAddr::V6(ip) => format!("[{ip}]").parse()?,
            }
        }
    };
    let port = match port {
        Some(port) => port,
        None => std::num::NonZeroU16::new(config.listen.port())
            .ok_or(ClientGitConfigCommandError::PortNeeded)?,
    };
    let base = format!("ssh://git@{host}:{port}/");
    println!("# Sends upstream git URLs to git-reflector at {base}, for the client's user.");
    println!(
        "# The client must also trust the reflector's host keys: see `git-reflector host-key`."
    );
    let rules = client_git_config::instead_of_rules(&config.policy, &base, https);
    for left_out in &rules.left_out {
        println!("# {left_out}");
    }
    for rule in &rules.rules {
        println!("{}", rule.command());
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `service` commands: they install, remove or show the reflector as a service of the
/// current user.
fn service(
    config_path: &std::path::Path,
    command: ServiceCommand,
) -> Result<std::process::ExitCode, ServiceCommandError> {
    let manager = service::Manager::current().ok_or(ServiceCommandError::Unsupported)?;
    let home = dirs::home_dir().ok_or(ServiceCommandError::NoServiceDir)?;
    match manager {
        service::Manager::Systemd => {
            let dir = dirs::config_dir()
                .ok_or(ServiceCommandError::NoServiceDir)?
                .join("systemd/user");
            let unit = dir.join(format!("{}.service", service::NAME));
            let unit_name = format!("{}.service", service::NAME);
            match command {
                ServiceCommand::Install => {
                    let service = service_for(config_path, true)?;
                    write_service_file(&dir, &unit, &service.systemd_unit())?;
                    run_command("systemctl", &["--user", "daemon-reload"])?;
                    run_command("systemctl", &["--user", "enable", &unit_name])?;
                    run_command("systemctl", &["--user", "restart", &unit_name])?;
                    println!("installed {}", unit.display());
                    println!("logs: journalctl --user -u {unit_name}");
                    println!(
                        "user services stop when you log out, unless lingering is on: loginctl enable-linger"
                    );
                }
                ServiceCommand::Uninstall => {
                    // A unit that isn't running or enabled is fine to remove all the same.
                    let _ = run_command("systemctl", &["--user", "disable", "--now", &unit_name]);
                    remove_service_file(&unit)?;
                    run_command("systemctl", &["--user", "daemon-reload"])?;
                    println!("removed {}", unit.display());
                }
                ServiceCommand::Status => {
                    // `status` exits non-zero for a stopped unit, which is still an answer.
                    let _ = run_command("systemctl", &["--user", "status", &unit_name]);
                }
            }
        }
        service::Manager::Launchd => {
            let dir = home.join("Library/LaunchAgents");
            let plist = dir.join(format!("{}.plist", service::NAME));
            let domain = format!("gui/{}", user_id()?);
            let target = format!("{domain}/{}", service::NAME);
            match command {
                ServiceCommand::Install => {
                    let service = service_for(config_path, false)?;
                    let log = home.join(format!("Library/Logs/{}.log", service::NAME));
                    // An agent loaded already has to go before the new one can come in.
                    let _ = run_command("launchctl", &["bootout", &target]);
                    write_service_file(&dir, &plist, &service.launchd_plist(&log))?;
                    run_command(
                        "launchctl",
                        &["bootstrap", &domain, &plist.display().to_string()],
                    )?;
                    println!("installed {}", plist.display());
                    println!("logs: {}", log.display());
                }
                ServiceCommand::Uninstall => {
                    let _ = run_command("launchctl", &["bootout", &target]);
                    remove_service_file(&plist)?;
                    println!("removed {}", plist.display());
                }
                ServiceCommand::Status => {
                    let _ = run_command("launchctl", &["print", &target]);
                }
            }
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// What the service runs: this binary with `config_path`, both as absolute paths. With
/// `pass_agent`, the current SSH agent socket goes along, unless the configuration names an
/// agent of its own.
fn service_for(
    config_path: &std::path::Path,
    pass_agent: bool,
) -> Result<Service, ServiceDefinitionError> {
    let config = gr_config_loader::load(config_path)?;
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(ServiceDefinitionError::CurrentExe)?;
    let config_path = std::fs::canonicalize(config_path).map_err(|error| ServiceFileError {
        path: config_path.to_owned(),
        error,
    })?;
    let agent_socket = if pass_agent && config.agent.is_none() {
        let socket = envfury::maybe::<std::path::PathBuf>("SSH_AUTH_SOCK")
            .ok()
            .flatten();
        match &socket {
            Some(socket) if socket.starts_with("/tmp/") => tracing::warn!(
                "the service gets SSH_AUTH_SOCK={}, which looks like it belongs to this login \
                 and goes away with it; set `agent` in the configuration to a socket that stays",
                socket.display()
            ),
            Some(_) => {}
            None => tracing::warn!(
                "SSH_AUTH_SOCK is not set and the configuration names no `agent`: the service \
                 can't use agent credentials"
            ),
        }
        socket
    } else {
        None
    };
    for path in [&exe, &config_path]
        .into_iter()
        .chain(agent_socket.as_ref())
    {
        if path.to_string_lossy().chars().any(char::is_control) {
            return Err(ServiceDefinitionError::ControlCharacter(path.clone()));
        }
    }
    Ok(Service {
        exe,
        config: config_path,
        agent_socket,
    })
}

/// Writes `text` to the service file at `path`, in `dir`.
fn write_service_file(
    dir: &std::path::Path,
    path: &std::path::Path,
    text: &str,
) -> Result<(), ServiceFileError> {
    std::fs::create_dir_all(dir).map_err(|error| ServiceFileError {
        path: dir.to_owned(),
        error,
    })?;
    std::fs::write(path, text).map_err(|error| ServiceFileError {
        path: path.to_owned(),
        error,
    })
}

/// Removes the service file at `path`, if there is one.
fn remove_service_file(path: &std::path::Path) -> Result<(), ServiceFileError> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(ServiceFileError {
            path: path.to_owned(),
            error,
        }),
        _ => Ok(()),
    }
}

/// Runs `program` with `args`, showing the command, and fails if it does.
fn run_command(program: &str, args: &[&str]) -> Result<(), RunCommandError> {
    let command = format!("{program} {}", args.join(" "));
    println!("$ {command}");
    let status = std::process::Command::new(program)
        .args(args)
        .status()
        .map_err(|error| RunCommandError::NotRun {
            command: command.clone(),
            error,
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(RunCommandError::Failed { command, status })
    }
}

/// The current user's numeric ID, as `id -u` gives it.
fn user_id() -> Result<u32, UserIdError> {
    let command = "id -u".to_owned();
    let output = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map_err(|error| RunCommandError::NotRun {
            command: command.clone(),
            error,
        })?;
    if !output.status.success() {
        return Err(RunCommandError::Failed {
            command,
            status: output.status,
        }
        .into());
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    id.parse().map_err(|_| UserIdError::Output(id))
}

/// The `identities add` command.
fn identities_add(
    config_path: &std::path::Path,
    identity: &gr_policy::IdentityName,
    key_source: &KeySource,
) -> Result<std::process::ExitCode, IdentitiesAddCommandError> {
    let io = |error| IdentitiesAddCommandError::Io {
        path: config_path.to_owned(),
        error,
    };
    // The file a symlink leads to is the one edited, so the link stays a link.
    let target = std::fs::canonicalize(config_path).map_err(io)?;
    // Held until the edit is in place, so two edits don't overwrite each other.
    let _lock = lock_file(&target).map_err(io)?;
    let old = std::fs::read_to_string(&target).map_err(io)?;
    let format = gr_config_loader::Format::from_path(config_path).ok_or_else(|| {
        IdentitiesAddCommandError::Config(gr_config_loader::TextError::UnknownFormat {
            path: config_path.to_owned(),
        })
    })?;
    let config = gr_config_loader::load_text(config_path, &old)
        .map_err(IdentitiesAddCommandError::Config)?;

    let read = match key_source {
        KeySource::Stdin => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).map(|_| text)
        }
        KeySource::File(path) => std::fs::read_to_string(path),
    };
    let text = read.map_err(|error| IdentitiesAddCommandError::ReadKey {
        origin: key_source.clone(),
        error,
    })?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| IdentitiesAddCommandError::NoKey {
            origin: key_source.clone(),
        })?;
    let key = ssh_key::PublicKey::from_openssh(line).map_err(|error| {
        IdentitiesAddCommandError::PublicKey {
            origin: key_source.clone(),
            error,
        }
    })?;
    let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256);

    match config.policy.identify(key.key_data()) {
        Some(owner) if owner == identity => {
            println!("{identity} has key {fingerprint} already");
            return Ok(std::process::ExitCode::SUCCESS);
        }
        Some(owner) => return Err(IdentitiesAddCommandError::KeyTaken(owner.clone())),
        None => {}
    }

    let new = gr_config_loader::edit::add_identity_key(format, &old, identity, line).map_err(
        |error| IdentitiesAddCommandError::Edit {
            error,
            identity: identity.clone(),
            key: line.to_owned(),
        },
    )?;
    // Nothing is written unless the result is a valid configuration.
    gr_config_loader::load_text(config_path, &new).map_err(IdentitiesAddCommandError::Invalid)?;
    replace_file(&target, &new).map_err(io)?;
    println!(
        "added key {fingerprint} to identity {identity} in {}",
        config_path.display()
    );
    Ok(std::process::ExitCode::SUCCESS)
}

/// An exclusive lock on the file at `path`, taken once it is the file at `path`: one that was
/// replaced while waiting for the lock is locked again.
fn lock_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    loop {
        let file = std::fs::File::open(path)?;
        file.lock()?;
        if same_file(&file.metadata()?, &std::fs::metadata(path)?) {
            return Ok(file);
        }
    }
}

/// Whether two files' metadata are of one file.
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

/// Replaces the file at `path` with `text` in one step, keeping its permissions and, where
/// this process may, its owner.
fn replace_file(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let metadata = std::fs::metadata(path)?;
    let temp = temp_path(path);
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(&temp)?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
        file.set_permissions(metadata.permissions())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if let Err(error) =
                std::os::unix::fs::chown(&temp, Some(metadata.uid()), Some(metadata.gid()))
            {
                tracing::warn!(
                    "{} gets this user as its owner: keeping the old one failed: {error}",
                    path.display()
                );
            }
        }
        file.sync_all()
    })();
    let replaced = written.and_then(|()| std::fs::rename(&temp, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    replaced?;
    sync_dir(path)
}

/// The `agent-keys` command: prints the SSH agent's public keys with their fingerprints.
fn print_agent_keys(
    config_path: Option<&std::path::Path>,
) -> Result<std::process::ExitCode, AgentKeysCommandError> {
    // The configuration may name the agent; without one, the default agent will do. One that
    // is there and doesn't load is an error: the default agent may not be the one it names.
    let agent = match config_path {
        Some(path) => gr_config_loader::load(path)?.agent,
        None => None,
    };
    let runtime = tokio::runtime::Runtime::new().map_err(AgentKeysCommandError::Runtime)?;
    let keys = runtime.block_on(gr_ssh_client::agent::keys_at(agent.as_ref()))?;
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

/// Loads the host keys at `paths`, generating any that are missing.
fn load_or_create_host_keys(
    paths: &Slice1<std::path::PathBuf>,
) -> Result<Vec1<ssh_key::PrivateKey>, HostKeyFileError> {
    let (first, rest) = paths.split_first();
    let mut keys = Vec1::from_one(load_or_create_host_key(first)?);
    for path in rest {
        keys.push(load_or_create_host_key(path)?);
    }
    Ok(keys)
}

/// The type of key a host key file's name says, as OpenSSH names them: `ssh_host_ed25519_key`,
/// `ssh_host_ecdsa_key`, `ssh_host_rsa_key`, and for ML-DSA `ssh_host_mldsa44-ed25519_key` and
/// `ssh_host_mldsa87_key`.
fn host_key_algorithm(path: &std::path::Path) -> Option<ssh_key::Algorithm> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    // The ML-DSA composites first: their names hold the classical half's name too.
    if name.contains("mldsa44") {
        Some(ssh_key::Algorithm::MlDsa44Ed25519)
    } else if name.contains("mldsa87") {
        Some(ssh_key::Algorithm::MlDsa87P384)
    } else if name.contains("ed25519") {
        Some(ssh_key::Algorithm::Ed25519)
    } else if name.contains("ecdsa") {
        Some(ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        })
    } else if name.contains("rsa") {
        Some(ssh_key::Algorithm::Rsa { hash: None })
    } else {
        None
    }
}

/// Loads the host key at `path`, or generates one there, of the type its name says, if there is
/// none.
fn load_or_create_host_key(
    path: &std::path::Path,
) -> Result<ssh_key::PrivateKey, HostKeyFileError> {
    let key_error = |error| HostKeyFileError::Key {
        path: path.to_owned(),
        error,
    };
    if path.exists() {
        return ssh_key::PrivateKey::read_openssh_file(path).map_err(key_error);
    }
    let algorithm = host_key_algorithm(path).ok_or_else(|| HostKeyFileError::UnknownType {
        path: path.to_owned(),
    })?;
    let key = ssh_key::PrivateKey::random(&mut rand::rng(), algorithm).map_err(key_error)?;
    let io = |path: &std::path::Path| {
        let path = path.to_owned();
        move |error| HostKeyFileError::Write { path, error }
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io(dir))?;
    }
    let private = key.to_openssh(ssh_key::LineEnding::LF).map_err(key_error)?;
    write_private(path, private.as_bytes()).map_err(io(path))?;
    let public = key.public_key().to_openssh().map_err(key_error)?;
    // The key's own name with `.pub` after it, as OpenSSH names it, so no two keys share one.
    let mut public_path = path.as_os_str().to_owned();
    public_path.push(".pub");
    let public_path = std::path::PathBuf::from(public_path);
    std::fs::write(&public_path, format!("{public}\n")).map_err(io(&public_path))?;
    tracing::info!("generated host key {}", path.display());
    Ok(key)
}

/// Writes a new file that only the owner can read.
#[cfg(unix)]
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    write_whole(path, data, &options)
}

/// Writes a new file. The directory's permissions decide who can read it.
#[cfg(not(unix))]
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    write_whole(path, data, &options)
}

/// Writes `data` to a new file at `path`, opened with `options`, so that the file appears whole
/// or not at all, even across a crash. An existing file at `path` is an error, and stays as it
/// is.
fn write_whole(
    path: &std::path::Path,
    data: &[u8],
    options: &std::fs::OpenOptions,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let temp = temp_path(path);
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(data)?;
        file.sync_all()
    });
    let linked = written.and_then(|()| std::fs::hard_link(&temp, path));
    // The temporary name goes either way; the key is at `path` if linking worked.
    let _ = std::fs::remove_file(&temp);
    linked?;
    sync_dir(path)
}

/// A name next to `path` for a temporary file that no other process picks.
fn temp_path(path: &std::path::Path) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.{nanos}.tmp", std::process::id()));
    std::path::PathBuf::from(temp)
}

/// Syncs the directory `path` is in, so that a file just linked or renamed there stays after a
/// crash.
fn sync_dir(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn host_key_types_from_names() {
        let algorithm = |name: &str| super::host_key_algorithm(std::path::Path::new(name));
        assert_eq!(
            algorithm("/etc/ssh_host_ed25519_key"),
            Some(ssh_key::Algorithm::Ed25519)
        );
        assert_eq!(
            algorithm("keys/ssh_host_ECDSA_key"),
            Some(ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            })
        );
        assert_eq!(
            algorithm("host_rsa_key"),
            Some(ssh_key::Algorithm::Rsa { hash: None })
        );
        assert_eq!(
            algorithm("ssh_host_mldsa44-ed25519_key"),
            Some(ssh_key::Algorithm::MlDsa44Ed25519)
        );
        assert_eq!(
            algorithm("ssh_host_mldsa87_key"),
            Some(ssh_key::Algorithm::MlDsa87P384)
        );
        assert_eq!(algorithm("rsa/host_key"), None, "only the file name counts");
        assert_eq!(algorithm("host_key"), None);
    }

    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("git-reflector-main-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn each_host_key_gets_its_own_public_key_file() {
        let dir = temp_dir("pub");
        let a = super::load_or_create_host_key(&dir.join("host.ed25519")).unwrap();
        let b = super::load_or_create_host_key(&dir.join("host.ecdsa")).unwrap();
        let public = |name: &str| {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            ssh_key::PublicKey::from_openssh(text.trim()).unwrap()
        };
        assert_eq!(
            public("host.ed25519.pub").key_data(),
            a.public_key().key_data()
        );
        assert_eq!(
            public("host.ecdsa.pub").key_data(),
            b.public_key().key_data()
        );
        // A key that is there is read, never replaced.
        let again = super::load_or_create_host_key(&dir.join("host.ed25519")).unwrap();
        assert_eq!(again.public_key().key_data(), a.public_key().key_data());
        assert!(super::write_private(&dir.join("host.ed25519"), b"other").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn identities_add_edits_the_file_a_symlink_leads_to() {
        let dir = temp_dir("identities");
        std::fs::write(dir.join("real.toml"), "[identities]\nalice = []\n").unwrap();
        std::os::unix::fs::symlink("real.toml", dir.join("config.toml")).unwrap();
        let key =
            ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let line = key.public_key().to_openssh().unwrap();
        std::fs::write(dir.join("alice.pub"), format!("{line}\n")).unwrap();

        let alice = "alice".parse().unwrap();
        let added = super::identities_add(
            &dir.join("config.toml"),
            &alice,
            &super::KeySource::File(dir.join("alice.pub")),
        );
        assert_eq!(added.unwrap(), std::process::ExitCode::SUCCESS);
        assert!(
            std::fs::symlink_metadata(dir.join("config.toml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::read_to_string(dir.join("real.toml"))
                .unwrap()
                .contains(&line)
        );
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
