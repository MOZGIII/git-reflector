//! A git proxy for git over SSH: gives identities (other hosts, containers, CI jobs, …)
//! policy-controlled access to upstream repositories, using credentials only the host holds.

mod client;
mod service;

use self::service::Service;

/// The command line.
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
        /// The host name or address clients reach the reflector at, such as "[192.0.2.10]:2222".
        #[arg(default_value = "git-reflector")]
        name: String,
    },

    /// List the keys in the SSH agent, with the fingerprints credentials refer to them by.
    AgentKeys,

    /// Run the reflector as a service of this user's service manager: a systemd user unit on
    /// Linux, a launchd agent on macOS.
    Service {
        /// What to do.
        #[command(subcommand)]
        command: ServiceCommand,
    },

    /// Manage identities in the configuration.
    Identities {
        /// What to do.
        #[command(subcommand)]
        command: IdentitiesCommand,
    },

    /// Print git commands for a client that send upstream URLs to the reflector instead, by
    /// `insteadOf` rules that reverse the rewrites.
    ClientGitConfig {
        /// The host or address the client reaches the reflector at, such as 192.0.2.10 [default:
        /// the configured listen address, unless it is 0.0.0.0 or ::].
        #[arg(long)]
        host: Option<String>,

        /// The port the client reaches the reflector at [default: the configured listen port].
        #[arg(long)]
        port: Option<std::num::NonZeroU16>,

        /// Also send `https://host/…` URLs of upstreams on SSH's default port to the reflector.
        /// This assumes the host serves the same paths over HTTPS as over SSH, as GitHub,
        /// GitLab and Bitbucket do.
        #[arg(long)]
        https: bool,
    },
}

/// What to do with identities.
#[derive(Debug, clap::Subcommand)]
enum IdentitiesCommand {
    /// Add a client's public key to an identity, creating the identity if needed. The rest of
    /// the configuration file, comments included, stays as it is.
    Add {
        /// The identity.
        name: String,

        /// The public key file, such as ~/.ssh/id_ed25519.pub, or - to read the key from stdin.
        key: std::path::PathBuf,
    },
}

/// What to do with the service.
#[derive(Debug, Clone, Copy, clap::Subcommand)]
enum ServiceCommand {
    /// Install the service for this binary and configuration, and start it. Running it again
    /// updates the service and restarts it.
    Install,

    /// Stop the service and remove it.
    Uninstall,

    /// Show the service manager's view of the service.
    Status,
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

    /// No configuration file was named, and the configuration directory has none.
    #[error(
        "no configuration in {} (looked for {}); run `git-reflector init`, or pass --config",
        dir.display(),
        git_reflector_config_loader::FILE_NAMES.join(", ")
    )]
    NoConfig {
        /// The configuration directory.
        dir: std::path::PathBuf,
    },

    /// `init` was asked to write the starter configuration, which is TOML, under another
    /// format's extension.
    #[error(
        "the starter configuration is TOML; name the file *.toml, or write {} by hand",
        path.display()
    )]
    StarterNotToml {
        /// The file `init` was asked to write.
        path: std::path::PathBuf,
    },

    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] git_reflector_config_loader::LoadError),

    /// An edited configuration would be invalid.
    #[error(transparent)]
    ConfigText(#[from] git_reflector_config_loader::TextError),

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
    Agent(#[from] git_reflector_upstream::AgentKeysError),

    /// The identity to check has an invalid name.
    #[error(transparent)]
    IdentityName(#[from] git_reflector_policy::ParseIdentityNameError),

    /// The host for clients is invalid.
    #[error(transparent)]
    ClientHost(#[from] git_reflector_repo::ParseHostError),

    /// The configuration listens on every address, so it doesn't say which one clients use.
    #[error("the reflector listens on {0}; pass --host with the address clients reach it at")]
    ClientHostNeeded(std::net::IpAddr),

    /// The configured listen port is 0, so it doesn't say which one clients use.
    #[error("the reflector listens on port 0; pass --port with the port clients reach it at")]
    ClientPortNeeded,

    /// The key to add isn't an OpenSSH public key.
    #[error("{origin}: not an OpenSSH public key: {error}")]
    PublicKey {
        /// Where the key came from.
        origin: String,

        /// Why it isn't one.
        error: ssh_key::Error,
    },

    /// The key to add belongs to another identity already.
    #[error("the key is listed for identity {0} already")]
    KeyTaken(git_reflector_policy::IdentityName),

    /// The configuration file can't be edited in its format.
    #[error("{error}; add the key by hand, under identities:\n  {identity}:\n    - \"{key}\"")]
    Edit {
        /// Why it can't.
        error: git_reflector_config_loader::EditError,

        /// The identity.
        identity: git_reflector_policy::IdentityName,

        /// The key line.
        key: String,
    },

    /// The platform has no service manager the reflector supports.
    #[error("running as a service isn't supported on this platform")]
    ServiceUnsupported,

    /// The home or configuration directory the service goes in is unknown.
    #[error("no home directory to put the service in")]
    NoServiceDir,

    /// A service manager command couldn't run or failed.
    #[error("`{command}` {outcome}")]
    ServiceCommand {
        /// The command.
        command: String,

        /// What went wrong.
        outcome: String,
    },

    /// The identity to check isn't in the configuration.
    #[error("unknown identity {0}")]
    UnknownIdentity(git_reflector_policy::IdentityName),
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
    match cli.command.unwrap_or(Subcommand::Serve { listen: None }) {
        Subcommand::Init => init(config),
        Subcommand::Serve { listen } => serve(find_config(config)?, listen),
        Subcommand::Validate => validate(&find_config(config)?),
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
            refname.as_deref(),
        ),
        Subcommand::HostKey { name } => host_key(&find_config(config)?, &name),
        Subcommand::ClientGitConfig { host, port, https } => {
            client_git_config(&find_config(config)?, host.as_deref(), port, https)
        }
        // The agent's keys are worth listing without a configuration, too.
        Subcommand::AgentKeys => agent_keys(find_config(config).ok().as_deref()),
        Subcommand::Identities {
            command: IdentitiesCommand::Add { name, key },
        } => identities_add(&find_config(config)?, &name, &key),
        Subcommand::Service { command } => service(&find_config(config)?, command),
    }
}

/// The configuration file: `explicit` if given, else the first that exists in the default
/// directory.
fn find_config(explicit: Option<std::path::PathBuf>) -> Result<std::path::PathBuf, CliError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let dir = git_reflector_config_loader::default_dir().ok_or(CliError::NoConfigPath)?;
    let located = git_reflector_config_loader::locate(&dir).ok_or(CliError::NoConfig { dir })?;
    for shadowed in &located.shadowed {
        tracing::warn!(
            "ignoring {}: {} comes first",
            shadowed.display(),
            located.path.display()
        );
    }
    Ok(located.path)
}

/// The `serve` command.
fn serve(
    config_path: std::path::PathBuf,
    listen: Option<std::net::SocketAddr>,
) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config_loader::load(&config_path)?;
    for warning in git_reflector_config_loader::warnings(&config) {
        tracing::warn!("{warning}");
    }
    let key = load_or_create_host_key(&config.host_key)?;
    let listen = listen.unwrap_or(config.listen);
    let limits = config.limits;
    let runtime = tokio::runtime::Runtime::new().map_err(CliError::Runtime)?;
    runtime.block_on(async {
        let shutdown = git_reflector_server::ShutdownTokens::default();
        let signals = tokio::spawn(stop_on_signals(shutdown.clone()));
        let result = git_reflector_server::run(config_path, key, listen, limits, shutdown).await;
        signals.abort();
        result.map_err(|error| CliError::Serve { listen, error })
    })?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// How long transfers in progress get to finish after the first stop signal.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// Turns stop signals into `shutdown`: the first one drains the server, and a second one, or
/// [`SHUTDOWN_GRACE`] later, aborts what is still running.
async fn stop_on_signals(shutdown: git_reflector_server::ShutdownTokens) {
    if let Err(error) = stop_signal().await {
        tracing::warn!("listening for stop signals: {error}");
        return;
    }
    tracing::info!(
        "stopping: taking no new requests; transfers in progress get {}s to finish, or stop \
         again to cut them off",
        SHUTDOWN_GRACE.as_secs()
    );
    shutdown.drain.cancel();
    tokio::select! {
        _ = stop_signal() => tracing::info!("stopping now"),
        () = tokio::time::sleep(SHUTDOWN_GRACE) => {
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
fn init(explicit: Option<std::path::PathBuf>) -> Result<std::process::ExitCode, CliError> {
    let config_path = match explicit {
        Some(path) => path,
        None => {
            let dir = git_reflector_config_loader::default_dir().ok_or(CliError::NoConfigPath)?;
            git_reflector_config_loader::locate(&dir).map_or_else(
                || dir.join(git_reflector_config_loader::STARTER_FILE_NAME),
                |located| located.path,
            )
        }
    };
    let config_path = config_path.as_path();
    if config_path.exists() {
        println!("config already exists: {}", config_path.display());
    } else {
        let format = git_reflector_config_loader::Format::from_path(config_path);
        if format != Some(git_reflector_config_loader::Format::Toml) {
            return Err(CliError::StarterNotToml {
                path: config_path.to_owned(),
            });
        }
        let io = |error| CliError::Io {
            path: config_path.to_owned(),
            error,
        };
        if let Some(dir) = config_path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        std::fs::write(config_path, git_reflector_config_loader::STARTER).map_err(io)?;
        println!("wrote a starter config: {}", config_path.display());
    }
    let config = git_reflector_config_loader::load(config_path)?;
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
    let config = git_reflector_config_loader::load(config_path)?;
    println!(
        "ok: {} identities, {} upstream credentials, {} hosts, {} rewrites, {} repository rules",
        config.identities.len(),
        config.credentials.len(),
        config.policy.hosts.len(),
        config.policy.rewrites.len(),
        config.policy.access.len(),
    );
    for warning in git_reflector_config_loader::warnings(&config) {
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
    let config = git_reflector_config_loader::load(config_path)?;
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
    let config = git_reflector_config_loader::load(config_path)?;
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

/// The `client-git-config` command.
fn client_git_config(
    config_path: &std::path::Path,
    host: Option<&str>,
    port: Option<std::num::NonZeroU16>,
    https: bool,
) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config_loader::load(config_path)?;
    let host: git_reflector_repo::Host = match host {
        // A bare IPv6 address goes in brackets, as in URLs.
        Some(host) => match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]").parse()?,
            Err(_) => host.parse()?,
        },
        None => {
            let ip = config.listen.ip();
            if ip.is_unspecified() {
                return Err(CliError::ClientHostNeeded(ip));
            }
            match ip {
                std::net::IpAddr::V4(ip) => ip.to_string().parse()?,
                std::net::IpAddr::V6(ip) => format!("[{ip}]").parse()?,
            }
        }
    };
    let port = match port {
        Some(port) => port,
        None => {
            std::num::NonZeroU16::new(config.listen.port()).ok_or(CliError::ClientPortNeeded)?
        }
    };
    let base = format!("ssh://git@{host}:{port}/");
    println!("# Sends upstream git URLs to git-reflector at {base}, for the client's user.");
    println!(
        "# The client must also trust the reflector's host key: see `git-reflector host-key`."
    );
    for rule in client::instead_of(&config.policy, &base, https) {
        println!("{}", rule.command());
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `service` commands.
fn service(
    config_path: &std::path::Path,
    command: ServiceCommand,
) -> Result<std::process::ExitCode, CliError> {
    let manager = service::Manager::current().ok_or(CliError::ServiceUnsupported)?;
    let home = dirs::home_dir().ok_or(CliError::NoServiceDir)?;
    match manager {
        service::Manager::Systemd => {
            let dir = dirs::config_dir()
                .ok_or(CliError::NoServiceDir)?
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
fn service_for(config_path: &std::path::Path, pass_agent: bool) -> Result<Service, CliError> {
    let config = git_reflector_config_loader::load(config_path)?;
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| CliError::Io {
            path: "the git-reflector binary".into(),
            error,
        })?;
    let config_path = std::fs::canonicalize(config_path).map_err(|error| CliError::Io {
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
) -> Result<(), CliError> {
    std::fs::create_dir_all(dir).map_err(|error| CliError::Io {
        path: dir.to_owned(),
        error,
    })?;
    std::fs::write(path, text).map_err(|error| CliError::Io {
        path: path.to_owned(),
        error,
    })
}

/// Removes the service file at `path`, if there is one.
fn remove_service_file(path: &std::path::Path) -> Result<(), CliError> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(CliError::Io {
            path: path.to_owned(),
            error,
        }),
        _ => Ok(()),
    }
}

/// Runs `program` with `args`, showing the command, and fails if it does.
fn run_command(program: &str, args: &[&str]) -> Result<(), CliError> {
    let command = format!("{program} {}", args.join(" "));
    println!("$ {command}");
    let status = std::process::Command::new(program)
        .args(args)
        .status()
        .map_err(|error| CliError::ServiceCommand {
            command: command.clone(),
            outcome: format!("didn't run: {error}"),
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(CliError::ServiceCommand {
            command,
            outcome: format!("failed: {status}"),
        })
    }
}

/// The current user's numeric ID, as `id -u` gives it.
fn user_id() -> Result<String, CliError> {
    let command = "id -u".to_owned();
    let output = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map_err(|error| CliError::ServiceCommand {
            command: command.clone(),
            outcome: format!("didn't run: {error}"),
        })?;
    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if output.status.success() && !id.is_empty() {
        Ok(id)
    } else {
        Err(CliError::ServiceCommand {
            command,
            outcome: format!("failed: {}", output.status),
        })
    }
}

/// The `identities add` command.
fn identities_add(
    config_path: &std::path::Path,
    name: &str,
    key_path: &std::path::Path,
) -> Result<std::process::ExitCode, CliError> {
    let config = git_reflector_config_loader::load(config_path)?;
    let identity: git_reflector_policy::IdentityName = name.parse()?;

    let (origin, text) = if key_path == std::path::Path::new("-") {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).map_err(|error| {
            CliError::Io {
                path: "stdin".into(),
                error,
            }
        })?;
        ("stdin".to_owned(), text)
    } else {
        let text = std::fs::read_to_string(key_path).map_err(|error| CliError::Io {
            path: key_path.to_owned(),
            error,
        })?;
        (key_path.display().to_string(), text)
    };
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let key = ssh_key::PublicKey::from_openssh(line)
        .map_err(|error| CliError::PublicKey { origin, error })?;
    let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256);

    match config.policy.identify(key.key_data()) {
        Some(owner) if *owner == identity => {
            println!("{identity} has key {fingerprint} already");
            return Ok(std::process::ExitCode::SUCCESS);
        }
        Some(owner) => return Err(CliError::KeyTaken(owner.clone())),
        None => {}
    }

    let io = |error| CliError::Io {
        path: config_path.to_owned(),
        error,
    };
    let old = std::fs::read_to_string(config_path).map_err(io)?;
    let format = git_reflector_config_loader::Format::from_path(config_path).ok_or_else(|| {
        git_reflector_config_loader::TextError::UnknownFormat {
            path: config_path.to_owned(),
        }
    })?;
    let new = git_reflector_config_loader::add_identity_key(format, &old, &identity, line)
        .map_err(|error| CliError::Edit {
            error,
            identity: identity.clone(),
            key: line.to_owned(),
        })?;
    // Nothing is written unless the result is a valid configuration.
    git_reflector_config_loader::load_text(config_path, &new)?;
    replace_file(config_path, &new).map_err(io)?;
    println!(
        "added key {fingerprint} to identity {identity} in {}",
        config_path.display()
    );
    Ok(std::process::ExitCode::SUCCESS)
}

/// Replaces the file at `path` with `text` in one step, keeping its permissions: the new text
/// goes to a file next to it, which then takes its place.
fn replace_file(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let permissions = std::fs::metadata(path)?.permissions();
    let mut temp = path.as_os_str().to_owned();
    temp.push(".new");
    let temp = std::path::PathBuf::from(temp);
    std::fs::write(&temp, text)?;
    std::fs::set_permissions(&temp, permissions)?;
    std::fs::rename(&temp, path)
}

/// The `agent-keys` command.
fn agent_keys(config_path: Option<&std::path::Path>) -> Result<std::process::ExitCode, CliError> {
    // The configuration may name the agent; without one, the default agent will do.
    let agent = config_path
        .and_then(|path| git_reflector_config_loader::load(path).ok())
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
