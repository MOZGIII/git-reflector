//! A git proxy for git over SSH: gives identities (other hosts, containers, CI jobs, …)
//! policy-controlled access to upstream repositories, using credentials only the host holds.

mod repositories;
#[cfg(test)]
mod tests;

/// The version the binary says it is, on the command line and in what it serves.
const VERSION: &str = env!("CARGO_PKG_VERSION");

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
    /// config.jsonc in ~/.git-reflector, or else in git-reflector in the OS configuration
    /// directory].
    #[arg(long, short, env = "GIT_REFLECTOR_CONFIG", global = true)]
    config: Option<std::path::PathBuf>,

    /// More logging: -v for debug, -vv for trace and the SSH library's packet-level debug output,
    /// -vvv for its traces too.
    /// GIT_REFLECTOR_LOG, a tracing filter such as "debug,russh=trace", overrides it.
    #[arg(long, short, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// A file to append the log to, in place of standard error, for a reflector that runs
    /// where nobody reads that.
    #[arg(long, global = true)]
    log_file: Option<std::path::PathBuf>,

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

    /// Prints the path of the configuration file in use, for opening it in an editor: the one
    /// --config names, or the first there is where one is looked for.
    ConfigPath {
        /// Prints where a new configuration file goes instead, which is where `init` writes
        /// one: whether there is a file there or not, and whatever --config names.
        #[arg(long)]
        default: bool,
    },

    /// Checks the configuration and reports likely mistakes.
    Validate,

    /// Shows what the policy in the configuration decides when IDENTITY asks for PATH, as a
    /// client would send it. Nothing is connected to: it doesn't say whether the upstream
    /// would take the request.
    CheckPolicy {
        /// The identity that asks.
        identity: gr_policy::IdentityName,

        /// The request path, such as /github/myorg/backend.git.
        path: gr_policy::RequestPath,

        /// Whether it fetches or pushes.
        operation: Operation,

        /// A ref to check a push to as well, such as refs/heads/main.
        #[arg(long = "ref")]
        refname: Option<gr_policy::RefName>,

        /// What the push does to the ref. Without it, the ref passes if the push may do
        /// anything to it.
        #[arg(long, requires = "refname")]
        change: Option<Change>,
    },

    /// Prints the reflector's host keys as known_hosts lines, for clients.
    HostKey {
        /// The host name or address clients reach the reflector at, such as "[192.0.2.10]:2222".
        #[arg(default_value = "git-reflector")]
        name: String,
    },

    /// Lists the keys in the SSH agent, with the fingerprints credentials refer to them by.
    AgentKeys,

    /// Manages the reflector as a service of this user's: a systemd user unit on Linux, a
    /// launchd agent on macOS, a Task Scheduler task on Windows.
    Service {
        /// What to do.
        #[command(subcommand)]
        command: ServiceCommand,
    },

    /// Talks to a running reflector through its control API, on the `control_socket` of the
    /// configuration. What comes back is printed as JSON, but for the metrics, which come in
    /// the Prometheus text format.
    Control {
        /// What to do.
        #[command(subcommand)]
        command: ControlCommand,
    },

    /// Shows and edits the access rules of the configuration's files.
    Repositories {
        /// What to do.
        #[command(subcommand)]
        command: repositories::Command,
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
    /// Adds clients' public keys to an identity, creating the identity if needed. The rest of
    /// the file, comments included, stays as it is.
    Add {
        /// The identity to add the keys to.
        name: gr_policy::IdentityName,

        /// The keys.
        #[command(flatten)]
        keys: KeyArgs,

        /// The file to edit.
        #[command(flatten)]
        file: IdentitiesFileArg,
    },

    /// Puts clients' public keys in the place of those the file lists for an identity,
    /// creating the identity if needed. The rest of the file, comments included, stays as
    /// it is.
    Set {
        /// The identity the keys are to be of.
        name: gr_policy::IdentityName,

        /// The keys.
        #[command(flatten)]
        keys: KeyArgs,

        /// The file to edit.
        #[command(flatten)]
        file: IdentitiesFileArg,
    },

    /// Takes an identity out of the file, or with --key one key of it. The rest of the file,
    /// comments included, stays as it is.
    Remove {
        /// The identity.
        name: gr_policy::IdentityName,

        /// The key to take out, and leave the identity: a line in OpenSSH form, or the
        /// key's SHA-256 fingerprint, as SHA256:… [default: the identity is taken out whole].
        #[arg(long, value_name = "KEY", value_parser = parse_key_selector)]
        key: Option<gr_config_loader::edit::KeySelector>,

        /// The file to edit.
        #[command(flatten)]
        file: IdentitiesFileArg,
    },
}

/// The public keys a command is given.
#[derive(Debug, clap::Args)]
struct KeyArgs {
    /// A public key, as a line in OpenSSH form says one: its type, the key and a comment
    /// if any. May be given more than once.
    #[arg(
        long = "key",
        value_name = "KEY",
        value_parser = parse_public_key,
        required_unless_present = "key_files"
    )]
    keys: Vec<ssh_key::PublicKey>,

    /// A file of public keys, such as ~/.ssh/id_ed25519.pub, with a key to a line as in
    /// authorized_keys, or - to read the keys from stdin. May be given more than once.
    #[arg(long = "key-file", value_name = "FILE")]
    key_files: Vec<InputSource>,
}

/// The file of identities a command edits.
#[derive(Debug, clap::Args)]
struct IdentitiesFileArg {
    /// The file to edit: the configuration file, or a file of identities it names
    /// [default: the configuration file].
    #[arg(long)]
    file: Option<std::path::PathBuf>,
}

/// Reads which key an argument means: a line in OpenSSH form, or a fingerprint.
fn parse_key_selector(argument: &str) -> Result<gr_config_loader::edit::KeySelector, String> {
    if let Ok(fingerprint) = argument.parse::<ssh_key::Fingerprint>() {
        return Ok(gr_config_loader::edit::KeySelector::Fingerprint(
            fingerprint,
        ));
    }
    parse_public_key(argument)
        .map(gr_config_loader::edit::KeySelector::Key)
        .map_err(|error| format!("neither a fingerprint nor a public key: {error}"))
}

/// Reads a public key an argument holds, as a line in OpenSSH form says one.
fn parse_public_key(argument: &str) -> Result<ssh_key::PublicKey, gr_config::KeyError> {
    argument.parse::<gr_config::Key>().map(|key| key.0)
}

/// Where a command reads what it is given from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InputSource {
    /// Standard input, which the command line spells `-`.
    Stdin,

    /// The file at this path, as the command line names it.
    File(std::path::PathBuf),
}

impl InputSource {
    /// The text there, with `stdin` as standard input.
    fn read(&self, stdin: &mut dyn std::io::Read) -> std::io::Result<String> {
        match self {
            Self::Stdin => {
                let mut text = String::new();
                stdin.read_to_string(&mut text).map(|_| text)
            }
            Self::File(path) => std::fs::read_to_string(path),
        }
    }
}

impl From<std::ffi::OsString> for InputSource {
    fn from(argument: std::ffi::OsString) -> Self {
        if argument == "-" {
            Self::Stdin
        } else {
            Self::File(argument.into())
        }
    }
}

impl std::fmt::Display for InputSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stdin => f.write_str("stdin"),
            Self::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// What to ask a running reflector.
#[derive(Debug, Clone, clap::Subcommand)]
enum ControlCommand {
    /// Prints the reflector's state as it is now: the transfers in progress, the prompts that
    /// wait, the keys that belong to no identity, the requests the access rules refused, and
    /// the settings.
    State,

    /// Prints the reflector's state and then every change to it, a JSON message to a line,
    /// until the reflector stops.
    Follow {
        /// Says that prompts get their answers while this runs: requests that are to be
        /// confirmed then wait for `control answer`, and aren't refused at once. Each prompt
        /// that comes is marked as seen, which keeps it waiting.
        #[arg(long)]
        prompts: bool,
    },

    /// Prints the reflector's metrics as they are now, in the Prometheus text format.
    Metrics,

    /// Prints the description of the control API that the reflector serves, as OpenAPI JSON.
    Openapi,

    /// Stops keeping a key that belongs to no identity.
    ForgetKey {
        /// The unknown key's name, as the state has it.
        id: gr_control_state::UnknownKeyId,
    },

    /// Stops keeping a request the access rules refused.
    ForgetRefusal {
        /// The access refusal's name, as the state has it.
        id: gr_control_state::AccessRefusalId,
    },

    /// Answers a prompt: a request that waits to be confirmed.
    Answer {
        /// The prompt's name, as the state has it.
        id: gr_control_state::PromptId,

        /// Whether the request goes ahead.
        answer: PromptAnswer,
    },

    /// Cuts a transfer in progress off.
    Terminate {
        /// The transfer's name, as the state has it.
        id: gr_control_state::TransferId,
    },
}

/// An answer to a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum PromptAnswer {
    /// The request goes ahead.
    Allow,

    /// The request is refused.
    Deny,
}

/// What to do with the service.
#[derive(Debug, Clone, Copy, clap::Subcommand)]
enum ServiceCommand {
    /// Installs the service for this binary and configuration, and starts it. Running it again
    /// updates the service and restarts it.
    Install {
        /// Has the service manager listen on the reflector's sockets and hand them to it, so
        /// that they stay open while the reflector restarts.
        #[arg(long)]
        socket_activation: bool,
    },

    /// Stops the service and removes it.
    Uninstall,

    /// Shows the service manager's view of the service.
    Status,
}

/// What a checked push does to a ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Change {
    /// Creates it.
    Create,

    /// Moves it.
    Update,

    /// Deletes it.
    Delete,
}

/// A ref a checked push is to.
struct PushedRef {
    /// The ref's full name, such as `refs/heads/main`.
    refname: gr_policy::RefName,

    /// What the push does to it, if that is asked about.
    change: Option<gr_policy::access::RefChange>,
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

/// What to do about a configuration file that wasn't found.
fn find_config_hint(error: &gr_config_bringup::FindError) -> &'static str {
    match error {
        gr_config_bringup::FindError::NoDefaultDir(_) => "pass --config",
        gr_config_bringup::FindError::NoFile { .. } => "run `git-reflector init`, or pass --config",
    }
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
enum CliError {
    /// There is no configuration file to use.
    #[error("{0}; {hint}", hint = find_config_hint(.0))]
    FindConfig(#[from] gr_config_bringup::FindError),

    /// `serve` failed.
    #[error(transparent)]
    Serve(#[from] ServeCommandError),

    /// `init` failed.
    #[error(transparent)]
    Init(#[from] InitCommandError),

    /// `config-path` failed.
    #[error(transparent)]
    ConfigPath(#[from] ConfigPathCommandError),

    /// `validate` found the configuration, or a file it names, invalid.
    #[error(transparent)]
    Validate(#[from] gr_bringup::LoadError),

    /// `check-policy` failed.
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
    Service(#[from] gr_service_bringup::Error),

    /// `control` failed.
    #[error(transparent)]
    Control(#[from] ControlCommandError),

    /// `identities` failed.
    #[error(transparent)]
    Identities(#[from] IdentitiesCommandError),

    /// `repositories` failed.
    #[error(transparent)]
    Repositories(#[from] repositories::Error),

    /// `client-git-config` failed.
    #[error(transparent)]
    ClientGitConfig(#[from] ClientGitConfigCommandError),
}

/// Why `serve` failed.
#[derive(Debug, thiserror::Error)]
enum ServeCommandError {
    /// The configuration file's path couldn't be made absolute.
    #[error("resolving the configuration path: {0}")]
    ConfigPath(std::io::Error),

    /// The configuration file's path, made absolute, isn't.
    #[error(transparent)]
    NotAbsolute(#[from] gr_absolute_path::NotAbsoluteError),

    /// The configuration, or a file it names, couldn't be loaded.
    #[error(transparent)]
    Load(#[from] gr_bringup::LoadError),

    /// The sockets the reflector was handed to serve on couldn't be taken.
    #[error(transparent)]
    Sockets(#[from] gr_socket_activation::TakeError),

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The reflector couldn't start, or didn't end well.
    #[error(transparent)]
    Run(#[from] gr_bringup::RunError),
}

/// Why `init` failed.
#[derive(Debug, thiserror::Error)]
enum InitCommandError {
    /// No configuration file was named, and the platform has no configuration directory.
    #[error("{0}; pass --config")]
    NoConfigDir(#[from] gr_config_bringup::NoDefaultDirError),

    /// The starter configuration couldn't be written.
    #[error(transparent)]
    StarterConfig(#[from] gr_starter_config::WriteError),

    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKey(#[from] gr_ssh_server_bringup::host_keys::LoadOrCreateError),
}

/// Why `check-policy` failed.
#[derive(Debug, thiserror::Error)]
enum CheckCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The identity isn't in the configuration.
    #[error("unknown identity {0}")]
    UnknownIdentity(gr_policy::IdentityName),
}

/// Why `host-key` failed.
#[derive(Debug, thiserror::Error)]
enum HostKeyCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKey(#[from] gr_ssh_server_bringup::host_keys::LoadOrCreateError),

    /// The public key couldn't be encoded.
    #[error("encoding the host key: {0}")]
    Encode(ssh_key::Error),
}

/// Why `agent-keys` failed.
#[derive(Debug, thiserror::Error)]
enum AgentKeysCommandError {
    /// The configuration, which may name the agent, couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The agent's keys couldn't be listed.
    #[error(transparent)]
    Agent(#[from] gr_ssh_client::agent::KeysError),
}

/// Why the public keys a command is given couldn't be read.
#[derive(Debug, thiserror::Error)]
enum ReadKeysError {
    /// The keys couldn't be read.
    #[error("reading {origin}: {error}")]
    Read {
        /// Where the keys were to come from.
        origin: InputSource,

        /// What failed.
        error: std::io::Error,
    },

    /// What was read holds no key: it is empty, or blank lines and comments only.
    #[error("{origin}: no public key in it")]
    NoKey {
        /// Where the keys were to come from.
        origin: InputSource,
    },

    /// A line of what was read isn't an OpenSSH public key.
    #[error("{origin}: {error}")]
    KeyLine {
        /// Where the keys came from.
        origin: InputSource,

        /// The line, and why it is no key.
        error: gr_config::identities::KeyLineError,
    },
}

/// Why `identities` failed.
#[derive(Debug, thiserror::Error)]
enum IdentitiesCommandError {
    /// The keys couldn't be read.
    #[error(transparent)]
    Keys(#[from] ReadKeysError),

    /// The keys couldn't be added to the file.
    #[error(transparent)]
    Add(#[from] gr_config_bringup::edit::Error<gr_config_loader::edit::AddKeysError>),

    /// The keys couldn't be put in the place of those the file lists.
    #[error(transparent)]
    Set(#[from] gr_config_bringup::edit::Error<gr_config_loader::edit::SetKeysError>),

    /// The identity, or the key of it, couldn't be taken out of the file.
    #[error(transparent)]
    Remove(#[from] gr_config_bringup::edit::Error<gr_config_loader::edit::RemoveIdentityError>),
}

/// Why `client-git-config` failed.
#[derive(Debug, thiserror::Error)]
enum ClientGitConfigCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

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
    let log = match &cli.log_file {
        Some(path) => {
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true);
            // The log tells who asked for what, as the audit log does: for its owner only.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let opened = options.open(path);
            match opened {
                Ok(file) => {
                    tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::sync::Mutex::new(file))
                }
                Err(error) => {
                    eprintln!(
                        "git-reflector: opening the log file {}: {error}",
                        path.display()
                    );
                    return std::process::ExitCode::FAILURE;
                }
            }
        }
        None => tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stderr),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        // A file keeps the colours as bytes nobody wants to read, and so does whatever a
        // service manager sends standard error to. Only a terminal gets them.
        .with_ansi(cli.log_file.is_none() && std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(log)
        .init();
    match run(cli, &mut std::io::stdin()) {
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

/// Runs the command `cli` names. A command that is told to read what it is given from
/// standard input reads `stdin`.
fn run(cli: Cli, stdin: &mut dyn std::io::Read) -> Result<std::process::ExitCode, CliError> {
    let config = cli.config;
    Ok(
        match cli.command.unwrap_or(Subcommand::Serve { listen: None }) {
            Subcommand::Init => init(config)?,
            Subcommand::Serve { listen } => serve(find_config(config)?, listen)?,
            Subcommand::ConfigPath { default: true } => print_config_path(None)?,
            Subcommand::ConfigPath { default: false } => {
                print_config_path(Some(find_config(config)?))?
            }
            Subcommand::Validate => validate(&find_config(config)?)?,
            Subcommand::CheckPolicy {
                identity,
                path,
                operation,
                refname,
                change,
            } => {
                let pushed = refname.map(|refname| PushedRef {
                    refname,
                    change: change.map(|change| match change {
                        Change::Create => gr_policy::access::RefChange::Create,
                        Change::Update => gr_policy::access::RefChange::Update,
                        Change::Delete => gr_policy::access::RefChange::Delete,
                    }),
                });
                check_policy(
                    &find_config(config)?,
                    &identity,
                    &path,
                    operation,
                    pushed.as_ref(),
                )?
            }
            Subcommand::HostKey { name } => print_host_keys(&find_config(config)?, &name)?,
            Subcommand::ClientGitConfig { host, port, https } => {
                print_client_git_config(&find_config(config)?, host, port, https)?
            }
            // The agent's keys are worth listing without a configuration, too.
            Subcommand::AgentKeys => print_agent_keys(find_config(config).ok().as_deref())?,
            Subcommand::Identities { command } => {
                identities(&find_config(config)?, command, stdin)?
            }
            Subcommand::Repositories { command } => {
                repositories::run(&find_config(config)?, command, stdin)?
            }
            Subcommand::Service { command } => service(&find_config(config)?, command)?,
            Subcommand::Control { command } => control(&find_config(config)?, command)?,
        },
    )
}

/// The configuration file: `explicit` if given, else the first that exists in the default
/// directory.
fn find_config(
    explicit: Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, gr_config_bringup::FindError> {
    let found = gr_config_bringup::find(explicit)?;
    for shadowed in &found.shadowed {
        tracing::warn!(
            "ignoring {}: {} comes first",
            shadowed.display(),
            found.path.display()
        );
    }
    Ok(found.path)
}

/// The `serve` command: runs the reflector until it is told to stop.
fn serve(
    config_path: std::path::PathBuf,
    listen: Option<std::net::SocketAddr>,
) -> Result<std::process::ExitCode, ServeCommandError> {
    // Absolute, so the paths resolved from it are too, as change notifications name them.
    let config_path = std::path::absolute(&config_path).map_err(ServeCommandError::ConfigPath)?;
    let config_path = gr_absolute_path::AbsolutePath::try_from(config_path)?;
    let (loaded, warnings) = gr_bringup::load(config_path.as_path())?;
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    let listen = listen.unwrap_or(loaded.loaded.config.listen);
    // What started the reflector may have handed it the sockets to serve on. They are taken
    // while the process has one thread, before the runtime starts its own.
    let sockets = gr_socket_activation::take()?;
    let runtime = tokio::runtime::Runtime::new().map_err(ServeCommandError::Runtime)?;
    runtime.block_on(gr_bringup::run(
        config_path,
        loaded,
        listen,
        VERSION,
        sockets,
        SHUTDOWN_GRACE,
    ))?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// Why `control` failed.
#[derive(Debug, thiserror::Error)]
enum ControlCommandError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The configuration names no control socket.
    #[error("the configuration has no `control_socket`, so the reflector serves no control API")]
    NoSocket,

    /// The socket is in the default place, and the platform has none.
    #[error(transparent)]
    NoDefaultPlace(#[from] gr_config_loader::NoDefaultControlSocketError),

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The request to the reflector failed.
    #[error(transparent)]
    Request(#[from] gr_control_client::Error),

    /// The stream of the reflector's state broke off.
    #[error(transparent)]
    Stream(#[from] gr_control_client::NextError),

    /// The output couldn't be written.
    #[error("writing the output: {0}")]
    Output(std::io::Error),
}

/// The `control` command: asks the reflector that runs with the configuration at
/// `config_path`, and prints the answer as JSON.
fn control(
    config_path: &std::path::Path,
    command: ControlCommand,
) -> Result<std::process::ExitCode, ControlCommandError> {
    use std::io::Write as _;

    let checked = gr_config_bringup::load(config_path)?;
    let socket =
        gr_config_loader::control_socket(&checked.loaded)?.ok_or(ControlCommandError::NoSocket)?;
    let client = gr_control_client::Client { socket };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(ControlCommandError::Runtime)?;
    // A line at a time, each flushed, so that a program reading the output gets every message
    // as it comes.
    let print = |message: &gr_control_state::Message| {
        let mut out = std::io::stdout().lock();
        // The messages are plain data with string keys, which always make JSON.
        let line = serde_json::to_string(message).unwrap_or_default();
        writeln!(out, "{line}")
            .and_then(|()| out.flush())
            .map_err(ControlCommandError::Output)
    };
    runtime.block_on(async {
        match command {
            ControlCommand::State => {
                let snapshot = client.state().await?;
                print(&gr_control_state::Message::Snapshot(snapshot))?;
            }
            ControlCommand::Metrics => {
                let page = client.metrics().await?;
                std::io::stdout()
                    .lock()
                    .write_all(page.as_bytes())
                    .map_err(ControlCommandError::Output)?;
            }
            ControlCommand::Openapi => {
                let description = client.openapi().await?;
                let mut out = std::io::stdout().lock();
                writeln!(out, "{description}").map_err(ControlCommandError::Output)?;
            }
            ControlCommand::ForgetKey { id } => client.forget_unknown_key(id).await?,
            ControlCommand::ForgetRefusal { id } => client.forget_access_refusal(id).await?,
            ControlCommand::Answer { id, answer } => {
                let answer = match answer {
                    PromptAnswer::Allow => gr_control_http_types::PromptAnswer::Allow,
                    PromptAnswer::Deny => gr_control_http_types::PromptAnswer::Deny,
                };
                client.answer_prompt(id, answer).await?;
            }
            ControlCommand::Follow { prompts } => {
                let mut stream = client.follow_state(prompts).await?;
                while let Some(message) = stream.next().await {
                    let message = message?;
                    print(&message)?;
                    if !prompts {
                        continue;
                    }
                    // A client that answers prompts says of each that it has it. One that
                    // closed in the meantime is no longer there to say it of.
                    let unseen: Vec<gr_control_state::PromptId> = match &message {
                        gr_control_state::Message::Snapshot(snapshot) => {
                            let prompts = snapshot.state.prompts.iter();
                            let unseen = prompts.filter(|(_, prompt)| !prompt.seen);
                            unseen.map(|(id, _)| *id).collect()
                        }
                        gr_control_state::Message::Change(revised) => match &revised.change {
                            gr_control_state::Change::PromptOpened { id, .. } => vec![*id],
                            _ => Vec::new(),
                        },
                    };
                    for id in unseen {
                        let _ = client.see_prompt(id).await;
                    }
                }
            }
            ControlCommand::Terminate { id } => client.terminate_transfer(id).await?,
        }
        Ok::<_, ControlCommandError>(())
    })?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// How long transfers in progress get to finish after the first stop signal.
const SHUTDOWN_GRACE: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap();

/// How long a service manager waits for the reflector to stop before it kills it: the
/// reflector's own grace period, and some time to spare.
const SERVICE_STOP_TIMEOUT: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap();

/// The `init` command: writes the starter configuration to `explicit`, or into the default
/// directory unless it has a configuration already.
fn init(explicit: Option<std::path::PathBuf>) -> Result<std::process::ExitCode, InitCommandError> {
    let config_path = gr_config_bringup::starter_config_path(explicit)?;
    let config_path = config_path.as_path();
    if config_path.exists() {
        println!("config already exists: {}", config_path.display());
    } else {
        gr_starter_config::write(config_path)?;
        println!("wrote a starter config: {}", config_path.display());
    }
    let checked = gr_config_bringup::load(config_path)?;
    let paths =
        gr_ssh_server_bringup::host_keys::paths(&checked.loaded.config, &checked.loaded.bases);
    let keys = gr_ssh_server_bringup::host_keys::load_or_create(&paths)?;
    for (path, key) in paths.iter().zip(keys.iter()) {
        println!(
            "host key: {} ({})",
            path.display(),
            key.public_key().fingerprint(ssh_key::HashAlg::Sha256)
        );
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// Why `config-path` failed.
#[derive(Debug, thiserror::Error)]
enum ConfigPathCommandError {
    /// The platform has no directory a new configuration file goes in.
    #[error(transparent)]
    NoConfigDir(#[from] gr_config_bringup::NoDefaultDirError),

    /// The path couldn't be made absolute.
    #[error("resolving the configuration path: {0}")]
    Absolute(std::io::Error),
}

/// The `config-path` command: prints the path of `in_use`, the configuration file in use, or
/// with none of where a new one goes, whole, so that it opens from anywhere. The path is all
/// that goes to standard output; that there is no file there yet is said beside it.
fn print_config_path(
    in_use: Option<std::path::PathBuf>,
) -> Result<std::process::ExitCode, ConfigPathCommandError> {
    let config_path = match in_use {
        Some(config_path) => config_path,
        None => gr_config_bringup::starter_config_path(None)?,
    };
    let config_path =
        std::path::absolute(&config_path).map_err(ConfigPathCommandError::Absolute)?;
    if !config_path.exists() {
        eprintln!("git-reflector: there is no file there yet; `git-reflector init` writes one");
    }
    println!("{}", config_path.display());
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `validate` command: loads the configuration and the files it names as `serve` would,
/// and prints what it holds and its warnings.
fn validate(
    config_path: &std::path::Path,
) -> Result<std::process::ExitCode, gr_bringup::LoadError> {
    let (loaded, warnings) = gr_bringup::load(config_path)?;
    let config = &loaded.loaded.config;
    println!(
        "ok: {} identities, {} upstream credentials, {} hosts, {} rewrites, {} repository rules",
        config.identities.len(),
        config.upstream_credentials.len(),
        config.hosts.len(),
        config.rewrites.len(),
        config.repositories.len(),
    );
    for warning in warnings {
        println!("warning: {warning}");
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// Why the policy refuses what `check-policy` asks about.
#[derive(Debug, thiserror::Error)]
enum DenialError {
    /// The policy refuses the fetch.
    #[error(transparent)]
    Read(#[from] gr_policy::DecideReadError),

    /// The policy refuses the push.
    #[error(transparent)]
    Write(#[from] gr_policy::DecideWriteError),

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
        Ok(ip) => Ok(std::net::IpAddr::V6(ip).into()),
        Err(_) => s.parse(),
    }
}

/// What `push` lets a push do to `refname`, in words.
fn allowed_changes(
    push: &gr_policy::access::PushRules,
    refname: &gr_policy::RefName,
) -> Vec<&'static str> {
    let changes = [
        ("create", gr_policy::access::RefChange::Create),
        ("update", gr_policy::access::RefChange::Update),
        ("delete", gr_policy::access::RefChange::Delete),
    ];
    changes
        .into_iter()
        .filter_map(|(word, change)| push.check(refname, change).is_ok().then_some(word))
        .collect()
}

/// The `check-policy` command: prints what the policy decides for a request, without making
/// it or reaching the upstream. The exit code says whether the policy allows the request.
fn check_policy(
    config_path: &std::path::Path,
    identity: &gr_policy::IdentityName,
    path: &gr_policy::RequestPath,
    operation: Operation,
    pushed: Option<&PushedRef>,
) -> Result<std::process::ExitCode, CheckCommandError> {
    let checked = gr_config_bringup::load(config_path)?;
    let config = &checked.loaded.config;
    if !config.identities.contains_key(identity) {
        return Err(CheckCommandError::UnknownIdentity(identity.clone()));
    }
    let policy = &checked.policy;
    let decision = (|| match operation {
        Operation::Read => {
            let (repo, grant) = policy.decide_read(identity, path)?;
            Ok::<_, DenialError>((repo, grant.index, grant.rule))
        }
        Operation::Write => {
            let (repo, grant) = policy.decide_write(identity, path)?;
            match pushed {
                None => {}
                Some(PushedRef {
                    refname,
                    change: Some(change),
                }) => grant.push.check(refname, *change)?,
                // A push may do some things to a ref and not others. Asked of no one of
                // them, the ref is one it may push to if it may do any, and what it may do
                // is shown below.
                Some(PushedRef {
                    refname,
                    change: None,
                }) => {
                    if allowed_changes(grant.push, refname).is_empty() {
                        grant
                            .push
                            .check(refname, gr_policy::access::RefChange::Update)?;
                    }
                }
            }
            Ok((repo, grant.index, grant.rule))
        }
    })();
    match decision {
        Ok((repo, index, rule)) => {
            println!("ALLOW {identity} {operation} {}", repo.exact_spelling());
            let urls: Vec<String> = rule.urls.iter().map(ToString::to_string).collect();
            // The rule by where it is written, which for one of an included file is not its
            // place among all the rules.
            let origin = config.repositories.get(index).map_or_else(
                || format!("repositories[{index}]"),
                |rule| rule.origin.to_string(),
            );
            println!(
                "  {origin}: {}, upstream_credential = {}",
                urls.join(", "),
                rule.upstream_credential
            );
            println!(
                "  fetch: {}",
                if rule.allows.fetch() { "yes" } else { "no" }
            );
            match rule.allows.push() {
                gr_policy::access::Pushing::NotAllowed => println!("  push: no"),
                gr_policy::access::Pushing::Allowed(push) => {
                    for push_rule in &push.0 {
                        let refs = match &push_rule.refs {
                            gr_policy::access::RefFilter::Any => "any ref".to_owned(),
                            gr_policy::access::RefFilter::Matching(globs) => globs
                                .iter()
                                .map(gr_policy::RefGlob::as_str)
                                .collect::<Vec<_>>()
                                .join(", "),
                        };
                        let changes = [
                            ("create", gr_policy::access::RefChange::Create),
                            ("update", gr_policy::access::RefChange::Update),
                            ("delete", gr_policy::access::RefChange::Delete),
                        ];
                        let allowed: Vec<&str> = changes
                            .into_iter()
                            .filter_map(|(word, change)| {
                                push_rule.pushes.allows(change).then_some(word)
                            })
                            .collect();
                        let allowed = match push_rule.pushes {
                            gr_policy::access::Pushes::Refused => "read-only".to_owned(),
                            gr_policy::access::Pushes::Allowed(_) => allowed.join(", "),
                        };
                        println!("  push: {refs}: {allowed}");
                    }
                    if let Some(PushedRef { refname, .. }) = pushed {
                        let allowed = allowed_changes(push, refname).join(", ");
                        println!("  {refname}: {allowed}");
                    }
                }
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
    let checked = gr_config_bringup::load(config_path)?;
    let paths =
        gr_ssh_server_bringup::host_keys::paths(&checked.loaded.config, &checked.loaded.bases);
    for key in gr_ssh_server_bringup::host_keys::load_or_create(&paths)? {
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
    let checked = gr_config_bringup::load(config_path)?;
    let config = &checked.loaded.config;
    let host: gr_repo_url::address::Host = match host {
        Some(host) => host,
        None => {
            let ip = config.listen.ip();
            if ip.is_unspecified() {
                return Err(ClientGitConfigCommandError::HostNeeded(ip));
            }
            ip.into()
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
    let rules = gr_client_git_config::instead_of_rules(&checked.policy, &base, https);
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
) -> Result<std::process::ExitCode, gr_service_bringup::Error> {
    let action = match command {
        ServiceCommand::Install { socket_activation } => {
            gr_service_bringup::Action::Install { socket_activation }
        }
        ServiceCommand::Uninstall => gr_service_bringup::Action::Uninstall,
        ServiceCommand::Status => gr_service_bringup::Action::Status,
    };
    gr_service_bringup::run(config_path, action, SERVICE_STOP_TIMEOUT, &mut |line| {
        println!("{line}");
    })?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// The public keys a command is given: those given as they are first, and then those of
/// each file, with `stdin` as standard input.
fn read_keys(
    keys: KeyArgs,
    stdin: &mut dyn std::io::Read,
) -> Result<Vec<ssh_key::PublicKey>, ReadKeysError> {
    let KeyArgs {
        mut keys,
        key_files,
    } = keys;
    for key_file in key_files {
        let read = key_file.read(stdin);
        let text = match read {
            Ok(text) => text,
            Err(error) => {
                return Err(ReadKeysError::Read {
                    origin: key_file,
                    error,
                });
            }
        };
        let of_file = match gr_config::identities::authorized_keys(&text) {
            Ok(of_file) => of_file,
            Err(error) => {
                return Err(ReadKeysError::KeyLine {
                    origin: key_file,
                    error,
                });
            }
        };
        if of_file.is_empty() {
            return Err(ReadKeysError::NoKey { origin: key_file });
        }
        keys.extend(of_file);
    }
    Ok(keys)
}

/// The `identities` commands: each edits a file of identities, the configuration file if
/// none is named. Keys that are to come from standard input come from `stdin`.
fn identities(
    config_path: &std::path::Path,
    command: IdentitiesCommand,
    stdin: &mut dyn std::io::Read,
) -> Result<std::process::ExitCode, IdentitiesCommandError> {
    let fingerprint = |key: &ssh_key::PublicKey| key.fingerprint(ssh_key::HashAlg::Sha256);
    match command {
        IdentitiesCommand::Add { name, keys, file } => {
            let keys = read_keys(keys, stdin)?;
            let additions =
                gr_config_bringup::edit::edit(config_path, file.file.as_deref(), |editing| {
                    gr_config_loader::edit::add_identity_keys(editing, &name, &keys)
                })?;
            let file = file.file.as_deref().unwrap_or(config_path);
            for (key, addition) in keys.iter().zip(additions) {
                let fingerprint = fingerprint(key);
                match addition {
                    gr_config_loader::edit::KeyAddition::AlreadyThere => {
                        println!("{name} has key {fingerprint} already");
                    }
                    gr_config_loader::edit::KeyAddition::Added => println!(
                        "added key {fingerprint} to identity {name} in {}",
                        file.display()
                    ),
                }
            }
        }
        IdentitiesCommand::Set { name, keys, file } => {
            let keys = read_keys(keys, stdin)?;
            gr_config_bringup::edit::edit(config_path, file.file.as_deref(), |editing| {
                gr_config_loader::edit::set_identity_keys(editing, &name, &keys)
                    .map(|text| (Some(text), ()))
            })?;
            let file = file.file.as_deref().unwrap_or(config_path);
            let listed: Vec<_> = keys
                .iter()
                .map(|key| fingerprint(key).to_string())
                .collect();
            println!(
                "identity {name} in {} has {}",
                file.display(),
                listed.join(", ")
            );
        }
        IdentitiesCommand::Remove { name, key, file } => {
            gr_config_bringup::edit::edit(config_path, file.file.as_deref(), |editing| {
                gr_config_loader::edit::remove_identity(editing, &name, key.as_ref())
                    .map(|text| (Some(text), ()))
            })?;
            let file = file.file.as_deref().unwrap_or(config_path);
            match key {
                Some(_) => println!("took the key out of identity {name} in {}", file.display()),
                None => println!("took identity {name} out of {}", file.display()),
            }
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `agent-keys` command: prints the SSH agent's public keys with their fingerprints.
fn print_agent_keys(
    config_path: Option<&std::path::Path>,
) -> Result<std::process::ExitCode, AgentKeysCommandError> {
    // The configuration may name the agent; without one, the default agent will do. One that
    // is there and doesn't load is an error: the default agent may not be the one it names.
    let agent = match config_path {
        Some(path) => {
            let checked = gr_config_bringup::load(path)?;
            let (config, bases) = (&checked.loaded.config, &checked.loaded.bases);
            let agent = config.agent.as_ref();
            agent.map(|agent| gr_ssh_server_bringup::agent_location(agent, bases))
        }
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
