//! A git proxy for git over SSH: gives identities (other hosts, containers, CI jobs, …)
//! policy-controlled access to upstream repositories, using credentials only the host holds.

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

    /// Talks to a running reflector through its control API, on the `control_socket` of the
    /// configuration. What comes back is printed as JSON.
    Control {
        /// What to do.
        #[command(subcommand)]
        command: ControlCommand,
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

/// What to ask a running reflector.
#[derive(Debug, Clone, clap::Subcommand)]
enum ControlCommand {
    /// Prints the reflector's state as it is now: the transfers in progress, the prompts that
    /// wait, the keys that belong to no identity, and the settings.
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

    /// Prints the reflector's metrics as they are now, in the Prometheus text format, or as
    /// JSON.
    Metrics {
        /// Prints JSON: every sample with its name, its labels and its number.
        #[arg(long)]
        json: bool,
    },

    /// Stops keeping a key that belongs to no identity.
    ForgetKey {
        /// The unknown key's name, as the state has it.
        id: gr_control_state::UnknownKeyId,
    },

    /// Adds a public key to an identity in a layer of the settings: `runtime`, until the
    /// reflector stops or the layer is cleared, or `config`, which writes the configuration
    /// file.
    AddKey {
        /// The layer.
        layer: String,

        /// The identity, which is made if the layer doesn't have it.
        identity: String,

        /// The public key, in OpenSSH form.
        key: String,
    },

    /// Takes an identity, with the keys the layer has for it, out of a layer of the settings:
    /// `runtime`, or `config`, which writes the configuration file.
    RemoveIdentity {
        /// The layer.
        layer: String,

        /// The identity.
        identity: String,
    },

    /// Adds an access rule to a layer of the settings, ahead of the layer's other rules:
    /// `runtime`, whose rules come before the configuration file's, or `config`, which writes
    /// the configuration file.
    AddRule {
        /// The layer.
        #[arg(long, default_value = gr_control_http_types::RUNTIME_LAYER)]
        layer: String,

        /// An identity the rule is for; repeat for more.
        #[arg(long = "identity", required = true)]
        identities: Vec<String>,

        /// A pattern over the URLs of the repositories the rule is for.
        #[arg(long)]
        url: String,

        /// What the rule allows.
        #[arg(long)]
        allow: RuleAllows,

        /// The name of the upstream credential list the reflector logs in with.
        #[arg(long)]
        upstream_credential: String,

        /// A glob over the refs a push may change; repeat for more. Any ref if left out.
        #[arg(long = "push-ref")]
        push_refs: Vec<String>,

        /// Lets a push delete refs.
        #[arg(long)]
        allow_delete: bool,

        /// Has someone asked before a request the rule allows goes ahead.
        #[arg(long)]
        confirm: bool,
    },

    /// Takes an access rule out of a layer of the settings, by the `id` that `control state`
    /// shows for it.
    RemoveRule {
        /// The layer: `runtime`, or `config`, which writes the configuration file.
        layer: String,

        /// The rule's `id`.
        id: String,
    },

    /// Adds a rewrite to a layer, ahead of its other rewrites: to the runtime layer, or with
    /// `--layer config` to the configuration file.
    AddRewrite {
        /// The layer.
        #[arg(long, default_value = gr_control_http_types::RUNTIME_LAYER)]
        layer: String,

        /// The request path: `/name`, `/prefix/*`, or `/*`.
        path: String,

        /// A repository URL, or for a wildcard path a URL whose path is `*` or ends in `/*`.
        url: String,
    },

    /// Takes a rewrite out of a layer of the settings, by the `id` that `control state` shows
    /// for it.
    RemoveRewrite {
        /// The layer: `runtime`, or `config`, which writes the configuration file.
        layer: String,

        /// The rewrite's `id`.
        id: String,
    },

    /// Sets what a layer knows about an upstream host, in place of what it knew: the runtime
    /// layer, whose entry also takes the place of the configuration file's, or with
    /// `--layer config` the configuration file.
    SetHost {
        /// The layer.
        #[arg(long, default_value = gr_control_http_types::RUNTIME_LAYER)]
        layer: String,

        /// The host's name or address, as repository URLs spell it, with a port if the entry
        /// is for one port.
        name: String,

        /// Whether repository paths match regardless of case there.
        #[arg(long)]
        case: Option<HostCase>,

        /// Whether `host:path` and `host:/path` are the same repository there.
        #[arg(long)]
        leading_slash: Option<PathPart>,

        /// Whether `x` and `x.git` are the same repository there.
        #[arg(long)]
        git_suffix: Option<PathPart>,

        /// An SSH host key of the host, in OpenSSH form; repeat for more.
        #[arg(long = "key")]
        keys: Vec<String>,
    },

    /// Sets a layer's list of upstream credentials of a name, in place of the list it had:
    /// the runtime layer's, which also takes the place of the configuration file's, or with
    /// `--layer config` the configuration file's.
    SetCredentials {
        /// The layer.
        #[arg(long, default_value = gr_control_http_types::RUNTIME_LAYER)]
        layer: String,

        /// The list's name, which access rules name it by.
        name: String,

        /// The credentials as JSON, as the state shows them: `[{"agent": "*"}]`, or
        /// `[{"key_file": "deploy_key", "passphrase_env": "DEPLOY_PASSPHRASE"}]`.
        credentials: String,
    },

    /// Empties the runtime layer of the settings.
    Clear,

    /// Puts the settings back to what the configuration file says: empties the runtime layer
    /// and reads the file anew.
    Reset,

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

/// What an access rule allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum RuleAllows {
    /// Fetching only.
    Ro,

    /// Fetching and pushing.
    Rw,
}

/// Whether the case of repository paths matters at a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum HostCase {
    /// It matters.
    Sensitive,

    /// It doesn't.
    Insensitive,
}

/// Whether a part of a repository's path tells repositories apart at a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum PathPart {
    /// It does.
    Significant,

    /// It doesn't.
    Ignored,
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

    /// `validate` found the configuration, or a file it names, invalid.
    #[error(transparent)]
    Validate(#[from] gr_bringup::LoadError),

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
    Service(#[from] gr_service_bringup::Error),

    /// `control` failed.
    #[error(transparent)]
    Control(#[from] ControlCommandError),

    /// `identities add` failed.
    #[error(transparent)]
    IdentitiesAdd(#[from] IdentitiesAddCommandError),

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
    Config(#[from] gr_config_loader::LoadError),

    /// The host key couldn't be loaded or generated.
    #[error(transparent)]
    HostKey(#[from] gr_ssh_server_bringup::host_keys::LoadOrCreateError),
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
    Config(#[from] gr_config_loader::LoadError),

    /// The async runtime didn't start.
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),

    /// The agent's keys couldn't be listed.
    #[error(transparent)]
    Agent(#[from] gr_ssh_client::agent::KeysError),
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

    /// The key couldn't be added to the configuration file.
    #[error(transparent)]
    File(#[from] gr_config_loader::edit::AddToFileError),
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
    let (loaded, warnings) = gr_bringup::load(&config_path)?;
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    let listen = listen.unwrap_or(loaded.config.listen);
    // What started the reflector may have handed it the sockets to serve on. They are taken
    // while the process has one thread, before the runtime starts its own.
    let sockets = gr_socket_activation::take()?;
    let runtime = tokio::runtime::Runtime::new().map_err(ServeCommandError::Runtime)?;
    runtime.block_on(gr_bringup::run(
        config_path,
        loaded,
        listen,
        env!("CARGO_PKG_VERSION"),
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
    Config(#[from] gr_config_loader::LoadError),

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

    /// The credentials given aren't the JSON a list of them is.
    #[error("the credentials aren't a JSON list of credentials: {0}")]
    Credentials(serde_json::Error),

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

    let config = gr_config_loader::load(config_path)?;
    let socket = gr_config_loader::control_socket(&config)?.ok_or(ControlCommandError::NoSocket)?;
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
    // A change to the settings prints the revision of the state that has it.
    let applied = |revision: gr_control_state::Revision| {
        let mut out = std::io::stdout().lock();
        // The answer is plain data, which always makes JSON.
        let line =
            serde_json::to_string(&gr_control_http_types::Applied { revision }).unwrap_or_default();
        writeln!(out, "{line}").map_err(ControlCommandError::Output)
    };
    runtime.block_on(async {
        match command {
            ControlCommand::State => {
                let snapshot = client.state().await?;
                print(&gr_control_state::Message::Snapshot(snapshot))?;
            }
            ControlCommand::Metrics { json: true } => {
                let stats = client.stats().await?;
                // The samples are plain data, which always makes JSON.
                let line = serde_json::to_string(&stats).unwrap_or_default();
                writeln!(std::io::stdout().lock(), "{line}")
                    .map_err(ControlCommandError::Output)?;
            }
            ControlCommand::Metrics { json: false } => {
                let page = client.metrics().await?;
                std::io::stdout()
                    .lock()
                    .write_all(page.as_bytes())
                    .map_err(ControlCommandError::Output)?;
            }
            ControlCommand::ForgetKey { id } => client.forget_unknown_key(id).await?,
            ControlCommand::AddKey {
                layer,
                identity,
                key,
            } => applied(client.add_identity_key(&layer, &identity, &key).await?)?,
            ControlCommand::RemoveIdentity { layer, identity } => {
                applied(client.remove_identity(&layer, &identity).await?)?;
            }
            ControlCommand::RemoveRule { layer, id } => {
                applied(client.remove_repository_rule(&layer, &id).await?)?;
            }
            ControlCommand::AddRule {
                layer,
                identities,
                url,
                allow,
                upstream_credential,
                push_refs,
                allow_delete,
                confirm,
            } => {
                let rule = gr_control_state::RepositoryRule {
                    identities,
                    url,
                    allow: match allow {
                        RuleAllows::Ro => gr_control_state::Permission::Ro,
                        RuleAllows::Rw => gr_control_state::Permission::Rw,
                    },
                    upstream_credential,
                    push_refs: (!push_refs.is_empty()).then_some(push_refs),
                    allow_delete: allow_delete.then_some(true),
                    confirm: confirm.then_some(true),
                };
                applied(client.add_repository_rule(&layer, &rule).await?)?;
            }
            ControlCommand::AddRewrite { layer, path, url } => {
                applied(client.add_rewrite(&layer, &path, &url).await?)?;
            }
            ControlCommand::RemoveRewrite { layer, id } => {
                applied(client.remove_rewrite(&layer, &id).await?)?;
            }
            ControlCommand::SetHost {
                layer,
                name,
                case,
                leading_slash,
                git_suffix,
                keys,
            } => {
                let part = |part| match part {
                    PathPart::Significant => gr_control_state::Significance::Significant,
                    PathPart::Ignored => gr_control_state::Significance::Ignored,
                };
                let host = gr_control_state::Host {
                    case: case.map(|case| match case {
                        HostCase::Sensitive => gr_control_state::Case::Sensitive,
                        HostCase::Insensitive => gr_control_state::Case::Insensitive,
                    }),
                    leading_slash: leading_slash.map(part),
                    git_suffix: git_suffix.map(part),
                    keys,
                };
                applied(client.set_host(&layer, &name, &host).await?)?;
            }
            ControlCommand::SetCredentials {
                layer,
                name,
                credentials,
            } => {
                let credentials: Vec<gr_control_state::Credential> =
                    serde_json::from_str(&credentials).map_err(ControlCommandError::Credentials)?;
                applied(
                    client
                        .set_upstream_credentials(&layer, &name, &credentials)
                        .await?,
                )?;
            }
            ControlCommand::Clear => applied(
                client
                    .clear_layer(gr_control_http_types::RUNTIME_LAYER)
                    .await?,
            )?,
            ControlCommand::Reset => applied(client.reset_settings().await?)?,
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
    let config = gr_config_loader::load(config_path)?;
    let keys = gr_ssh_server_bringup::host_keys::load_or_create(&config.host_keys)?;
    for (path, key) in config.host_keys.iter().zip(keys.iter()) {
        println!(
            "host key: {} ({})",
            path.display(),
            key.public_key().fingerprint(ssh_key::HashAlg::Sha256)
        );
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `validate` command: loads the configuration and the files it names as `serve` would,
/// and prints what it holds and its warnings.
fn validate(
    config_path: &std::path::Path,
) -> Result<std::process::ExitCode, gr_bringup::LoadError> {
    let (gr_bringup::Loaded { config, .. }, warnings) = gr_bringup::load(config_path)?;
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
    let decision = (|| match operation {
        Operation::Read => {
            let (repo, grant) = policy.decide_read(identity, path)?;
            Ok::<_, DenialError>((repo, grant.index, grant.rule))
        }
        Operation::Write => {
            let (repo, grant) = policy.decide_write(identity, path)?;
            if let Some(refname) = refname {
                grant
                    .push
                    .check(refname, gr_policy::access::RefChange::Set)?;
            }
            Ok((repo, grant.index, grant.rule))
        }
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
    for key in gr_ssh_server_bringup::host_keys::load_or_create(&config.host_keys)? {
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
    let rules = gr_client_git_config::instead_of_rules(&config.policy, &base, https);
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
    // The reflector's own grace period, and some time to spare.
    let stop_timeout = SHUTDOWN_GRACE + std::time::Duration::from_secs(15);
    gr_service_bringup::run(config_path, action, stop_timeout, &mut |line| {
        println!("{line}");
    })?;
    Ok(std::process::ExitCode::SUCCESS)
}

/// The `identities add` command: reads a public key, and adds it to an identity in the
/// configuration file.
fn identities_add(
    config_path: &std::path::Path,
    identity: &gr_policy::IdentityName,
    key_source: &KeySource,
) -> Result<std::process::ExitCode, IdentitiesAddCommandError> {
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
    match gr_config_loader::edit::add_identity_key_to_file(config_path, identity, &key)? {
        gr_config_loader::edit::KeyAddition::AlreadyThere => {
            println!("{identity} has key {fingerprint} already");
        }
        gr_config_loader::edit::KeyAddition::Added => println!(
            "added key {fingerprint} to identity {identity} in {}",
            config_path.display()
        ),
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
