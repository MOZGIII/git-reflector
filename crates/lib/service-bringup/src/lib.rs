//! Bringup for the reflector as a service: installing it, removing it, and showing its status.
//! On Linux and macOS it is a service of the user's own, through systemd and launchd; on
//! Windows it is a service of the system, through the service control manager's `sc`.

#[cfg(test)]
mod tests;

/// What to do with the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Installs the service and starts it, or updates and restarts one that is there.
    Install {
        /// Whether the service manager listens on the reflector's sockets and hands them to
        /// it: socket activation. They then stay open while the reflector restarts.
        socket_activation: bool,
    },

    /// Stops the service and removes it.
    Uninstall,

    /// Shows the service manager's view of the service.
    Status,
}

/// Why the service couldn't be installed, removed or shown.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The platform has no service manager the reflector supports.
    #[error("running as a service isn't supported on this platform")]
    Unsupported,

    /// The service manager can't hand the reflector its sockets.
    #[error("socket activation isn't supported with this platform's service manager")]
    SocketActivationUnsupported,

    /// The home or configuration directory the service goes in is unknown.
    #[error("no home directory to put the service in")]
    NoServiceDir,

    /// What the service is to run couldn't be worked out.
    #[error(transparent)]
    Definition(#[from] DefinitionError),

    /// The service file couldn't be written or removed.
    #[error(transparent)]
    File(#[from] FileError),

    /// A service manager command couldn't run or failed.
    #[error(transparent)]
    Command(#[from] RunCommandError),

    /// The current user's ID couldn't be found.
    #[error(transparent)]
    UserId(#[from] UserIdError),
}

/// Why what the service is to run couldn't be worked out.
#[derive(Debug, thiserror::Error)]
pub enum DefinitionError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_loader::LoadError),

    /// The control API's socket has no place.
    #[error(transparent)]
    ControlSocket(#[from] gr_config_loader::NoDefaultControlSocketError),

    /// The running binary's path couldn't be found.
    #[error("finding the git-reflector binary: {0}")]
    CurrentExe(std::io::Error),

    /// The configuration file has no absolute path.
    #[error(transparent)]
    File(#[from] FileError),

    /// A path the service names has a control character, which no service file can hold.
    #[error("{0:?} has a control character, which a service file can't hold")]
    ControlCharacter(std::path::PathBuf),
}

/// A file the service involves couldn't be found, written or removed.
#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", path.display())]
pub struct FileError {
    /// The file.
    pub path: std::path::PathBuf,

    /// What failed.
    pub error: std::io::Error,
}

/// An external command couldn't run or failed.
#[derive(Debug, thiserror::Error)]
pub enum RunCommandError {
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
pub enum UserIdError {
    /// `id -u` couldn't run or failed.
    #[error(transparent)]
    Command(#[from] RunCommandError),

    /// `id -u` printed something other than a number.
    #[error("`id -u` printed {0:?}, not a user ID")]
    Output(String),
}

/// Where the service goes on this machine, and with which service manager.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    /// systemd, with the directory of the user's units.
    Systemd {
        /// The directory the user's units are in.
        units_dir: std::path::PathBuf,
    },

    /// launchd, with the user's home directory and ID.
    Launchd {
        /// The user's home directory.
        home: std::path::PathBuf,

        /// The user's numeric ID, which names their launchd domain.
        user_id: u32,
    },

    /// The Windows service control manager, with the directory the service logs in.
    Windows {
        /// The directory of the service's log file.
        logs_dir: std::path::PathBuf,
    },
}

impl Host {
    /// This machine, for the current user.
    fn current() -> Result<Self, Error> {
        let manager = gr_service_definition::ServiceManager::current().ok_or(Error::Unsupported)?;
        Ok(match manager {
            gr_service_definition::ServiceManager::Systemd => Self::Systemd {
                units_dir: dirs::config_dir()
                    .ok_or(Error::NoServiceDir)?
                    .join("systemd/user"),
            },
            gr_service_definition::ServiceManager::Launchd => Self::Launchd {
                home: dirs::home_dir().ok_or(Error::NoServiceDir)?,
                user_id: user_id()?,
            },
            gr_service_definition::ServiceManager::Windows => Self::Windows {
                logs_dir: dirs::data_local_dir()
                    .ok_or(Error::NoServiceDir)?
                    .join(gr_service_definition::NAME),
            },
        })
    }
}

/// Runs a service manager command, given as a program and its arguments.
type ExecuteFn<'a> = &'a mut dyn FnMut(&str, &[&str]) -> Result<(), RunCommandError>;

/// Does `action` for the reflector as a service of the current user, which runs this binary
/// with the configuration at `config_path` and gets `stop_timeout` to stop. What a user is to
/// see, the commands run and where things went, goes to `say` a line at a time.
pub fn run(
    config_path: &std::path::Path,
    action: Action,
    stop_timeout: gr_nonzero_duration::NonZeroDuration,
    say: &mut dyn FnMut(String),
) -> Result<(), Error> {
    let host = Host::current()?;
    let socket_activation = matches!(
        action,
        Action::Install {
            socket_activation: true
        }
    );
    apply(
        &host,
        action,
        &|pass_agent| definition(config_path, pass_agent, stop_timeout, socket_activation),
        say,
        &mut execute,
    )
}

/// Does `action` on `host`. `definition` gives what the service runs, and is told whether the
/// current SSH agent socket is to go along; `execute` runs the service manager's commands.
fn apply(
    host: &Host,
    action: Action,
    definition: &dyn Fn(bool) -> Result<gr_service_definition::Definition, DefinitionError>,
    say: &mut dyn FnMut(String),
    execute: ExecuteFn<'_>,
) -> Result<(), Error> {
    match host {
        Host::Systemd { units_dir } => {
            let unit_name = format!("{}.service", gr_service_definition::NAME);
            let unit = units_dir.join(&unit_name);
            // The socket units an earlier install left.
            let installed_sockets: Vec<String> = gr_service_definition::systemd_socket_unit_names()
                .into_iter()
                .filter(|name| units_dir.join(name).exists())
                .collect();
            match action {
                Action::Install { .. } => {
                    let service = definition(true)?;
                    let socket_units = service.systemd_socket_units();
                    // systemd starts no socket while its service runs, and the sockets of an
                    // earlier install may not be the ones of this one.
                    if !socket_units.is_empty() || !installed_sockets.is_empty() {
                        let _ =
                            run_command(say, execute, "systemctl", &["--user", "stop", &unit_name]);
                    }
                    remove_socket_units(units_dir, &installed_sockets, say, execute)?;
                    write_service_file(units_dir, &unit, &service.systemd_unit())?;
                    for socket_unit in &socket_units {
                        let path = units_dir.join(&socket_unit.name);
                        write_service_file(units_dir, &path, &socket_unit.text)?;
                    }
                    run_command(say, execute, "systemctl", &["--user", "daemon-reload"])?;
                    for socket_unit in &socket_units {
                        run_command(
                            say,
                            execute,
                            "systemctl",
                            &["--user", "enable", "--now", &socket_unit.name],
                        )?;
                    }
                    run_command(say, execute, "systemctl", &["--user", "enable", &unit_name])?;
                    run_command(
                        say,
                        execute,
                        "systemctl",
                        &["--user", "restart", &unit_name],
                    )?;
                    say(format!("installed {}", unit.display()));
                    for socket_unit in &socket_units {
                        say(format!(
                            "installed {}",
                            units_dir.join(&socket_unit.name).display()
                        ));
                    }
                    say(format!("logs: journalctl --user -u {unit_name}"));
                    say(
                        "user services stop when you log out, unless lingering is on: loginctl \
                         enable-linger"
                            .to_owned(),
                    );
                }
                Action::Uninstall => {
                    // A unit that isn't running or enabled is fine to remove all the same.
                    let _ = run_command(
                        say,
                        execute,
                        "systemctl",
                        &["--user", "disable", "--now", &unit_name],
                    );
                    remove_socket_units(units_dir, &installed_sockets, say, execute)?;
                    remove_service_file(&unit)?;
                    run_command(say, execute, "systemctl", &["--user", "daemon-reload"])?;
                    say(format!("removed {}", unit.display()));
                }
                Action::Status => {
                    // `status` exits non-zero for a stopped unit, which is still an answer.
                    let _ =
                        run_command(say, execute, "systemctl", &["--user", "status", &unit_name]);
                }
            }
        }
        Host::Launchd { home, user_id } => {
            let dir = home.join("Library/LaunchAgents");
            let plist = dir.join(format!("{}.plist", gr_service_definition::NAME));
            let domain = format!("gui/{user_id}");
            let target = format!("{domain}/{}", gr_service_definition::NAME);
            match action {
                Action::Install { .. } => {
                    let service = definition(false)?;
                    // launchd makes the control API's socket, and not the directory it is in.
                    let control_socket = service.sockets.as_ref();
                    let control_socket =
                        control_socket.and_then(|sockets| sockets.control.as_ref());
                    if let Some(dir) = control_socket.and_then(|socket| socket.parent()) {
                        std::fs::create_dir_all(dir).map_err(|error| FileError {
                            path: dir.to_owned(),
                            error,
                        })?;
                    }
                    let log =
                        home.join(format!("Library/Logs/{}.log", gr_service_definition::NAME));
                    // An agent loaded already has to go before the new one can come in.
                    let _ = run_command(say, execute, "launchctl", &["bootout", &target]);
                    write_service_file(&dir, &plist, &service.launchd_plist(&log))?;
                    run_command(
                        say,
                        execute,
                        "launchctl",
                        &["bootstrap", &domain, &plist.display().to_string()],
                    )?;
                    say(format!("installed {}", plist.display()));
                    say(format!("logs: {}", log.display()));
                }
                Action::Uninstall => {
                    let _ = run_command(say, execute, "launchctl", &["bootout", &target]);
                    remove_service_file(&plist)?;
                    say(format!("removed {}", plist.display()));
                }
                Action::Status => {
                    let _ = run_command(say, execute, "launchctl", &["print", &target]);
                }
            }
        }
        Host::Windows { logs_dir } => {
            let name = gr_service_definition::NAME;
            match action {
                Action::Install { .. } => {
                    let service = definition(false)?;
                    if service.sockets.is_some() {
                        return Err(Error::SocketActivationUnsupported);
                    }
                    let log = logs_dir.join(format!("{name}.log"));
                    std::fs::create_dir_all(logs_dir).map_err(|error| FileError {
                        path: logs_dir.clone(),
                        error,
                    })?;
                    let command_line = service.windows_command_line(&log);
                    // `sc` takes each setting as a name that ends in `=` and then its value.
                    let settings = ["binPath=", &command_line, "start=", "auto"];
                    // A service that is there is stopped and changed: one that was deleted
                    // while it ran would hold its name until it is gone.
                    if run_command(say, execute, "sc", &["query", name]).is_ok() {
                        // `net stop` waits for the stop, which `sc stop` doesn't; a service
                        // that isn't running is fine to change all the same.
                        let _ = run_command(say, execute, "net", &["stop", name]);
                        let mut args = vec!["config", name];
                        args.extend(settings);
                        run_command(say, execute, "sc", &args)?;
                    } else {
                        let mut args = vec!["create", name];
                        args.extend(settings);
                        run_command(say, execute, "sc", &args)?;
                    }
                    let description = "git-reflector: a git proxy for git over SSH";
                    run_command(say, execute, "sc", &["description", name, description])?;
                    // A reflector that ends badly is started again, whether it went without
                    // a word or said it stopped with an error.
                    let restarts = "restart/5000/restart/5000/restart/60000";
                    let failure = ["failure", name, "reset=", "86400", "actions=", restarts];
                    run_command(say, execute, "sc", &failure)?;
                    run_command(say, execute, "sc", &["failureflag", name, "1"])?;
                    run_command(say, execute, "sc", &["start", name])?;
                    say(format!("installed the service {name}"));
                    say(format!("logs: {}", log.display()));
                    say(
                        "the service runs as the system: key files work, and keys in your SSH \
                         agent and `git-reflector control` from your account don't reach it. To \
                         run it as yourself, set its log-on account in services.msc."
                            .to_owned(),
                    );
                }
                Action::Uninstall => {
                    // A service that isn't running, or isn't there, is fine to remove.
                    let _ = run_command(say, execute, "net", &["stop", name]);
                    let _ = run_command(say, execute, "sc", &["delete", name]);
                    say(format!("removed the service {name}"));
                }
                Action::Status => {
                    // `query` exits non-zero for a service that isn't there, which is still
                    // an answer.
                    let _ = run_command(say, execute, "sc", &["query", name]);
                }
            }
        }
    }
    Ok(())
}

/// Stops and disables the socket units named `names` in `units_dir`, and removes their files.
fn remove_socket_units(
    units_dir: &std::path::Path,
    names: &[String],
    say: &mut dyn FnMut(String),
    execute: ExecuteFn<'_>,
) -> Result<(), FileError> {
    for name in names {
        // A socket that isn't listened on or enabled is fine to remove all the same.
        let _ = run_command(
            say,
            execute,
            "systemctl",
            &["--user", "disable", "--now", name],
        );
        remove_service_file(&units_dir.join(name))?;
    }
    Ok(())
}

/// What the service runs: this binary with `config_path`, both as absolute paths. With
/// `pass_agent`, the current SSH agent socket goes along, unless the configuration names an
/// agent of its own. With `socket_activation`, the service manager listens where the
/// configuration has the reflector listen.
fn definition(
    config_path: &std::path::Path,
    pass_agent: bool,
    stop_timeout: gr_nonzero_duration::NonZeroDuration,
    socket_activation: bool,
) -> Result<gr_service_definition::Definition, DefinitionError> {
    let config = gr_config_loader::load(config_path)?;
    // Whole paths, with symlinks followed, in the form programs take: on Windows not the
    // `\\?\` form, which takes no `/` and so breaks the paths a configuration names.
    let exe = std::env::current_exe()
        .and_then(dunce::canonicalize)
        .map_err(DefinitionError::CurrentExe)?;
    let config_path = dunce::canonicalize(config_path).map_err(|error| FileError {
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
    let sockets = if socket_activation {
        Some(gr_service_definition::HandedSockets {
            ssh: config.listen,
            metrics: config.metrics_listen,
            control: gr_config_loader::control_socket(&config)?,
        })
    } else {
        None
    };
    let control_socket = sockets
        .as_ref()
        .and_then(|sockets| sockets.control.as_ref());
    for path in [&exe, &config_path]
        .into_iter()
        .chain(agent_socket.as_ref())
        .chain(control_socket)
    {
        if path.to_string_lossy().chars().any(char::is_control) {
            return Err(DefinitionError::ControlCharacter(path.clone()));
        }
    }
    Ok(gr_service_definition::Definition {
        exe,
        config: config_path,
        agent_socket,
        stop_timeout,
        sockets,
    })
}

/// Writes `text` to the service file at `path`, in `dir`.
fn write_service_file(
    dir: &std::path::Path,
    path: &std::path::Path,
    text: &str,
) -> Result<(), FileError> {
    std::fs::create_dir_all(dir).map_err(|error| FileError {
        path: dir.to_owned(),
        error,
    })?;
    std::fs::write(path, text).map_err(|error| FileError {
        path: path.to_owned(),
        error,
    })
}

/// Removes the service file at `path`, if there is one.
fn remove_service_file(path: &std::path::Path) -> Result<(), FileError> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(FileError {
            path: path.to_owned(),
            error,
        }),
        _ => Ok(()),
    }
}

/// Shows the command `program` with `args` and runs it with `execute`.
fn run_command(
    say: &mut dyn FnMut(String),
    execute: ExecuteFn<'_>,
    program: &str,
    args: &[&str],
) -> Result<(), RunCommandError> {
    say(format!("$ {program} {}", args.join(" ")));
    execute(program, args)
}

/// Runs `program` with `args`, and fails if it does.
fn execute(program: &str, args: &[&str]) -> Result<(), RunCommandError> {
    let command = format!("{program} {}", args.join(" "));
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
