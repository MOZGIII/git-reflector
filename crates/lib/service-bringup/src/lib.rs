//! Bringup for the reflector as a service of the user's own: installing it, removing it, and
//! showing its status, through systemd on Linux, launchd on macOS, and Task Scheduler on
//! Windows.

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
    /// Where the service goes on this machine couldn't be worked out.
    #[error(transparent)]
    Host(#[from] CurrentHostError),

    /// The service manager can't hand the reflector its sockets.
    #[error("socket activation isn't supported with this platform's service manager")]
    SocketActivationUnsupported,

    /// What the service is to run couldn't be worked out.
    #[error(transparent)]
    Definition(#[from] DefinitionError),

    /// The service file couldn't be written or removed.
    #[error(transparent)]
    File(#[from] FileError),

    /// The file the service logs to is none a service file can name.
    #[error(transparent)]
    LogPath(#[from] gr_service_definition::PathError),

    /// A service manager command couldn't run or failed.
    #[error(transparent)]
    Command(#[from] RunCommandError),
}

/// Why where the service goes on this machine couldn't be worked out.
#[derive(Debug, thiserror::Error)]
pub enum CurrentHostError {
    /// The platform has no service manager the reflector supports.
    #[error("running as a service isn't supported on this platform")]
    Unsupported,

    /// The home or configuration directory the service goes in is unknown.
    #[error("no home directory to put the service in")]
    NoServiceDir,

    /// The current user's security identifier couldn't be found.
    #[cfg(windows)]
    #[error("finding the current user: {0}")]
    UserSid(std::io::Error),

    /// The current user's ID couldn't be found.
    #[error(transparent)]
    UserId(#[from] UserIdError),
}

/// Why what the service is to run couldn't be worked out.
#[derive(Debug, thiserror::Error)]
pub enum DefinitionError {
    /// The configuration couldn't be loaded.
    #[error(transparent)]
    Config(#[from] gr_config_bringup::LoadError),

    /// The control API's socket has no place.
    #[error(transparent)]
    ControlSocket(#[from] gr_config_loader::NoDefaultControlSocketError),

    /// The running binary's path couldn't be found.
    #[error("finding the git-reflector binary: {0}")]
    CurrentExe(std::io::Error),

    /// The configuration file has no absolute path.
    #[error(transparent)]
    File(#[from] FileError),

    /// A path the service names is none a service file can hold.
    #[error(transparent)]
    Path(#[from] gr_service_definition::PathError),
}

/// A file the service involves couldn't be found, written or removed.
#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", path.display())]
pub struct FileError {
    /// The file or directory the failure is about.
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
        /// The program and its arguments, joined by spaces for showing.
        command: String,

        /// What failed.
        error: std::io::Error,
    },

    /// The command ran and failed.
    #[error("`{command}` failed: {status}")]
    Failed {
        /// The program and its arguments, joined by spaces for showing.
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

    /// The Windows Task Scheduler, with the user the task is for and the directory of the
    /// task's files.
    TaskScheduler {
        /// The user, as a security identifier in its string form.
        user: String,

        /// The directory the task's definition and its log go in.
        dir: std::path::PathBuf,
    },
}

impl Host {
    /// This machine, for the current user.
    fn current() -> Result<Self, CurrentHostError> {
        let manager =
            gr_service_definition::Manager::current().ok_or(CurrentHostError::Unsupported)?;
        Ok(match manager {
            gr_service_definition::Manager::Systemd => Self::Systemd {
                units_dir: dirs::config_dir()
                    .ok_or(CurrentHostError::NoServiceDir)?
                    .join("systemd/user"),
            },
            gr_service_definition::Manager::Launchd => Self::Launchd {
                home: dirs::home_dir().ok_or(CurrentHostError::NoServiceDir)?,
                user_id: user_id()?,
            },
            gr_service_definition::Manager::TaskScheduler => Self::TaskScheduler {
                user: current_user_sid()?,
                dir: dirs::data_local_dir()
                    .ok_or(CurrentHostError::NoServiceDir)?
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
                    write_service_file(units_dir, &unit, service.systemd_unit())?;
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
                    let control_dir = control_socket
                        .and_then(|socket| socket.as_host_path())
                        .and_then(|socket| socket.parent());
                    if let Some(dir) = control_dir {
                        create_private_dir(dir).map_err(|error| FileError {
                            path: dir.to_owned(),
                            error,
                        })?;
                    }
                    let log =
                        home.join(format!("Library/Logs/{}.log", gr_service_definition::NAME));
                    // An agent loaded already has to go before the new one can come in.
                    let _ = run_command(say, execute, "launchctl", &["bootout", &target]);
                    let log_path = gr_service_definition::Path::of_this_host(&log)?;
                    write_service_file(&dir, &plist, service.launchd_plist(&log_path))?;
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
                    // The agent that is installed says where launchd made the control API's
                    // socket, which launchd leaves behind when the agent goes.
                    let control_socket = std::fs::read_to_string(&plist)
                        .ok()
                        .and_then(|plist| gr_service_definition::launchd_control_socket(&plist));
                    let _ = run_command(say, execute, "launchctl", &["bootout", &target]);
                    remove_service_file(&plist)?;
                    say(format!("removed {}", plist.display()));
                    if let Some(socket) = &control_socket
                        && let Some(path) = socket.as_host_path()
                        && remove_left_socket(path)
                    {
                        say(format!("removed {socket}"));
                    }
                }
                Action::Status => {
                    let _ = run_command(say, execute, "launchctl", &["print", &target]);
                }
            }
        }
        Host::TaskScheduler { user, dir } => {
            let name = gr_service_definition::NAME;
            let task = dir.join(format!("{name}.task.xml"));
            let task_arg = task.display().to_string();
            match action {
                Action::Install { .. } => {
                    let service = definition(false)?;
                    if service.sockets.is_some() {
                        return Err(Error::SocketActivationUnsupported);
                    }
                    let log = dir.join(format!("{name}.log"));
                    let log_path = gr_service_definition::Path::of_this_host(&log)?;
                    let xml = service.task_scheduler_xml(user, &log_path);
                    write_service_file(dir, &task, utf16_with_mark(&xml))?;
                    // A reflector that runs is ended before its task is replaced; one that
                    // doesn't, or a task that isn't there yet, is fine all the same.
                    let _ = run_command(say, execute, "schtasks", &["/End", "/TN", name]);
                    let create = ["/Create", "/TN", name, "/XML", &task_arg, "/F"];
                    run_command(say, execute, "schtasks", &create)?;
                    run_command(say, execute, "schtasks", &["/Run", "/TN", name])?;
                    say(format!(
                        "installed the task {name}, from {}",
                        task.display()
                    ));
                    say(format!("logs: {}", log.display()));
                    say("the task starts when you log on, and ends when you log off".to_owned());
                }
                Action::Uninstall => {
                    // A task that isn't running, or isn't there, is fine to remove.
                    let _ = run_command(say, execute, "schtasks", &["/End", "/TN", name]);
                    let _ = run_command(say, execute, "schtasks", &["/Delete", "/TN", name, "/F"]);
                    remove_service_file(&task)?;
                    say(format!("removed the task {name}"));
                }
                Action::Status => {
                    // A task that isn't there is still an answer.
                    let query = ["/Query", "/TN", name, "/V", "/FO", "LIST"];
                    let _ = run_command(say, execute, "schtasks", &query);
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
    let service_path = gr_service_definition::Path::of_this_host;
    // Whole paths, with symlinks followed, in the form programs take: on Windows not the
    // `\\?\` form, which takes no `/` and so breaks the paths a configuration names.
    let exe = std::env::current_exe()
        .and_then(dunce::canonicalize)
        .map_err(DefinitionError::CurrentExe)?;
    let config_path = dunce::canonicalize(config_path).map_err(|error| FileError {
        path: config_path.to_owned(),
        error,
    })?;
    // Loaded by its whole path, so that the paths it names relative to itself come out whole
    // too, as a service file has to have them.
    let checked = gr_config_bringup::load(&config_path)?;
    let config = &checked.loaded.config;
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
            control: gr_config_loader::control_socket(&checked.loaded)?
                .as_deref()
                .map(service_path)
                .transpose()?,
        })
    } else {
        None
    };
    Ok(gr_service_definition::Definition {
        exe: service_path(&exe)?,
        config: service_path(&config_path)?,
        agent_socket: agent_socket.as_deref().map(service_path).transpose()?,
        stop_timeout,
        sockets,
    })
}

/// The security identifier of the user this process runs as, in its string form.
#[cfg(windows)]
fn current_user_sid() -> Result<String, CurrentHostError> {
    let user = gr_windows_sid::current_user().map_err(CurrentHostError::UserSid)?;
    Ok(user.as_str().to_owned())
}

/// No security identifier: there are none on this platform, nor a Task Scheduler to want one.
#[cfg(not(windows))]
fn current_user_sid() -> Result<String, CurrentHostError> {
    Err(CurrentHostError::Unsupported)
}

/// `text` as Task Scheduler writes its own files: in UTF-16, low byte first, after the mark
/// that says so.
fn utf16_with_mark(text: &str) -> Vec<u8> {
    let units = std::iter::once(0xFEFF).chain(text.encode_utf16());
    units.flat_map(u16::to_le_bytes).collect()
}

/// Writes `content` to the service file at `path`, in `dir`.
fn write_service_file(
    dir: &std::path::Path,
    path: &std::path::Path,
    content: impl AsRef<[u8]>,
) -> Result<(), FileError> {
    std::fs::create_dir_all(dir).map_err(|error| FileError {
        path: dir.to_owned(),
        error,
    })?;
    std::fs::write(path, content).map_err(|error| FileError {
        path: path.to_owned(),
        error,
    })
}

/// Makes the directory `dir` and those above it that are missing, for their user alone where
/// the platform has such modes. A directory that is there stays as it is.
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Removes the socket at `path` that a service manager left, if what is there is a socket.
/// Returns whether it removed one.
fn remove_left_socket(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    let is_socket = std::fs::symlink_metadata(path)
        .is_ok_and(|found| std::os::unix::fs::FileTypeExt::is_socket(&found.file_type()));
    // Only a service manager that makes Unix sockets leaves one.
    #[cfg(not(unix))]
    let is_socket = false;
    is_socket && std::fs::remove_file(path).is_ok()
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
