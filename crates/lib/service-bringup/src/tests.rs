//! Tests of what each action writes, removes and runs, with the service manager stood in for.

/// An empty directory of its own for a test, removed when the test ends.
struct TempDir(std::path::PathBuf);

impl TempDir {
    /// Makes the directory, named after the test. The name is kept short: a test that makes a
    /// socket in it has about a hundred bytes for the socket's path, of which the temporary
    /// directory of macOS takes half.
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("gr-sb-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// The directory.
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The service path `path` spells on Unix.
fn unix(path: &str) -> gr_service_definition::ServicePath {
    gr_service_definition::ServicePath::new(path, gr_service_definition::PathStyle::Unix).unwrap()
}

/// What a service runs, as the tests have it.
fn definition() -> gr_service_definition::Definition {
    gr_service_definition::Definition {
        exe: unix("/usr/local/bin/git-reflector"),
        config: unix("/etc/git-reflector/config.toml"),
        agent_socket: None,
        stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
        sockets: None,
    }
}

/// What a service runs whose sockets the service manager listens on.
fn socket_activated_definition() -> gr_service_definition::Definition {
    gr_service_definition::Definition {
        sockets: Some(gr_service_definition::HandedSockets {
            ssh: "127.0.0.1:2222".parse().unwrap(),
            metrics: None,
            control: Some(unix("/run/user/1000/git-reflector/control.sock")),
        }),
        ..definition()
    }
}

/// What an action did: the commands it ran, the lines it said, and how it ended.
struct Applied {
    /// The commands run, each as one line.
    commands: Vec<String>,

    /// The lines said.
    said: Vec<String>,

    /// Whether the agent socket was to go along, for each time the definition was asked for.
    pass_agent: Vec<bool>,

    /// How the action ended.
    result: Result<(), super::Error>,
}

/// Does `action` on `host`, with a service manager whose commands fail when `fails` says so.
fn apply(host: &super::Host, action: super::Action, fails: &dyn Fn(&str) -> bool) -> Applied {
    apply_definition(host, action, &definition(), fails)
}

/// Does `action` on `host` for a service that runs `definition`, with a service manager whose
/// commands fail when `fails` says so.
fn apply_definition(
    host: &super::Host,
    action: super::Action,
    definition: &gr_service_definition::Definition,
    fails: &dyn Fn(&str) -> bool,
) -> Applied {
    let mut commands = Vec::new();
    let mut said = Vec::new();
    let pass_agent = std::cell::RefCell::new(Vec::new());
    let result = super::apply(
        host,
        action,
        &|pass| {
            pass_agent.borrow_mut().push(pass);
            Ok(definition.clone())
        },
        &mut |line| said.push(line),
        &mut |program, args| {
            let command = format!("{program} {}", args.join(" "));
            commands.push(command.clone());
            if fails(&command) {
                return Err(super::RunCommandError::NotRun {
                    command,
                    error: std::io::Error::other("stand-in failure"),
                });
            }
            Ok(())
        },
    );
    Applied {
        commands,
        said,
        pass_agent: pass_agent.into_inner(),
        result,
    }
}

#[test]
fn systemd_install_writes_the_unit_and_starts_it() {
    let dir = TempDir::new("systemd-install");
    let units_dir = dir.path().join("systemd/user");
    let host = super::Host::Systemd {
        units_dir: units_dir.clone(),
    };
    let applied = apply(
        &host,
        super::Action::Install {
            socket_activation: false,
        },
        &|_| false,
    );
    applied.result.unwrap();
    assert_eq!(applied.pass_agent, [true]);
    assert_eq!(
        applied.commands,
        [
            "systemctl --user daemon-reload",
            "systemctl --user enable git-reflector.service",
            "systemctl --user restart git-reflector.service",
        ]
    );
    let unit = units_dir.join("git-reflector.service");
    assert_eq!(
        std::fs::read_to_string(&unit).unwrap(),
        definition().systemd_unit()
    );
    // Each command is shown before it runs, and then where things went.
    assert_eq!(
        applied.said,
        [
            "$ systemctl --user daemon-reload".to_owned(),
            "$ systemctl --user enable git-reflector.service".to_owned(),
            "$ systemctl --user restart git-reflector.service".to_owned(),
            format!("installed {}", unit.display()),
            "logs: journalctl --user -u git-reflector.service".to_owned(),
            "user services stop when you log out, unless lingering is on: loginctl enable-linger"
                .to_owned(),
        ]
    );
}

#[test]
fn systemd_install_with_socket_activation_writes_the_sockets_and_goes_back() {
    let dir = TempDir::new("systemd-sockets");
    let units_dir = dir.path().join("systemd/user");
    let host = super::Host::Systemd {
        units_dir: units_dir.clone(),
    };
    let install = super::Action::Install {
        socket_activation: true,
    };
    let service = socket_activated_definition();
    let applied = apply_definition(&host, install, &service, &|command| {
        // The service isn't there to stop yet, which is fine.
        command.contains(" stop ")
    });
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        [
            "systemctl --user stop git-reflector.service",
            "systemctl --user daemon-reload",
            "systemctl --user enable --now git-reflector.socket",
            "systemctl --user enable --now git-reflector-control.socket",
            "systemctl --user enable git-reflector.service",
            "systemctl --user restart git-reflector.service",
        ]
    );
    let units = service.systemd_socket_units();
    assert_eq!(units.len(), 2);
    for unit in &units {
        let path = units_dir.join(&unit.name);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), unit.text);
        let line = format!("installed {}", path.display());
        assert!(applied.said.contains(&line), "{line} {:?}", applied.said);
    }
    assert_eq!(
        std::fs::read_to_string(units_dir.join("git-reflector.service")).unwrap(),
        service.systemd_unit()
    );

    // An install without socket activation takes the sockets of the earlier one away.
    let applied = apply(
        &host,
        super::Action::Install {
            socket_activation: false,
        },
        &|_| false,
    );
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        [
            "systemctl --user stop git-reflector.service",
            "systemctl --user disable --now git-reflector.socket",
            "systemctl --user disable --now git-reflector-control.socket",
            "systemctl --user daemon-reload",
            "systemctl --user enable git-reflector.service",
            "systemctl --user restart git-reflector.service",
        ]
    );
    for unit in &units {
        assert!(!units_dir.join(&unit.name).exists());
    }

    // An uninstall takes them away with the service.
    apply_definition(&host, install, &service, &|_| false)
        .result
        .unwrap();
    let applied = apply(&host, super::Action::Uninstall, &|_| false);
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        [
            "systemctl --user disable --now git-reflector.service",
            "systemctl --user disable --now git-reflector.socket",
            "systemctl --user disable --now git-reflector-control.socket",
            "systemctl --user daemon-reload",
        ]
    );
    assert_eq!(std::fs::read_dir(&units_dir).unwrap().count(), 0);
}

#[test]
fn launchd_install_with_socket_activation_has_launchd_listen() {
    let dir = TempDir::new("sockets");
    let home = dir.path().to_owned();
    let host = super::Host::Launchd {
        home: home.clone(),
        user_id: 501,
    };
    let install = super::Action::Install {
        socket_activation: true,
    };
    let mut service = socket_activated_definition();
    // launchd makes the socket, and the install the directory it goes in.
    let control_dir = home.join("run");
    let control = control_dir.join("control.sock");
    service.sockets.as_mut().unwrap().control =
        Some(gr_service_definition::ServicePath::of_this_host(&control).unwrap());
    let applied = apply_definition(&host, install, &service, &|command| {
        command.contains("bootout")
    });
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        [
            "launchctl bootout gui/501/git-reflector".to_owned(),
            format!(
                "launchctl bootstrap gui/501 {}",
                home.join("Library/LaunchAgents/git-reflector.plist")
                    .display()
            ),
        ]
    );
    let plist = std::fs::read_to_string(home.join("Library/LaunchAgents/git-reflector.plist"));
    let log = home.join("Library/Logs/git-reflector.log");
    let log = gr_service_definition::ServicePath::of_this_host(&log).unwrap();
    assert_eq!(plist.unwrap(), service.launchd_plist(&log));
    assert!(service.launchd_plist(&log).contains("<key>Sockets</key>"));
    assert!(control_dir.is_dir());
    // The directory is its user's alone, as the one the reflector makes for itself is.
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&control_dir).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o700);
    }

    // Uninstalling removes the socket launchd made there, which launchd leaves behind, and
    // nothing else that may be at the path.
    #[cfg(unix)]
    {
        let left = std::os::unix::net::UnixListener::bind(&control).unwrap();
        drop(left);
        let applied = apply(&host, super::Action::Uninstall, &|_| false);
        applied.result.unwrap();
        assert!(!control.exists());
        let line = format!("removed {}", control.display());
        assert!(applied.said.contains(&line), "{:?}", applied.said);

        applied_install_again(&host, &service);
        std::fs::write(&control, "not a socket").unwrap();
        let applied = apply(&host, super::Action::Uninstall, &|_| false);
        applied.result.unwrap();
        assert_eq!(std::fs::read_to_string(&control).unwrap(), "not a socket");
    }
}

/// Installs `service` on `host` again, with socket activation.
#[cfg(unix)]
fn applied_install_again(host: &super::Host, service: &gr_service_definition::Definition) {
    let install = super::Action::Install {
        socket_activation: true,
    };
    let applied = apply_definition(host, install, service, &|_| false);
    applied.result.unwrap();
}

#[test]
fn systemd_install_stops_at_a_failing_command() {
    let dir = TempDir::new("systemd-install-fails");
    let units_dir = dir.path().to_owned();
    let host = super::Host::Systemd { units_dir };
    let applied = apply(
        &host,
        super::Action::Install {
            socket_activation: false,
        },
        &|command| command.contains("enable"),
    );
    assert!(matches!(
        applied.result,
        Err(super::Error::Command(super::RunCommandError::NotRun { .. }))
    ));
    assert_eq!(
        applied.commands,
        [
            "systemctl --user daemon-reload",
            "systemctl --user enable git-reflector.service",
        ]
    );
}

#[test]
fn systemd_uninstall_removes_the_unit_even_if_it_was_not_running() {
    let dir = TempDir::new("systemd-uninstall");
    let units_dir = dir.path().to_owned();
    let unit = units_dir.join("git-reflector.service");
    std::fs::write(&unit, "").unwrap();
    let host = super::Host::Systemd { units_dir };
    let applied = apply(&host, super::Action::Uninstall, &|command| {
        command.contains("disable")
    });
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        [
            "systemctl --user disable --now git-reflector.service",
            "systemctl --user daemon-reload",
        ]
    );
    assert!(!unit.exists());
    assert_eq!(applied.pass_agent, [false; 0]);

    // With no unit there, removing it again is no error.
    let again = apply(&host, super::Action::Uninstall, &|_| false);
    again.result.unwrap();
}

#[test]
fn systemd_status_is_an_answer_even_for_a_stopped_unit() {
    let dir = TempDir::new("systemd-status");
    let host = super::Host::Systemd {
        units_dir: dir.path().to_owned(),
    };
    let applied = apply(&host, super::Action::Status, &|_| true);
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        ["systemctl --user status git-reflector.service"]
    );
}

#[test]
fn launchd_install_replaces_the_agent() {
    let dir = TempDir::new("launchd-install");
    let home = dir.path().to_owned();
    let host = super::Host::Launchd {
        home: home.clone(),
        user_id: 501,
    };
    // Nothing is loaded yet, so the bootout fails, which is fine.
    let applied = apply(
        &host,
        super::Action::Install {
            socket_activation: false,
        },
        &|command| command.contains("bootout"),
    );
    applied.result.unwrap();
    assert_eq!(applied.pass_agent, [false]);
    let plist = home.join("Library/LaunchAgents/git-reflector.plist");
    let log = home.join("Library/Logs/git-reflector.log");
    assert_eq!(
        applied.commands,
        [
            "launchctl bootout gui/501/git-reflector".to_owned(),
            format!("launchctl bootstrap gui/501 {}", plist.display()),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(&plist).unwrap(),
        definition()
            .launchd_plist(&gr_service_definition::ServicePath::of_this_host(&log).unwrap())
    );
    assert_eq!(
        applied.said.last(),
        Some(&format!("logs: {}", log.display()))
    );
}

#[test]
fn launchd_uninstall_and_status() {
    let dir = TempDir::new("launchd-uninstall");
    let home = dir.path().to_owned();
    let plist = home.join("Library/LaunchAgents/git-reflector.plist");
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::write(&plist, "").unwrap();
    let host = super::Host::Launchd { home, user_id: 501 };
    let applied = apply(&host, super::Action::Uninstall, &|_| false);
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        ["launchctl bootout gui/501/git-reflector"]
    );
    assert!(!plist.exists());

    let applied = apply(&host, super::Action::Status, &|_| true);
    applied.result.unwrap();
    assert_eq!(applied.commands, ["launchctl print gui/501/git-reflector"]);
}

/// A Windows machine, for a user, with the task's files in `dir`.
fn task_scheduler(dir: &std::path::Path) -> super::Host {
    super::Host::TaskScheduler {
        user: "S-1-5-21-1-2-3-1001".to_owned(),
        dir: dir.to_owned(),
    }
}

#[test]
fn task_scheduler_install_registers_the_task_and_runs_it() {
    let temp = TempDir::new("task-install");
    let dir = temp.path().join("git-reflector");
    let host = task_scheduler(&dir);
    let install = super::Action::Install {
        socket_activation: false,
    };
    let task = dir.join("git-reflector.task.xml");
    let log = dir.join("git-reflector.log");
    // Nothing runs yet, so there is nothing to end, which is fine.
    let applied = apply(&host, install, &|command| command.contains("/End"));
    applied.result.unwrap();
    // The agent is the user's own, which a task of the user reaches by itself.
    assert_eq!(applied.pass_agent, [false]);
    assert_eq!(
        applied.commands,
        [
            "schtasks /End /TN git-reflector".to_owned(),
            format!(
                "schtasks /Create /TN git-reflector /XML {} /F",
                task.display()
            ),
            "schtasks /Run /TN git-reflector".to_owned(),
        ]
    );
    // The definition is written as Task Scheduler writes its own: UTF-16 after its mark.
    let written = std::fs::read(&task).unwrap();
    assert_eq!(written[..2], [0xFF, 0xFE]);
    let (pairs, odd) = written[2..].as_chunks::<2>();
    assert!(odd.is_empty());
    let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    assert_eq!(
        String::from_utf16(&units).unwrap(),
        definition().task_scheduler_xml(
            "S-1-5-21-1-2-3-1001",
            &gr_service_definition::ServicePath::of_this_host(&log).unwrap()
        )
    );
    let line = format!("logs: {}", log.display());
    assert!(applied.said.contains(&line), "{:?}", applied.said);

    // A step that fails ends the install there.
    let applied = apply(&host, install, &|command| command.contains("/Create"));
    assert!(matches!(applied.result, Err(super::Error::Command(_))));
    assert_eq!(applied.commands.len(), 2);
}

#[test]
fn task_scheduler_uninstall_status_and_socket_activation() {
    let temp = TempDir::new("task-uninstall");
    let dir = temp.path().join("git-reflector");
    let host = task_scheduler(&dir);
    let install = super::Action::Install {
        socket_activation: false,
    };
    apply(&host, install, &|_| false).result.unwrap();
    let task = dir.join("git-reflector.task.xml");
    assert!(task.is_file());
    // A task that isn't running, or isn't there, is fine to remove.
    let applied = apply(&host, super::Action::Uninstall, &|_| true);
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        [
            "schtasks /End /TN git-reflector",
            "schtasks /Delete /TN git-reflector /F"
        ]
    );
    assert!(!task.exists());
    let applied = apply(&host, super::Action::Status, &|_| true);
    applied.result.unwrap();
    assert_eq!(
        applied.commands,
        ["schtasks /Query /TN git-reflector /V /FO LIST"]
    );
    // Task Scheduler hands a task no sockets.
    let install = super::Action::Install {
        socket_activation: true,
    };
    let applied = apply_definition(&host, install, &socket_activated_definition(), &|_| false);
    assert!(matches!(
        applied.result,
        Err(super::Error::SocketActivationUnsupported)
    ));
    assert_eq!(applied.commands, [""; 0]);
}
