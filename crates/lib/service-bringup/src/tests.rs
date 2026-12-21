//! Tests of what each action writes, removes and runs, with the service manager stood in for.

/// An empty directory of its own for a test, removed when the test ends.
struct TempDir(std::path::PathBuf);

impl TempDir {
    /// Makes the directory, named after the test.
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("gr-service-bringup-{}-{name}", std::process::id()));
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

/// What a service runs, as the tests have it.
fn definition() -> gr_service_definition::Definition {
    gr_service_definition::Definition {
        exe: "/usr/local/bin/git-reflector".into(),
        config: "/etc/git-reflector/config.toml".into(),
        agent_socket: None,
        stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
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
    let mut commands = Vec::new();
    let mut said = Vec::new();
    let pass_agent = std::cell::RefCell::new(Vec::new());
    let result = super::apply(
        host,
        action,
        &|pass| {
            pass_agent.borrow_mut().push(pass);
            Ok(definition())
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
    let applied = apply(&host, super::Action::Install, &|_| false);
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
fn systemd_install_stops_at_a_failing_command() {
    let dir = TempDir::new("systemd-install-fails");
    let units_dir = dir.path().to_owned();
    let host = super::Host::Systemd { units_dir };
    let applied = apply(&host, super::Action::Install, &|command| {
        command.contains("enable")
    });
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
    let applied = apply(&host, super::Action::Install, &|command| {
        command.contains("bootout")
    });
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
        definition().launchd_plist(&log)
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
