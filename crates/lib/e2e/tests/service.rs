//! `git-reflector service install`, `status` and `uninstall` against a real systemd, as a user
//! with a user manager of their own, with and without socket activation.

/// The image of the machines these tests boot.
static IMAGE: gr_e2e::container::Image = gr_e2e::container::Image::new(
    "git-reflector-e2e-systemd",
    include_str!("../images/systemd.Dockerfile"),
);

/// The script that says whether the service's metrics answer on their socket.
const METRICS: &str = include_str!("service-metrics.sh");

/// How long the metrics have to answer, in seconds.
const METRICS_LIMIT: std::num::NonZeroU32 = std::num::NonZeroU32::new(2).expect("not 0");

/// The service's unit.
const UNIT: &str = "git-reflector.service";

/// The unit's file.
const UNIT_FILE: &str = "/home/tester/.config/systemd/user/git-reflector.service";

/// The user's configuration file, where one is made unless told otherwise.
const CONFIG: &str = "/home/tester/.git-reflector/config.toml";

/// The control API's socket in its default place, which under systemd is the user's runtime
/// directory.
const SOCKET: &str = "/run/user/1000/git-reflector/control.sock";

/// What the reflector logs of a connection to the control API from root, who isn't its user.
const TURNED_AWAY: &str = "turned away a control connection from user 0";

/// The socket units of a service with socket activation: for the SSH server, the metrics and
/// the control API.
const SOCKET_UNITS: [&str; 3] = [
    "git-reflector.socket",
    "git-reflector-metrics.socket",
    "git-reflector-control.socket",
];

/// A machine that has booted systemd, with the user's manager up and the starter
/// configuration written, the control API on in it.
struct Machine {
    /// Where systemd runs, as the machine's init, and every program of a test.
    container: gr_e2e::Container,
}

/// Boots a machine, if the tests are to run.
fn boot() -> Option<Machine> {
    // systemd needs its control groups writable: the container gets CAP_SYS_ADMIN and no
    // AppArmor profile, enough to remount its own control group tree, and isn't privileged
    // beyond that.
    let options = [
        "--cap-add",
        "SYS_ADMIN",
        "--security-opt",
        "apparmor=unconfined",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/run/lock",
        "-e",
        "container=docker",
    ];
    let init = [
        "bash",
        "-c",
        "mount -o remount,rw /sys/fs/cgroup; exec /sbin/init",
    ];
    let container = gr_e2e::Container::start(&IMAGE, &options, &init)?;
    let booted = || {
        let state = container
            .program("systemctl")
            .arg("is-system-running")
            .run();
        matches!(state.stdout.trim(), "running" | "degraded")
    };
    assert!(
        gr_e2e::wait_up_to(std::time::Duration::from_secs(120), booted),
        "systemd didn't boot in the container"
    );
    // Lingering starts the user's manager without a login, which is how a service outlives one.
    container
        .program("loginctl")
        .args(["enable-linger", "tester"])
        .ok("starting the user's manager");
    let machine = Machine { container };
    assert!(
        gr_e2e::wait_up_to(std::time::Duration::from_secs(60), || {
            machine.user_ctl(&["is-system-running"]).run().success
        }),
        "the user's systemd didn't come up"
    );
    // A machine whose test is killed before it takes it away turns itself off in an hour.
    machine
        .container
        .program("systemd-run")
        .args(["--on-active=3600", "systemctl", "poweroff"])
        .ok("setting the machine to turn itself off");
    machine.gr(&["init"]).ok("writing the starter config");
    machine.edit_config("s/^# control_socket = true$/control_socket = true/");
    Some(machine)
}

impl Machine {
    /// `program` with `args` as the user, in reach of their manager.
    fn as_tester(&self, program: &str, args: &[&str]) -> gr_e2e::process::Command {
        let env = ["HOME=/home/tester", "XDG_RUNTIME_DIR=/run/user/1000"];
        self.container
            .program("runuser")
            .args(["-u", "tester", "--", "env"])
            .args(env)
            .arg(program)
            .args(args)
    }

    /// The binary with `args`, as root, who looks for the control socket where the user's is:
    /// a user that reaches the socket, and isn't the one the reflector runs as.
    fn as_root_at_the_users_socket(&self, args: &[&str]) -> gr_e2e::process::Command {
        self.container
            .program(gr_e2e::container::BIN)
            .env("XDG_RUNTIME_DIR", "/run/user/1000")
            .args(["-c", CONFIG])
            .args(args)
    }

    /// The binary with `args`, as the user.
    fn gr(&self, args: &[&str]) -> gr_e2e::process::Command {
        self.as_tester(gr_e2e::container::BIN, args)
    }

    /// `systemctl --user` with `args`, as the user.
    fn user_ctl(&self, args: &[&str]) -> gr_e2e::process::Command {
        self.as_tester("systemctl", &[&["--user"], args].concat())
    }

    /// Changes the user's configuration file with the `sed` script `script`.
    fn edit_config(&self, script: &str) {
        self.as_tester("sed", &["-i", script, CONFIG])
            .ok("editing the config");
    }

    /// Whether `unit` is active.
    fn active(&self, unit: &str) -> bool {
        self.user_ctl(&["is-active", unit]).run().success
    }

    /// Whether the reflector answers on its port.
    fn answers(&self) -> bool {
        self.container.answers_ssh(gr_e2e::Port::new(2222))
    }

    /// The service's main process, if it has one.
    fn main_pid(&self) -> Option<String> {
        let pid = self
            .user_ctl(&["show", "-p", "MainPID", "--value", UNIT])
            .run();
        let pid = pid.stdout.trim().to_owned();
        (!pid.is_empty() && pid != "0").then_some(pid)
    }

    /// Whether the control API answers the user.
    fn control_answers(&self) -> bool {
        let state = self.gr(&["control", "state"]).run();
        state.success && state.stdout.starts_with(r#"{"type":"snapshot","#)
    }

    /// The mode of the file at `path`.
    fn mode(&self, path: &str) -> String {
        let mode = self
            .container
            .program("stat")
            .args(["-c", "%a", path])
            .run();
        mode.stdout.trim().to_owned()
    }

    /// Who holds the listening socket of `port`, by the names of the processes, asked as the
    /// user, whose processes they are.
    fn listeners_of(&self, port: gr_e2e::Port) -> String {
        let listed = format!(
            "ss -Hltnp 'sport = :{port}' | grep -o '(\"[^\"]*\"' | cut -d'\"' -f2 | sort -u | xargs"
        );
        let names = self.as_tester("bash", &["-c", &listed]).run();
        names.stdout.trim().to_owned()
    }

    /// Installs the service, with `options`, and waits for the reflector to answer.
    #[track_caller]
    fn install(&self, options: &[&str]) -> String {
        // Starts that come faster than systemd lets a service start are counted per unit.
        let _ = self.user_ctl(&["reset-failed", UNIT]).run();
        let said = self
            .gr(&[&["service", "install"], options].concat())
            .ok("service install");
        assert!(
            gr_e2e::wait_for(|| self.active(UNIT) && self.answers()),
            "the installed service doesn't answer:\n{}",
            self.journal()
        );
        said
    }

    /// The last of what the service logged.
    fn journal(&self) -> String {
        let journal = ["--user", "-u", UNIT, "--no-pager", "-n", "50"];
        self.as_tester("journalctl", &journal).run().text()
    }

    /// Whether systemd finds nothing wrong with the unit in `file`.
    fn verifies(&self, file: &str) -> bool {
        self.as_tester("systemd-analyze", &["--user", "verify", file])
            .run()
            .success
    }
}

#[test]
fn install_runs_the_reflector_as_the_users_service() {
    let Some(machine) = boot() else {
        return;
    };
    let said = machine.install(&[]);
    assert!(
        said.contains(&format!("installed {UNIT_FILE}"))
            && said.contains("$ systemctl --user enable"),
        "install doesn't say what it ran and where the unit went:\n{said}"
    );
    assert!(
        machine.verifies(UNIT_FILE),
        "systemd finds fault with the unit"
    );
    let unit = machine.container.read(UNIT_FILE);
    let exec = format!(
        "ExecStart=\"{}\" \"--config\" \"{CONFIG}\" \"serve\"",
        gr_e2e::container::BIN
    );
    assert!(unit.contains(&exec), "the unit's ExecStart:\n{unit}");
    let enabled = machine.user_ctl(&["is-enabled", UNIT]).run();
    assert_eq!(enabled.stdout.trim(), "enabled");

    // The control socket is in the user's runtime directory, and the user's alone.
    assert!(
        gr_e2e::wait_for(|| machine.container.test(&format!("-S {SOCKET}"))),
        "there is no control socket"
    );
    let dir = SOCKET.rsplit_once('/').map_or("", |(dir, _)| dir);
    assert_eq!(machine.mode(dir), "700");
    assert_eq!(machine.mode(SOCKET), "600");
    assert!(
        machine.control_answers(),
        "the running service doesn't answer on it"
    );
    let as_root = machine
        .as_root_at_the_users_socket(&["control", "state"])
        .run();
    assert!(!as_root.success, "another user, root even, was served");
    // It got as far as the socket, and it was the reflector that turned it away.
    assert!(
        machine.journal().contains(TURNED_AWAY),
        "the reflector didn't turn root away:\n{}",
        machine.journal()
    );

    let status = machine.gr(&["service", "status"]).run();
    assert!(
        status.text().contains("active (running)"),
        "service status doesn't show the running service:\n{}",
        status.text()
    );
}

#[test]
fn the_service_is_restarted_and_stops_cleanly() {
    let Some(machine) = boot() else {
        return;
    };
    machine.install(&[]);
    let first = machine.main_pid().expect("the service's process");
    machine.install(&[]);
    let second = machine.main_pid().expect("the service's process");
    assert_ne!(first, second, "a second install left the same process");

    machine
        .container
        .sh(&format!("kill -9 {second}"))
        .ok("killing the reflector");
    let restarted = || {
        machine.main_pid().is_some_and(|pid| pid != second)
            && machine.active(UNIT)
            && machine.answers()
    };
    assert!(
        gr_e2e::wait_for(restarted),
        "systemd didn't restart a killed reflector:\n{}",
        machine.journal()
    );

    let started = std::time::Instant::now();
    machine.user_ctl(&["stop", UNIT]).ok("stopping the service");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "stopping took {:?}",
        started.elapsed()
    );
    let result = machine
        .user_ctl(&["show", "-p", "Result", "--value", UNIT])
        .run();
    assert_eq!(
        result.stdout.trim(),
        "success",
        "the stop wasn't a clean exit"
    );
    machine
        .user_ctl(&["start", UNIT])
        .ok("starting the service again");
}

#[test]
fn with_socket_activation_the_sockets_are_systemds() {
    let Some(machine) = boot() else {
        return;
    };
    let units = UNIT_FILE.rsplit_once('/').map_or("", |(dir, _)| dir);
    machine.edit_config("s/^# metrics_listen = .*$/metrics_listen = \"127.0.0.1:9464\"/");
    machine.install(&["--socket-activation"]);
    for socket in SOCKET_UNITS {
        let file = format!("{units}/{socket}");
        assert!(machine.verifies(&file), "systemd finds fault with {socket}");
        let enabled = machine.user_ctl(&["is-enabled", socket]).run();
        assert_eq!(enabled.stdout.trim(), "enabled", "{socket}");
        assert!(
            gr_e2e::wait_for(|| machine.active(socket)),
            "{socket} isn't listened on"
        );
    }
    assert!(
        machine.verifies(UNIT_FILE),
        "systemd finds fault with the service of the sockets"
    );
    let metrics_answer = || {
        let asked = machine.container.sh_within(METRICS_LIMIT, METRICS);
        asked.run().success
    };
    assert!(
        gr_e2e::wait_for(metrics_answer),
        "the metrics don't answer on their socket"
    );
    assert_eq!(
        machine.listeners_of(gr_e2e::Port::new(2222)),
        "git-reflector systemd",
        "systemd is to hold the SSH port along with the reflector"
    );
    assert_eq!(
        machine.mode(SOCKET),
        "600",
        "the control socket systemd made"
    );
    assert!(
        gr_e2e::wait_for(|| machine.control_answers()),
        "the control API doesn't answer on the socket it was handed"
    );
    let as_root = machine
        .as_root_at_the_users_socket(&["control", "state"])
        .run();
    assert!(
        !as_root.success,
        "another user was served on the handed socket"
    );
    assert!(
        machine.journal().contains(TURNED_AWAY),
        "the reflector didn't turn root away from the handed socket:\n{}",
        machine.journal()
    );
    assert!(
        !machine.journal().to_lowercase().contains("in use"),
        "the reflector tried to listen for itself:\n{}",
        machine.journal()
    );

    // The sockets are systemd's, so they stay open without the reflector, and a client brings
    // it back.
    let activated = machine.main_pid().expect("the service's process");
    machine.user_ctl(&["stop", UNIT]).ok("stopping the service");
    let _ = machine.user_ctl(&["reset-failed", UNIT]).run();
    assert!(
        machine.active(SOCKET_UNITS[0]),
        "the sockets didn't outlive the service"
    );
    assert!(
        machine.container.test(&format!("-S {SOCKET}")),
        "the control socket's file didn't outlive the service"
    );
    assert!(machine.answers(), "a client that came then wasn't answered");
    let again = || machine.main_pid().is_some_and(|pid| pid != activated);
    assert!(
        gr_e2e::wait_for(again),
        "it wasn't the client that started the reflector"
    );
    machine.install(&["--socket-activation"]);

    // Back to a reflector that listens for itself.
    machine.install(&[]);
    for socket in SOCKET_UNITS {
        assert!(
            !machine.container.test(&format!("-e {units}/{socket}")),
            "{socket} is still there"
        );
        assert!(!machine.active(socket), "{socket} is still listened on");
    }
    assert_eq!(
        machine.listeners_of(gr_e2e::Port::new(2222)),
        "git-reflector",
        "the reflector alone is to hold the SSH port"
    );
    assert!(
        gr_e2e::wait_for(|| machine.container.test(&format!("-S {SOCKET}"))),
        "the control socket isn't the reflector's own again"
    );
}

#[test]
fn paths_said_relative_to_the_configuration_are_whole_in_the_units() {
    let Some(machine) = boot() else {
        return;
    };
    // The configuration is named by a relative path, and names its control socket relative
    // to itself; the units are systemd's to read, from wherever it is, so they have both whole.
    let dir = CONFIG.rsplit_once('/').map_or("", |(dir, _)| dir);
    let units = UNIT_FILE.rsplit_once('/').map_or("", |(dir, _)| dir);
    machine.edit_config("s|^control_socket = true$|control_socket = \"run/control.sock\"|");
    let install = format!(
        "cd {dir} && exec {} --config config.toml service install --socket-activation",
        gr_e2e::container::BIN
    );
    machine
        .as_tester("bash", &["-c", &install])
        .ok("an install with a relative configuration path");
    let unit = machine.container.read(UNIT_FILE);
    assert!(
        unit.contains(&format!("\"--config\" \"{CONFIG}\"")),
        "the unit names the configuration by another path than its whole one:\n{unit}"
    );
    let socket = format!("{dir}/run/control.sock");
    let socket_unit = machine
        .container
        .read(&format!("{units}/{}", SOCKET_UNITS[2]));
    assert!(
        socket_unit.contains(&format!("ListenStream={socket}\n")),
        "the socket unit names the control socket by another path than its whole one:\n\
         {socket_unit}"
    );
    assert!(
        gr_e2e::wait_for(|| machine.active(UNIT) && machine.answers()),
        "the installed service doesn't answer:\n{}",
        machine.journal()
    );
    assert!(
        gr_e2e::wait_for(|| machine.container.test(&format!("-S {socket}"))),
        "the control socket isn't where the configuration says"
    );
    assert!(
        gr_e2e::wait_for(|| machine.control_answers()),
        "the control API doesn't answer there"
    );
}

#[test]
fn uninstall_leaves_nothing_behind() {
    let Some(machine) = boot() else {
        return;
    };
    let units = UNIT_FILE.rsplit_once('/').map_or("", |(dir, _)| dir);
    machine.edit_config("s/^# metrics_listen = .*$/metrics_listen = \"127.0.0.1:9464\"/");
    machine.install(&["--socket-activation"]);
    let said = machine
        .gr(&["service", "uninstall"])
        .ok("service uninstall");
    assert!(said.contains(&format!("removed {UNIT_FILE}")), "{said}");
    let gone = |path: &str| !machine.container.test(&format!("-e {path}"));
    assert!(gone(UNIT_FILE), "the unit file is still there");
    assert!(!machine.active(UNIT), "the service is still active");
    assert!(
        !machine.user_ctl(&["is-enabled", UNIT]).run().success,
        "the service is still enabled"
    );
    assert!(!machine.answers(), "something still answers on the port");
    for socket in SOCKET_UNITS {
        assert!(
            gone(&format!("{units}/{socket}")),
            "{socket} is still there"
        );
        assert!(!machine.active(socket), "{socket} is still listened on");
    }
    assert!(gone(SOCKET), "the control socket's file is still there");
    machine
        .gr(&["service", "uninstall"])
        .ok("a second uninstall");
}

#[test]
fn a_socket_handed_down_by_something_else_is_served_on() {
    let Some(machine) = boot() else {
        return;
    };
    // Whatever speaks systemd's protocol can hand the reflector its socket. A single socket
    // that doesn't carry one of the reflector's names is the SSH server's, whatever the
    // configuration's `listen` says.
    let handing = [
        "-l",
        "127.0.0.1:2223",
        gr_e2e::container::BIN,
        "--config",
        CONFIG,
        "serve",
    ];
    let _handed = machine
        .as_tester("systemd-socket-activate", &handing)
        .hold();
    assert!(
        gr_e2e::wait_for(|| machine.container.answers_ssh(gr_e2e::Port::new(2223))),
        "the reflector doesn't answer on the one socket it was handed"
    );
    assert!(
        !machine.answers(),
        "the reflector listens on a port of its own as well"
    );
}
