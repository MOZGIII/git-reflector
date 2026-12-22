//! `git-reflector service install`, `status` and `uninstall` against a real launchd, as the
//! user who is logged in, with and without socket activation.
//!
//! These tests install that user's launch agent on the Mac they run on, under the reflector's
//! own name, where no container can stand in. So they are asked for by themselves, apart from
//! every other test, with `GR_E2E_LAUNCHD_SERVICE=true`; they refuse to run where an agent of
//! that name is installed already; they keep their configuration and their control socket in
//! a directory of their own; and each takes away what it put in place when it ends, however
//! it ends. There is one agent of the name, so they run one at a time.

#![cfg(target_os = "macos")]

/// What asks for these tests.
const ASKED_WITH: &str = "GR_E2E_LAUNCHD_SERVICE";

/// The agent's name, which is the reflector's own.
const NAME: &str = "git-reflector";

/// The port the reflector listens on in these tests, on 127.0.0.1.
const PORT: u16 = 22622;

/// Held by the test that has the agent, since there is one agent of the name.
static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// What a program that ran to its end left.
struct Ran {
    /// Whether it exited with success.
    success: bool,

    /// Everything it wrote, its standard output first.
    text: String,
}

/// Runs `program` with `args` to its end, with nothing on its input.
fn run(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Ran {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("running a program");
    let text = [output.stdout, output.stderr].concat();
    Ran {
        success: output.status.success(),
        text: String::from_utf8_lossy(&text).into_owned(),
    }
}

/// Whether something listens on the reflector's port.
fn port_open() -> bool {
    std::net::TcpStream::connect(("127.0.0.1", PORT)).is_ok()
}

/// Whether what listens on the reflector's port answers with an SSH version line, as a
/// reflector does.
fn answers() -> bool {
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", PORT)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let mut line = [0_u8; 8];
    std::io::Read::read_exact(&mut stream, &mut line).is_ok() && &line == b"SSH-2.0-"
}

/// The permission bits of the file at `path`.
fn mode_of(path: &std::path::Path) -> u32 {
    let found = std::fs::metadata(path).expect("a file to read the mode of");
    std::os::unix::fs::PermissionsExt::mode(&found.permissions()) & 0o777
}

/// A Mac with the starter configuration written for these tests, and nothing of the reflector
/// installed yet. What a test installs goes when this does.
struct Mac {
    /// The binary under test.
    bin: std::path::PathBuf,

    /// The directory the test's files are in.
    dir: std::path::PathBuf,

    /// What launchd knows the agent as.
    target: String,

    /// The agent's file.
    plist: std::path::PathBuf,

    /// The file the agent logs to.
    log: std::path::PathBuf,

    /// Whether that file was there before the test, and so isn't the test's to remove.
    log_was_there: bool,

    /// How much the file held before the test, which isn't what the test's agent logged.
    log_before: usize,

    /// Keeps the other tests of this file waiting.
    _alone: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Mac {
    fn drop(&mut self) {
        let _ = self.gr(&["service", "uninstall"]);
        let _ = run("launchctl", &["bootout", &self.target]);
        let _ = std::fs::remove_file(&self.plist);
        if !self.log_was_there {
            let _ = std::fs::remove_file(&self.log);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Sets a Mac up, if these tests were asked for.
fn mac() -> Option<Mac> {
    if !gr_e2e::alters_host(ASKED_WITH) {
        return None;
    }
    let alone = ALONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let home = envfury::maybe::<std::path::PathBuf>("HOME")
        .ok()
        .flatten()
        .expect("the home directory of the user");
    let user = run("id", &["-u"]);
    let target = format!("gui/{}/{NAME}", user.text.trim());
    let plist = home.join(format!("Library/LaunchAgents/{NAME}.plist"));
    let log = home.join(format!("Library/Logs/{NAME}.log"));
    assert!(
        !plist.exists() && !run("launchctl", &["print", &target]).success,
        "refusing to run: a launch agent named {NAME} is installed already, and this test \
         would replace it"
    );
    assert!(
        !port_open(),
        "refusing to run: something listens on 127.0.0.1:{PORT} already"
    );
    // A short path: a socket's has to fit in about a hundred bytes. Whole, with symlinks
    // followed, as the agent names its files: /tmp is a symlink on macOS.
    let dir = std::path::PathBuf::from(format!("/tmp/gr-svc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the test's directory");
    let mac = Mac {
        bin: gr_e2e::host_bin()
            .canonicalize()
            .expect("the binary's path"),
        dir: dir.canonicalize().expect("the test's directory"),
        target,
        plist,
        log_was_there: log.exists(),
        log_before: std::fs::read(&log).map_or(0, |held| held.len()),
        log,
        _alone: alone,
    };
    let init = mac.gr(&["init"]);
    assert!(
        init.success,
        "writing the starter config failed:\n{}",
        init.text
    );
    let config = std::fs::read_to_string(mac.config()).expect("the starter config");
    let listen = config
        .lines()
        .find(|line| line.starts_with("listen = "))
        .expect("the starter config's listen");
    let control_socket = format!("control_socket = \"{}\"", mac.socket().display());
    let config = config
        .replace(listen, &format!("listen = \"127.0.0.1:{PORT}\""))
        .replace("# control_socket = true", &control_socket);
    std::fs::write(mac.config(), config).expect("writing the config");
    let valid = mac.gr(&["validate"]);
    assert!(valid.success, "the config isn't valid:\n{}", valid.text);
    Some(mac)
}

impl Mac {
    /// The configuration file.
    fn config(&self) -> std::path::PathBuf {
        self.dir.join("config.toml")
    }

    /// The control API's socket.
    fn socket(&self) -> std::path::PathBuf {
        self.dir.join("run/control.sock")
    }

    /// Runs the binary with the test's configuration and `args`.
    fn gr(&self, args: &[&str]) -> Ran {
        let config = self.config().display().to_string();
        run(&self.bin, &[&["--config", &config], args].concat())
    }

    /// What launchd says of the agent under `key`, such as `state` or `pid`, if it says it.
    fn agent(&self, key: &str) -> Option<String> {
        let printed = run("launchctl", &["print", &self.target]);
        let prefix = format!("{key} = ");
        printed
            .text
            .lines()
            .find_map(|line| line.trim_start().strip_prefix(&prefix))
            .map(str::to_owned)
    }

    /// Whether launchd has the agent.
    fn installed(&self) -> bool {
        run("launchctl", &["print", &self.target]).success
    }

    /// Whether the agent's process runs.
    fn running(&self) -> bool {
        self.agent("state").as_deref() == Some("running")
    }

    /// Whether the control API answers.
    fn control_answers(&self) -> bool {
        let state = self.gr(&["control", "state"]);
        state.success && state.text.starts_with(r#"{"type":"snapshot","#)
    }

    /// What the test's agent has logged: the file less what it held before the test.
    fn log(&self) -> String {
        let held = std::fs::read(&self.log).unwrap_or_default();
        let since = held.get(self.log_before..).unwrap_or_default();
        String::from_utf8_lossy(since).into_owned()
    }

    /// The value at `entry` in the agent's file, such as `:Sockets:ssh:SockServiceName`.
    fn plist_entry(&self, entry: &str) -> String {
        let plist = self.plist.display().to_string();
        let printed = run(
            "/usr/libexec/PlistBuddy",
            &["-c", &format!("Print {entry}"), &plist],
        );
        printed.text.trim().to_owned()
    }

    /// Installs the agent, with `options`, and waits for the reflector to answer. Returns what
    /// the install said.
    #[track_caller]
    fn install(&self, options: &[&str]) -> String {
        let installed = self.gr(&[&["service", "install"], options].concat());
        assert!(
            installed.success,
            "service install failed:\n{}",
            installed.text
        );
        let lint = run("plutil", &["-lint", &self.plist.display().to_string()]);
        assert!(
            lint.success,
            "launchd finds fault with the agent:\n{}",
            lint.text
        );
        assert!(
            gr_e2e::wait_for(answers),
            "the installed agent doesn't answer:\n{}",
            self.log()
        );
        installed.text
    }

    /// Tells launchd to signal the reflector to stop, and waits for it to.
    #[track_caller]
    fn stop(&self) {
        let signalled = run("launchctl", &["kill", "SIGTERM", &self.target]);
        assert!(
            signalled.success,
            "signalling the reflector failed:\n{}",
            signalled.text
        );
        assert!(
            gr_e2e::wait_for(|| !self.running()),
            "the reflector didn't stop on the signal:\n{}",
            self.log()
        );
    }
}

#[test]
fn install_runs_the_reflector_as_the_users_agent() {
    let Some(mac) = mac() else {
        return;
    };
    let said = mac.install(&[]);
    assert!(
        said.contains(&format!("installed {}", mac.plist.display()))
            && said.contains("$ launchctl bootstrap"),
        "install doesn't say what it ran and where the agent went:\n{said}"
    );
    let plist = std::fs::read_to_string(&mac.plist).expect("the agent's file");
    for argument in [&mac.bin, &mac.config()] {
        let argument = format!("<string>{}</string>", argument.display());
        assert!(plist.contains(&argument), "the agent's arguments:\n{plist}");
    }
    assert!(
        !plist.contains("<key>Sockets</key>"),
        "an agent that listens for itself has launchd make sockets:\n{plist}"
    );
    assert!(gr_e2e::wait_for(|| mac.running()), "the agent doesn't run");

    // The control socket is where the config says, and the user's alone.
    let socket = mac.socket();
    assert!(
        gr_e2e::wait_for(|| socket.exists()),
        "there is no control socket"
    );
    assert_eq!(
        mode_of(socket.parent().expect("the socket's directory")),
        0o700
    );
    assert_eq!(mode_of(&socket), 0o600);
    assert!(
        gr_e2e::wait_for(|| mac.control_answers()),
        "the running agent doesn't answer on its control socket"
    );

    let status = mac.gr(&["service", "status"]);
    assert!(
        status.success && status.text.contains("state = running"),
        "service status doesn't show the running agent:\n{}",
        status.text
    );
    let log = mac.log();
    assert!(
        log.contains(&format!("listening on 127.0.0.1:{PORT}")),
        "the log doesn't say where the reflector listens:\n{log}"
    );
    assert!(!log.contains('\u{1b}'), "the log has colour codes:\n{log}");
}

#[test]
fn the_agent_is_restarted_and_stops_cleanly() {
    let Some(mac) = mac() else {
        return;
    };
    mac.install(&[]);
    let first = mac.agent("pid").expect("the agent's process");
    mac.install(&[]);
    assert!(
        gr_e2e::wait_for(|| mac.running()),
        "the agent doesn't run again"
    );
    let second = mac.agent("pid").expect("the agent's process");
    assert_ne!(first, second, "a second install left the same process");

    let killed = run("kill", &["-9", &second]);
    assert!(
        killed.success,
        "killing the reflector failed:\n{}",
        killed.text
    );
    // launchd holds a job that ended badly back for ten seconds before it starts it again.
    let restarted = || mac.agent("pid").is_some_and(|pid| pid != second) && answers();
    assert!(
        gr_e2e::wait_up_to(std::time::Duration::from_secs(30), restarted),
        "launchd didn't restart a killed reflector:\n{}",
        mac.log()
    );

    let started = std::time::Instant::now();
    mac.stop();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "stopping took {:?}",
        started.elapsed()
    );
    assert_eq!(
        mac.agent("last exit code").as_deref(),
        Some("0"),
        "the stop wasn't a clean exit"
    );
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(
        !mac.running(),
        "a reflector that stopped cleanly was started again"
    );
    assert!(
        mac.log().contains("stopped"),
        "the log doesn't say it stopped:\n{}",
        mac.log()
    );
}

#[test]
fn uninstall_leaves_nothing_behind() {
    let Some(mac) = mac() else {
        return;
    };
    mac.install(&[]);
    let uninstalled = mac.gr(&["service", "uninstall"]);
    assert!(
        uninstalled.success,
        "service uninstall failed:\n{}",
        uninstalled.text
    );
    assert!(!mac.plist.exists(), "the agent's file is still there");
    assert!(!mac.installed(), "launchd still has the agent");
    assert!(!port_open(), "something still listens on the port");
    let again = mac.gr(&["service", "uninstall"]);
    assert!(again.success, "a second uninstall failed:\n{}", again.text);
}

#[test]
fn with_socket_activation_the_sockets_are_launchds() {
    let Some(mac) = mac() else {
        return;
    };
    let socket = mac.socket();
    mac.install(&["--socket-activation"]);
    assert_eq!(
        mac.plist_entry(":Sockets:ssh:SockServiceName"),
        PORT.to_string(),
        "the agent is to have launchd listen for the SSH server"
    );
    assert_eq!(
        mac.plist_entry(":Sockets:control:SockPathName"),
        socket.display().to_string(),
        "the agent is to have launchd make the control socket"
    );
    assert_eq!(
        mac.plist_entry(":Sockets:control:SockPathMode"),
        "384",
        "the control socket is to be the user's alone"
    );
    assert!(
        socket.exists(),
        "the control socket launchd made isn't there"
    );
    assert_eq!(mode_of(&socket), 0o600);
    assert_eq!(
        mode_of(socket.parent().expect("the socket's directory")),
        0o700
    );
    assert!(
        gr_e2e::wait_for(|| mac.control_answers()),
        "the control API doesn't answer on the socket it was handed:\n{}",
        mac.log()
    );
    let log = mac.log();
    assert!(
        log.contains("serving the control API on the socket handed down"),
        "the reflector doesn't say it serves the control API on that socket:\n{log}"
    );
    assert!(
        !log.to_lowercase().contains("in use"),
        "the reflector tried to listen for itself:\n{log}"
    );

    // The sockets are launchd's, so they stay open without the reflector, and a client brings
    // it back.
    let activated = mac.agent("pid").expect("the agent's process");
    mac.stop();
    assert!(port_open(), "the port didn't outlive the reflector");
    assert!(
        socket.exists(),
        "the control socket's file didn't outlive the reflector"
    );
    assert!(
        gr_e2e::wait_for(answers),
        "a client that came then wasn't answered:\n{}",
        mac.log()
    );
    let again = || mac.agent("pid").is_some_and(|pid| pid != activated);
    assert!(
        gr_e2e::wait_for(again),
        "it wasn't the client that started the reflector"
    );
    mac.install(&["--socket-activation"]);
    assert!(
        gr_e2e::wait_for(|| mac.control_answers()),
        "the control API doesn't answer after a second install"
    );

    let uninstalled = mac.gr(&["service", "uninstall"]);
    assert!(
        uninstalled.success,
        "service uninstall failed:\n{}",
        uninstalled.text
    );
    assert!(!mac.installed(), "launchd still has the agent");
    assert!(!port_open(), "something still listens on the port");
    assert!(
        !socket.exists(),
        "the control socket launchd made is still there"
    );
    assert!(!mac.plist.exists(), "the agent's file is still there");
}
