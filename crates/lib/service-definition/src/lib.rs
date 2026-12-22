//! The reflector as a service of the user's own, in the terms of what runs it: the text of a
//! systemd user unit on Linux, of a launchd agent on macOS, and of a Task Scheduler task on
//! Windows.

/// The service's name: the systemd unit's, the launchd agent's label, and the Task Scheduler
/// task's.
pub const NAME: &str = "git-reflector";

/// The service manager of this platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceManager {
    /// systemd, running user units.
    Systemd,

    /// launchd, running agents in the user's session.
    Launchd,

    /// The Windows Task Scheduler, running a task when the user logs on.
    TaskScheduler,
}

impl ServiceManager {
    /// The service manager on this platform, if the reflector supports one.
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "linux") {
            Some(Self::Systemd)
        } else if cfg!(target_os = "macos") {
            Some(Self::Launchd)
        } else if cfg!(windows) {
            Some(Self::TaskScheduler)
        } else {
            None
        }
    }
}

/// A path a service definition names: absolute, in text, and without control characters, which
/// no service file can hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePath {
    /// The path's text.
    text: String,

    /// How it is spelled, which is how it was checked.
    style: PathStyle,
}

/// How a platform spells paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathStyle {
    /// From `/`.
    Unix,

    /// From a drive, as in `C:\`, or a share, as in `\\host\share`.
    Windows,
}

impl PathStyle {
    /// The style of the platform this runs on.
    pub const HOST: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };

    /// Whether `path` is absolute in this style.
    fn is_absolute(self, path: &str) -> bool {
        match self {
            Self::Unix => path.starts_with('/'),
            Self::Windows => {
                let mut chars = path.chars();
                let drive = matches!(
                    (chars.next(), chars.next(), chars.next()),
                    (Some(letter), Some(':'), Some('\\' | '/')) if letter.is_ascii_alphabetic()
                );
                drive || path.starts_with("\\\\")
            }
        }
    }
}

/// Why a path is none a service definition can name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServicePathError {
    /// The path isn't text.
    #[error("{} is not Unicode text, which a service file is", .0.display())]
    NotUnicode(std::path::PathBuf),

    /// The path isn't absolute.
    #[error("{0:?} is not an absolute path")]
    NotAbsolute(String),

    /// The path has a control character.
    #[error("{0:?} has a control character, which a service file can't hold")]
    ControlCharacter(String),
}

impl ServicePath {
    /// The service path `path` spells in `style`.
    pub fn new(path: &str, style: PathStyle) -> Result<Self, ServicePathError> {
        if !style.is_absolute(path) {
            return Err(ServicePathError::NotAbsolute(path.to_owned()));
        }
        if path.chars().any(char::is_control) {
            return Err(ServicePathError::ControlCharacter(path.to_owned()));
        }
        Ok(Self {
            text: path.to_owned(),
            style,
        })
    }

    /// The service path that `path`, a path of the platform this runs on, is.
    pub fn of_this_host(path: &std::path::Path) -> Result<Self, ServicePathError> {
        let text = path
            .to_str()
            .ok_or_else(|| ServicePathError::NotUnicode(path.to_owned()))?;
        Self::new(text, PathStyle::HOST)
    }

    /// The path's text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The path as one of the platform this runs on, if it is spelled as that platform spells
    /// paths: a path for another platform names nothing here.
    pub fn as_host_path(&self) -> Option<&std::path::Path> {
        (self.style == PathStyle::HOST).then(|| std::path::Path::new(&self.text))
    }
}

impl std::fmt::Display for ServicePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// What the service runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// The reflector's binary.
    pub exe: ServicePath,

    /// The configuration file.
    pub config: ServicePath,

    /// The SSH agent socket to hand the reflector, if the service manager wouldn't.
    pub agent_socket: Option<ServicePath>,

    /// How long the service manager waits for the reflector to stop before it kills it.
    pub stop_timeout: gr_nonzero_duration::NonZeroDuration,

    /// The sockets the service manager listens on and hands the reflector, if it is to: socket
    /// activation. Without them the reflector listens for itself.
    pub sockets: Option<HandedSockets>,
}

/// What the service manager listens on for the reflector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedSockets {
    /// The address of the SSH server.
    pub ssh: std::net::SocketAddr,

    /// The address the metrics are served on, if they are served.
    pub metrics: Option<std::net::SocketAddr>,

    /// The path of the control API's socket, if the API is served.
    pub control: Option<ServicePath>,
}

/// A systemd socket unit: its file's name, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdSocketUnit {
    /// The unit's name, with its suffix.
    pub name: String,

    /// The unit's text.
    pub text: String,
}

/// The names of the systemd socket units a service can have: for the SSH server, the metrics
/// and the control API, in that order.
pub fn systemd_socket_unit_names() -> [String; 3] {
    [
        format!("{NAME}.socket"),
        format!("{NAME}-{}.socket", gr_socket_activation::Name::Metrics),
        format!("{NAME}-{}.socket", gr_socket_activation::Name::Control),
    ]
}

impl Definition {
    /// The service's command line.
    fn args(&self) -> [String; 4] {
        [
            self.exe.to_string(),
            "--config".to_owned(),
            self.config.to_string(),
            "serve".to_owned(),
        ]
    }

    /// The systemd user unit that runs the service.
    pub fn systemd_unit(&self) -> String {
        // systemd takes a `$` in the program's path as it is, and expands one in an argument.
        let [exe, args @ ..] = self.args();
        let exec: Vec<String> = std::iter::once(systemd_quote_value(&exe))
            .chain(args.iter().map(|arg| systemd_quote(arg)))
            .collect();
        let environment = self
            .agent_socket
            .as_ref()
            .map(|socket| {
                let assignment = format!("SSH_AUTH_SOCK={socket}");
                format!("Environment={}\n", systemd_quote_value(&assignment))
            })
            .unwrap_or_default();
        let stop_timeout = self.stop_timeout.get().as_secs();
        // The sockets are named in full: systemd hands a service the socket unit of its own
        // name unasked, and the others only if the service names them.
        let socket_units = self
            .systemd_socket_units()
            .iter()
            .map(|unit| unit.name.clone())
            .collect::<Vec<_>>()
            .join(" ");
        let (requires, sockets) = if socket_units.is_empty() {
            (String::new(), String::new())
        } else {
            (
                indoc::formatdoc! {"
                    Requires={socket_units}
                    After={socket_units}
                "},
                format!("Sockets={socket_units}\n"),
            )
        };
        indoc::formatdoc!(
            "
            [Unit]
            Description=git-reflector: a git proxy for git over SSH
            After=network.target
            {requires}
            [Service]
            ExecStart={exec}
            {environment}{sockets}Restart=on-failure
            TimeoutStopSec={stop_timeout}

            [Install]
            WantedBy=default.target
            ",
            exec = exec.join(" "),
        )
    }

    /// The systemd socket units that listen for the service, if the service manager is to.
    pub fn systemd_socket_units(&self) -> Vec<SystemdSocketUnit> {
        let Some(sockets) = &self.sockets else {
            return Vec::new();
        };
        let [ssh_unit, metrics_unit, control_unit] = systemd_socket_unit_names();
        let unit = |name: String,
                    what: &str,
                    listen: String,
                    fd_name: gr_socket_activation::Name,
                    extra: &str| {
            let text = indoc::formatdoc!(
                "
                [Unit]
                Description=git-reflector: the socket of {what}

                [Socket]
                ListenStream={listen}
                FileDescriptorName={fd_name}
                Service={NAME}.service
                {extra}
                [Install]
                WantedBy=sockets.target
                ",
                listen = listen.replace('%', "%%"),
            );
            SystemdSocketUnit { name, text }
        };
        let mut units = vec![unit(
            ssh_unit,
            "its SSH server",
            sockets.ssh.to_string(),
            gr_socket_activation::Name::Ssh,
            "",
        )];
        if let Some(metrics) = sockets.metrics {
            units.push(unit(
                metrics_unit,
                "its metrics",
                metrics.to_string(),
                gr_socket_activation::Name::Metrics,
                "",
            ));
        }
        if let Some(control) = &sockets.control {
            // The control API is its user's alone, as the socket the reflector makes is.
            units.push(unit(
                control_unit,
                "its control API",
                control.to_string(),
                gr_socket_activation::Name::Control,
                indoc::indoc! {"
                    SocketMode=0600
                    DirectoryMode=0700
                    RemoveOnStop=yes
                "},
            ));
        }
        units
    }

    /// The launchd agent that runs the service, logging to `log`.
    pub fn launchd_plist(&self, log: &ServicePath) -> String {
        let args = self
            .args()
            .iter()
            .map(|arg| format!("<string>{}</string>", xml_escape(arg)))
            .collect::<Vec<_>>()
            .join("\n        ");
        let log = xml_escape(&log.to_string());
        let stop_timeout = self.stop_timeout.get().as_secs();
        let sockets = self.launchd_sockets();
        indoc::formatdoc!(
            r#"
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
                "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
                <key>Label</key>
                <string>{NAME}</string>
                <key>ProgramArguments</key>
                <array>
                    {args}
                </array>
                <key>RunAtLoad</key>
                <true/>
                <key>KeepAlive</key>
                <dict>
                    <key>SuccessfulExit</key>
                    <false/>
                </dict>
                <key>ExitTimeOut</key>
                <integer>{stop_timeout}</integer>
            {sockets}    <key>StandardOutPath</key>
                <string>{log}</string>
                <key>StandardErrorPath</key>
                <string>{log}</string>
            </dict>
            </plist>
            "#
        )
    }
}

impl Definition {
    /// The Task Scheduler task that runs the service for the user `user`, a security
    /// identifier in its string form, logging to `log`. The task starts when the user logs
    /// on, and is started again a minute after the reflector ends badly.
    ///
    /// The reflector is a console program, and a task in the user's session would show its
    /// console as a window. `conhost --headless` gives it a console that has none.
    pub fn task_scheduler_xml(&self, user: &str, log: &ServicePath) -> String {
        let args = [
            self.exe.to_string(),
            "--config".to_owned(),
            self.config.to_string(),
            "--log-file".to_owned(),
            log.to_string(),
            "serve".to_owned(),
        ];
        let quoted: Vec<String> = args.iter().map(|arg| windows_quote(arg)).collect();
        let arguments = xml_escape(&format!("--headless {}", quoted.join(" ")));
        let user = xml_escape(user);
        // The parts in the order Task Scheduler writes them itself.
        indoc::formatdoc!(
            r#"
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>git-reflector: a git proxy for git over SSH</Description>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                  <UserId>{user}</UserId>
                </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>{user}</UserId>
                  <LogonType>InteractiveToken</LogonType>
                  <RunLevel>LeastPrivilege</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>true</StartWhenAvailable>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <RestartOnFailure>
                  <Interval>PT1M</Interval>
                  <Count>999</Count>
                </RestartOnFailure>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>conhost.exe</Command>
                  <Arguments>{arguments}</Arguments>
                </Exec>
              </Actions>
            </Task>
            "#
        )
    }

    /// The part of the launchd agent that has launchd listen for the service, if it is to:
    /// its `Sockets`, each under the name the reflector asks for it by.
    fn launchd_sockets(&self) -> String {
        let Some(sockets) = &self.sockets else {
            return String::new();
        };
        // One address of one family each, so that launchd makes one socket for a name.
        let at_address = |name: gr_socket_activation::Name, address: std::net::SocketAddr| {
            let family = if address.is_ipv4() { "IPv4" } else { "IPv6" };
            indoc::formatdoc!(
                "
                        <key>{name}</key>
                        <dict>
                            <key>SockNodeName</key>
                            <string>{node}</string>
                            <key>SockServiceName</key>
                            <string>{port}</string>
                            <key>SockFamily</key>
                            <string>{family}</string>
                        </dict>
                ",
                node = address.ip(),
                port = address.port(),
            )
        };
        let mut entries = at_address(gr_socket_activation::Name::Ssh, sockets.ssh);
        if let Some(metrics) = sockets.metrics {
            entries.push_str(&at_address(gr_socket_activation::Name::Metrics, metrics));
        }
        if let Some(control) = &sockets.control {
            // The control API is its user's alone: mode 0600, which a property list has as a
            // decimal number.
            entries.push_str(&indoc::formatdoc!(
                "
                        <key>{name}</key>
                        <dict>
                            <key>SockPathName</key>
                            <string>{path}</string>
                            <key>SockPathMode</key>
                            <integer>384</integer>
                        </dict>
                ",
                name = gr_socket_activation::Name::Control,
                path = xml_escape(&control.to_string()),
            ));
        }
        // Each entry sits two levels in.
        let entries: String = entries
            .lines()
            .map(|line| format!("        {line}\n"))
            .collect();
        format!("    <key>Sockets</key>\n    <dict>\n{entries}    </dict>\n")
    }
}

/// `arg` as one word of a systemd command line or assignment: in double quotes, with `\`, `"`,
/// `%` and `$` escaped so systemd takes them literally.
fn systemd_quote(arg: &str) -> String {
    quote_for_systemd(arg, true)
}

/// `value` as the value of an `Environment=` assignment, or as the program a command line
/// runs: as [`systemd_quote`], except that `$` stays as it is, since systemd doesn't expand
/// variables in either.
fn systemd_quote_value(value: &str) -> String {
    quote_for_systemd(value, false)
}

/// `text` in double quotes, with `\`, `"` and `%`, and `$` if `dollar` says so, escaped.
fn quote_for_systemd(text: &str, dollar: bool) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for c in text.chars() {
        match c {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' if dollar => quoted.push_str("$$"),
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

/// `arg` as one argument of a Windows command line. One with a space, a tab or a `"` goes in
/// double quotes, where a `"` gets a backslash before it, and backslashes that come right
/// before a `"`, the closing one included, are doubled so that they stay backslashes.
fn windows_quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            c => {
                quoted.push_str(&"\\".repeat(backslashes));
                quoted.push(c);
                backslashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

/// `text` with the characters XML gives meaning to escaped.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `text` as it was before [`xml_escape`].
fn xml_unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// The path of the socket that `plist` has launchd make for the control API, if `plist`, a
/// launch agent as [`Definition::launchd_plist`] writes one, has launchd make one. An agent
/// that is installed says so, whatever the configuration has come to say since.
pub fn launchd_control_socket(plist: &str) -> Option<ServicePath> {
    let (_, after_key) = plist.split_once("<key>SockPathName</key>")?;
    let (_, after_open) = after_key.split_once("<string>")?;
    let (path, _) = after_open.split_once("</string>")?;
    // What isn't a path a definition could have named is no socket of an agent of ours.
    ServicePath::new(&xml_unescape(path), PathStyle::Unix).ok()
}

#[cfg(test)]
mod tests {
    /// The service path `path` spells on Unix.
    fn unix(path: &str) -> super::ServicePath {
        super::ServicePath::new(path, super::PathStyle::Unix).unwrap()
    }

    /// The service path `path` spells on Windows.
    fn windows(path: &str) -> super::ServicePath {
        super::ServicePath::new(path, super::PathStyle::Windows).unwrap()
    }

    #[test]
    fn an_installed_launch_agent_says_where_its_control_socket_is() {
        let path = "/Users/a/Library/Application Support/g/c&c <\"1\">.sock";
        let with_socket = super::Definition {
            exe: unix("/usr/local/bin/git-reflector"),
            config: unix("/etc/git-reflector/config.toml"),
            agent_socket: None,
            stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
            sockets: Some(super::HandedSockets {
                ssh: "127.0.0.1:2222".parse().unwrap(),
                metrics: Some("127.0.0.1:9464".parse().unwrap()),
                control: Some(unix(path)),
            }),
        };
        let log = unix("/Users/a/Library/Logs/g.log");
        assert_eq!(
            super::launchd_control_socket(&with_socket.launchd_plist(&log)),
            Some(unix(path))
        );
        let relative = "<key>SockPathName</key><string>run/control.sock</string>";
        assert_eq!(super::launchd_control_socket(relative), None);
        let mut without = with_socket.clone();
        without.sockets.as_mut().unwrap().control = None;
        assert_eq!(
            super::launchd_control_socket(&without.launchd_plist(&log)),
            None
        );
        without.sockets = None;
        assert_eq!(
            super::launchd_control_socket(&without.launchd_plist(&log)),
            None
        );
    }

    #[test]
    fn a_service_path_is_absolute_text_without_control_characters() {
        let (unix_style, windows_style) = (super::PathStyle::Unix, super::PathStyle::Windows);
        assert_eq!(unix("/a b/c").as_str(), "/a b/c");
        for path in [r"C:\a b\c", "c:/a", r"\\host\share\a"] {
            assert_eq!(windows(path).as_str(), path);
        }
        // A path is one of the platform this runs on only if it is spelled as that one.
        let (here, elsewhere) = if cfg!(windows) {
            (windows(r"C:\a"), unix("/a"))
        } else {
            (unix("/a"), windows(r"C:\a"))
        };
        assert_eq!(
            here.as_host_path(),
            Some(std::path::Path::new(here.as_str()))
        );
        assert_eq!(elsewhere.as_host_path(), None);
        for relative in ["", "a", "./a", "~/a", r"C:\a"] {
            assert_eq!(
                super::ServicePath::new(relative, unix_style),
                Err(super::ServicePathError::NotAbsolute(relative.to_owned()))
            );
        }
        for relative in ["", "a", "/a", "C:a", r"\a", "1:/a"] {
            assert_eq!(
                super::ServicePath::new(relative, windows_style),
                Err(super::ServicePathError::NotAbsolute(relative.to_owned()))
            );
        }
        assert_eq!(
            super::ServicePath::new("/a\nb", unix_style),
            Err(super::ServicePathError::ControlCharacter(
                "/a\nb".to_owned()
            ))
        );
    }

    /// A definition with an odd config path.
    fn definition(agent_socket: Option<&str>) -> super::Definition {
        super::Definition {
            exe: unix("/usr/local/bin/git-reflector"),
            config: unix("/home/a b/.config/git-reflector/100%\"$x\\.toml"),
            agent_socket: agent_socket.map(unix),
            stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
            sockets: None,
        }
    }

    #[test]
    fn systemd_unit() {
        let unit = definition(Some("/run/user/1000/ssh-agent.socket")).systemd_unit();
        assert!(unit.contains(
            "ExecStart=\"/usr/local/bin/git-reflector\" \"--config\" \
             \"/home/a b/.config/git-reflector/100%%\\\"$$x\\\\.toml\" \"serve\"\n"
        ));
        assert!(unit.contains("Environment=\"SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket\"\n"));
        assert!(unit.contains("TimeoutStopSec=75\n"));
        // The sections systemd reads, each by its own name.
        for section in ["[Unit]\n", "[Service]\n", "[Install]\n"] {
            assert!(unit.contains(section), "{section}{unit}");
        }
        assert!(!definition(None).systemd_unit().contains("Environment"));
        // Nor in the path of the program, where a doubled `$` would stay doubled.
        let mut in_dollars = definition(None);
        in_dollars.exe = unix("/opt/a$b/git-reflector");
        let unit = in_dollars.systemd_unit();
        assert!(
            unit.contains("ExecStart=\"/opt/a$b/git-reflector\" \"--config\" "),
            "{unit}"
        );
        // systemd expands no variables in Environment=, so `$` stays as it is there.
        let dollar = definition(Some("/tmp/a$b")).systemd_unit();
        assert!(
            dollar.contains("Environment=\"SSH_AUTH_SOCK=/tmp/a$b\"\n"),
            "{dollar}"
        );
    }

    /// A definition with plain paths.
    fn plain_definition() -> super::Definition {
        super::Definition {
            exe: unix("/usr/local/bin/git-reflector"),
            config: unix("/etc/git-reflector/config.toml"),
            agent_socket: Some(unix("/run/user/1000/ssh-agent.socket")),
            stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
            sockets: None,
        }
    }

    #[test]
    fn the_whole_systemd_unit() {
        assert_eq!(
            plain_definition().systemd_unit(),
            indoc::indoc! {r#"
                [Unit]
                Description=git-reflector: a git proxy for git over SSH
                After=network.target

                [Service]
                ExecStart="/usr/local/bin/git-reflector" "--config" "/etc/git-reflector/config.toml" "serve"
                Environment="SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket"
                Restart=on-failure
                TimeoutStopSec=75

                [Install]
                WantedBy=default.target
            "#}
        );
    }

    #[test]
    fn the_systemd_units_of_a_socket_activated_service() {
        let mut definition = plain_definition();
        // Without sockets there are no socket units.
        assert_eq!(definition.systemd_socket_units(), []);
        definition.sockets = Some(super::HandedSockets {
            ssh: "127.0.0.1:2222".parse().unwrap(),
            metrics: Some("[::1]:9418".parse().unwrap()),
            control: Some(unix("/run/user/1000/git-reflector/100%.sock")),
        });
        let units = definition.systemd_socket_units();
        let names: Vec<&str> = units.iter().map(|unit| unit.name.as_str()).collect();
        assert_eq!(names, super::systemd_socket_unit_names());
        assert_eq!(
            units[0].text,
            indoc::indoc! {"
                [Unit]
                Description=git-reflector: the socket of its SSH server

                [Socket]
                ListenStream=127.0.0.1:2222
                FileDescriptorName=ssh
                Service=git-reflector.service

                [Install]
                WantedBy=sockets.target
            "}
        );
        assert!(
            units[1]
                .text
                .contains("ListenStream=[::1]:9418\nFileDescriptorName=metrics\n")
        );
        assert_eq!(
            units[2].text,
            indoc::indoc! {"
                [Unit]
                Description=git-reflector: the socket of its control API

                [Socket]
                ListenStream=/run/user/1000/git-reflector/100%%.sock
                FileDescriptorName=control
                Service=git-reflector.service
                SocketMode=0600
                DirectoryMode=0700
                RemoveOnStop=yes

                [Install]
                WantedBy=sockets.target
            "}
        );
        // The service names its sockets, and waits for them.
        let all = "git-reflector.socket git-reflector-metrics.socket git-reflector-control.socket";
        let service = definition.systemd_unit();
        for line in [
            format!("After=network.target\nRequires={all}\nAfter={all}\n\n[Service]\n"),
            format!("Sockets={all}\nRestart=on-failure\n"),
        ] {
            assert!(service.contains(&line), "{line}{service}");
        }
        // Only what is served has a socket.
        definition.sockets = Some(super::HandedSockets {
            ssh: "127.0.0.1:2222".parse().unwrap(),
            metrics: None,
            control: None,
        });
        assert_eq!(definition.systemd_socket_units().len(), 1);
        assert!(
            definition
                .systemd_unit()
                .contains("Sockets=git-reflector.socket\n")
        );
    }

    #[test]
    fn the_launchd_plist_of_a_socket_activated_service() {
        let mut definition = plain_definition();
        definition.sockets = Some(super::HandedSockets {
            ssh: "127.0.0.1:2222".parse().unwrap(),
            metrics: Some("[::1]:9464".parse().unwrap()),
            control: Some(unix(
                "/Users/a/Library/Application Support/git-reflector/c&c.sock",
            )),
        });
        let plist = definition.launchd_plist(&unix("/Users/a/Library/Logs/g.log"));
        let sockets = indoc::indoc! {"
            #    <integer>75</integer>
            #    <key>Sockets</key>
            #    <dict>
            #        <key>ssh</key>
            #        <dict>
            #            <key>SockNodeName</key>
            #            <string>127.0.0.1</string>
            #            <key>SockServiceName</key>
            #            <string>2222</string>
            #            <key>SockFamily</key>
            #            <string>IPv4</string>
            #        </dict>
            #        <key>metrics</key>
            #        <dict>
            #            <key>SockNodeName</key>
            #            <string>::1</string>
            #            <key>SockServiceName</key>
            #            <string>9464</string>
            #            <key>SockFamily</key>
            #            <string>IPv6</string>
            #        </dict>
            #        <key>control</key>
            #        <dict>
            #            <key>SockPathName</key>
            #            <string>/Users/a/Library/Application Support/git-reflector/c&amp;c.sock</string>
            #            <key>SockPathMode</key>
            #            <integer>384</integer>
            #        </dict>
            #    </dict>
            #    <key>StandardOutPath</key>
        "}
        .replace('#', "");
        assert!(plist.contains(&sockets), "{plist}");
        // Only what is served has a socket.
        definition.sockets = Some(super::HandedSockets {
            ssh: "127.0.0.1:2222".parse().unwrap(),
            metrics: None,
            control: None,
        });
        let plist = definition.launchd_plist(&unix("/Users/a/Library/Logs/g.log"));
        assert!(plist.contains("<key>ssh</key>"), "{plist}");
        assert!(!plist.contains("<key>metrics</key>"), "{plist}");
        assert!(!plist.contains("<key>control</key>"), "{plist}");
    }

    #[test]
    fn the_task_scheduler_task_quotes_what_needs_it() {
        for (arg, quoted) in [
            ("plain", "plain"),
            (r"C:\dir\file", r"C:\dir\file"),
            ("", "\"\""),
            ("two words", "\"two words\""),
            (r"C:\Program Files\gr\", r#""C:\Program Files\gr\\""#),
            (r#"say "hi""#, r#""say \"hi\"""#),
            (r#"a\"b c"#, r#""a\\\"b c""#),
        ] {
            assert_eq!(super::windows_quote(arg), quoted, "{arg}");
        }
        let definition = super::Definition {
            exe: windows(r"C:\Program Files\git-reflector\git-reflector.exe"),
            config: windows(r"C:\Users\a b\AppData\Roaming\git-reflector\config.toml"),
            agent_socket: None,
            stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
            sockets: None,
        };
        let log = windows(r"C:\Logs\git reflector.log");
        let task = definition.task_scheduler_xml("S-1-5-21-1-2-3-1001", &log);
        assert!(
            task.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task "),
            "{task}"
        );
        // The user it starts for at logon is the user it runs as.
        assert_eq!(
            task.matches("<UserId>S-1-5-21-1-2-3-1001</UserId>").count(),
            2
        );
        assert!(
            task.contains("      <Command>conhost.exe</Command>\n"),
            "{task}"
        );
        // The command line, quoted for Windows and then for XML.
        let arguments = concat!(
            "      <Arguments>--headless ",
            r"&quot;C:\Program Files\git-reflector\git-reflector.exe&quot; --config ",
            r"&quot;C:\Users\a b\AppData\Roaming\git-reflector\config.toml&quot; --log-file ",
            r"&quot;C:\Logs\git reflector.log&quot; serve</Arguments>",
        );
        assert!(task.contains(arguments), "{task}");
        // It runs for as long as it likes, and comes back if it ends badly.
        assert!(task.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(task.contains("<RestartOnFailure>\n      <Interval>PT1M</Interval>"));
        assert!(task.ends_with("</Task>\n"));
    }

    #[test]
    fn the_whole_launchd_plist() {
        assert_eq!(
            plain_definition().launchd_plist(&unix("/Users/a/Library/Logs/g.log")),
            indoc::indoc! {r#"
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
                    "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                <plist version="1.0">
                <dict>
                    <key>Label</key>
                    <string>git-reflector</string>
                    <key>ProgramArguments</key>
                    <array>
                        <string>/usr/local/bin/git-reflector</string>
                        <string>--config</string>
                        <string>/etc/git-reflector/config.toml</string>
                        <string>serve</string>
                    </array>
                    <key>RunAtLoad</key>
                    <true/>
                    <key>KeepAlive</key>
                    <dict>
                        <key>SuccessfulExit</key>
                        <false/>
                    </dict>
                    <key>ExitTimeOut</key>
                    <integer>75</integer>
                    <key>StandardOutPath</key>
                    <string>/Users/a/Library/Logs/g.log</string>
                    <key>StandardErrorPath</key>
                    <string>/Users/a/Library/Logs/g.log</string>
                </dict>
                </plist>
            "#}
        );
    }

    #[test]
    fn launchd_plist() {
        let plist = definition(None).launchd_plist(&unix("/Users/a/Library/Logs/l&g"));
        assert!(
            plist.contains("<string>/home/a b/.config/git-reflector/100%&quot;$x\\.toml</string>")
        );
        assert!(plist.contains("<string>/Users/a/Library/Logs/l&amp;g</string>"));
        assert!(plist.contains("<key>Label</key>\n    <string>git-reflector</string>"));
        assert!(plist.contains(
            "<array>\n        <string>/usr/local/bin/git-reflector</string>\n        <string>--config</string>"
        ));
    }
}
