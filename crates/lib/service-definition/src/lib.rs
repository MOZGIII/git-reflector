//! The reflector as a service of the user's own service manager, in that manager's terms: the
//! text of a systemd user unit on Linux, and of a launchd agent on macOS.

/// The service's name: the systemd unit's, and the launchd agent's label.
pub const NAME: &str = "git-reflector";

/// The service manager of this platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceManager {
    /// systemd, running user units.
    Systemd,

    /// launchd, running agents in the user's session.
    Launchd,
}

impl ServiceManager {
    /// The service manager on this platform, if the reflector supports one.
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "linux") {
            Some(Self::Systemd)
        } else if cfg!(target_os = "macos") {
            Some(Self::Launchd)
        } else {
            None
        }
    }
}

/// What the service runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// The reflector's binary, as an absolute path.
    pub exe: std::path::PathBuf,

    /// The configuration file, as an absolute path.
    pub config: std::path::PathBuf,

    /// The SSH agent socket to hand the reflector, if the service manager wouldn't.
    pub agent_socket: Option<std::path::PathBuf>,

    /// How long the service manager waits for the reflector to stop before it kills it.
    pub stop_timeout: gr_nonzero_duration::NonZeroDuration,
}

impl Definition {
    /// The service's command line.
    fn args(&self) -> [String; 4] {
        [
            self.exe.display().to_string(),
            "--config".to_owned(),
            self.config.display().to_string(),
            "serve".to_owned(),
        ]
    }

    /// The systemd user unit that runs the service.
    pub fn systemd_unit(&self) -> String {
        let exec: Vec<String> = self.args().iter().map(|arg| systemd_quote(arg)).collect();
        let environment = self
            .agent_socket
            .as_ref()
            .map(|socket| {
                let assignment = format!("SSH_AUTH_SOCK={}", socket.display());
                format!("Environment={}\n", systemd_quote_value(&assignment))
            })
            .unwrap_or_default();
        let stop_timeout = self.stop_timeout.get().as_secs();
        indoc::formatdoc!(
            "
            [Unit]
            Description=git-reflector: a git proxy for git over SSH
            After=network.target

            [Service]
            ExecStart={exec}
            {environment}Restart=on-failure
            TimeoutStopSec={stop_timeout}

            [Install]
            WantedBy=default.target
            ",
            exec = exec.join(" "),
        )
    }

    /// The launchd agent that runs the service, logging to `log`.
    pub fn launchd_plist(&self, log: &std::path::Path) -> String {
        let args = self
            .args()
            .iter()
            .map(|arg| format!("<string>{}</string>", xml_escape(arg)))
            .collect::<Vec<_>>()
            .join("\n        ");
        let log = xml_escape(&log.display().to_string());
        let stop_timeout = self.stop_timeout.get().as_secs();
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
                <key>StandardOutPath</key>
                <string>{log}</string>
                <key>StandardErrorPath</key>
                <string>{log}</string>
            </dict>
            </plist>
            "#
        )
    }
}

/// `arg` as one word of a systemd command line or assignment: in double quotes, with `\`, `"`,
/// `%` and `$` escaped so systemd takes them literally.
fn systemd_quote(arg: &str) -> String {
    quote_for_systemd(arg, true)
}

/// `value` as the value of an `Environment=` assignment: as [`systemd_quote`], except that `$`
/// stays as it is, since systemd doesn't expand variables there.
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

/// `text` with the characters XML gives meaning to escaped.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    /// A definition with an odd config path.
    fn definition(agent_socket: Option<&str>) -> super::Definition {
        super::Definition {
            exe: "/usr/local/bin/git-reflector".into(),
            config: "/home/a b/.config/git-reflector/100%\"$x\\.toml".into(),
            agent_socket: agent_socket.map(Into::into),
            stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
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
            exe: "/usr/local/bin/git-reflector".into(),
            config: "/etc/git-reflector/config.toml".into(),
            agent_socket: Some("/run/user/1000/ssh-agent.socket".into()),
            stop_timeout: gr_nonzero_duration::NonZeroDuration::from_secs(75).unwrap(),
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
    fn the_whole_launchd_plist() {
        assert_eq!(
            plain_definition().launchd_plist(std::path::Path::new("/Users/a/Library/Logs/g.log")),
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
        let plist =
            definition(None).launchd_plist(std::path::Path::new("/Users/a/Library/Logs/l&g"));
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
