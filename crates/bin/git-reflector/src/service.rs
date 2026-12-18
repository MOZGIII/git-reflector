//! Running the reflector as a service of the user's own service manager: a systemd user unit
//! on Linux, a launchd agent on macOS.

/// The service's name: the systemd unit's, and the launchd agent's label.
pub const NAME: &str = "git-reflector";

/// How long the service manager waits for the reflector to stop before it kills it:
/// [`SHUTDOWN_GRACE`](crate::SHUTDOWN_GRACE), and some time to spare.
const STOP_TIMEOUT: std::time::Duration =
    crate::SHUTDOWN_GRACE.saturating_add(std::time::Duration::from_secs(15));

/// The service manager of this platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    /// systemd, running user units.
    Systemd,

    /// launchd, running agents in the user's session.
    Launchd,
}

impl Manager {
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
pub struct Service {
    /// The reflector's binary, as an absolute path.
    pub exe: std::path::PathBuf,

    /// The configuration file, as an absolute path.
    pub config: std::path::PathBuf,

    /// The SSH agent socket to hand the reflector, if the service manager wouldn't.
    pub agent_socket: Option<std::path::PathBuf>,
}

impl Service {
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
                format!("Environment={}\n", systemd_quote(&assignment))
            })
            .unwrap_or_default();
        let stop_timeout = STOP_TIMEOUT.as_secs();
        format!(
            "[Unit]\n\
             Description=git-reflector: a git proxy for git over SSH\n\
             After=network.target\n\
             \n\
             [Service]\n\
             ExecStart={}\n\
             {environment}\
             Restart=on-failure\n\
             TimeoutStopSec={stop_timeout}\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            exec.join(" ")
        )
    }

    /// The launchd agent that runs the service, logging to `log`.
    pub fn launchd_plist(&self, log: &std::path::Path) -> String {
        let args: String = self
            .args()
            .iter()
            .map(|arg| format!("\t\t<string>{}</string>\n", xml_escape(arg)))
            .collect();
        let log = xml_escape(&log.display().to_string());
        let stop_timeout = STOP_TIMEOUT.as_secs();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
             \t<key>Label</key>\n\
             \t<string>{NAME}</string>\n\
             \t<key>ProgramArguments</key>\n\
             \t<array>\n\
             {args}\
             \t</array>\n\
             \t<key>RunAtLoad</key>\n\
             \t<true/>\n\
             \t<key>KeepAlive</key>\n\
             \t<dict>\n\
             \t\t<key>SuccessfulExit</key>\n\
             \t\t<false/>\n\
             \t</dict>\n\
             \t<key>ExitTimeOut</key>\n\
             \t<integer>{stop_timeout}</integer>\n\
             \t<key>StandardOutPath</key>\n\
             \t<string>{log}</string>\n\
             \t<key>StandardErrorPath</key>\n\
             \t<string>{log}</string>\n\
             </dict>\n\
             </plist>\n"
        )
    }
}

/// `arg` as one word of a systemd command line or assignment: in double quotes, with `\`, `"`,
/// `%` and `$` escaped so systemd takes them literally.
fn systemd_quote(arg: &str) -> String {
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    for c in arg.chars() {
        match c {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' => quoted.push_str("$$"),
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
    /// A service with an odd config path.
    fn service(agent_socket: Option<&str>) -> super::Service {
        super::Service {
            exe: "/usr/local/bin/git-reflector".into(),
            config: "/home/a b/.config/git-reflector/100%\"$x\\.toml".into(),
            agent_socket: agent_socket.map(Into::into),
        }
    }

    #[test]
    fn systemd_unit() {
        let unit = service(Some("/run/user/1000/ssh-agent.socket")).systemd_unit();
        assert!(unit.contains(
            "ExecStart=\"/usr/local/bin/git-reflector\" \"--config\" \
             \"/home/a b/.config/git-reflector/100%%\\\"$$x\\\\.toml\" \"serve\"\n"
        ));
        assert!(unit.contains("Environment=\"SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket\"\n"));
        assert!(unit.contains("TimeoutStopSec=75\n"));
        assert!(!service(None).systemd_unit().contains("Environment"));
    }

    #[test]
    fn launchd_plist() {
        let plist = service(None).launchd_plist(std::path::Path::new("/Users/a/Library/Logs/l&g"));
        assert!(
            plist.contains("<string>/home/a b/.config/git-reflector/100%&quot;$x\\.toml</string>")
        );
        assert!(plist.contains("<string>/Users/a/Library/Logs/l&amp;g</string>"));
        assert!(plist.contains("<key>Label</key>\n\t<string>git-reflector</string>"));
    }
}
