//! What the end-to-end tests stand on: the built `git-reflector` binary between stock `git` and
//! `ssh` clients and an OpenSSH server that plays the upstream, with a real `ssh-agent`.
//!
//! The tests run on the host and everything they test runs in Docker. Each test makes a
//! [`World`], which is a throwaway container of its own with the upstream, the agent, the
//! clients' keys and the binary in it, and runs every program there with `docker exec`. So any
//! test runs by itself, all of them run side by side, and nothing of the host is touched but
//! Docker.
//!
//! They are asked for with `GR_E2E=true`, as in `GR_E2E=true cargo test`, since they need Docker
//! and take their time. Without it, or where there is no Docker, each test says so and passes.
//! What they test is the workspace's debug build of the binary, which they build anew first,
//! or the binary `GIT_REFLECTOR_BIN` names.
//!
//! Where there is no Docker, or where the binary is one that runs on the host and in no
//! container, such as a build for macOS, the tests that need a world and nothing else can have
//! it on the host itself: `GR_E2E_ON_HOST=true`. Such a world is a directory of its own under
//! `/tmp`, with everything of the test in it; its upstream is an `sshd` the test starts as the
//! user who runs it, without root, on a port of its own on 127.0.0.1, which lets in only the
//! keys the test made, each for git and nothing else; and the directory and the processes go
//! when the test ends. Nothing of the system's is used or changed, and nothing of the user's
//! is read: not their agent, their keys, or their settings for ssh and git.
//!
//! A test that can't run in a container, and changes the machine it runs on instead, is asked
//! for apart from the rest and from every other such test, with a word of its own: see
//! [`alters_host`].

pub mod container;
pub mod process;
mod reflector;
pub mod site;

pub use self::container::Container;
pub use self::reflector::Reflector;
pub use self::site::Site;

/// How long a test waits for something it expects before it gives up on it.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The image the worlds that are in containers are containers of.
static IMAGE: crate::container::Image = crate::container::Image::new(
    "git-reflector-e2e",
    include_str!("../images/world.Dockerfile"),
);

/// What asks for the tests that run in Docker.
const IN_DOCKER: &str = "GR_E2E";

/// What asks for the tests that need a world and nothing else to have it on the host.
const ON_HOST: &str = "GR_E2E_ON_HOST";

/// The script that sets a world up in a container.
const SETUP: &str = include_str!("world-setup.sh");

/// Sets the same up on the host, in the directory `$W` and nowhere else.
const HOST_SETUP: &str = include_str!("host-world-setup.sh");

/// Stands by a world on the host, and takes it away if its test goes without doing so.
const HOST_WATCH: &str = include_str!("host-world-watch.sh");

/// Numbers the worlds this test program has on the host, for their directories.
static HOST_WORLDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// An upstream, an agent and the keys of some clients, in a throwaway container or in a
/// directory of the host: everything a test needs before it starts its reflector. It all goes
/// with the world.
#[derive(Debug)]
pub struct World {
    /// Where the world is.
    home: Home,

    /// The directory the test's files are in.
    dir: String,

    /// The binary under test, as the world has it.
    bin: String,

    /// The user the upstream logs in.
    upstream_user: String,

    /// The port the upstream's `sshd` listens on, on 127.0.0.1.
    pub upstream_port: Port,

    /// The directory the upstream's repositories are in.
    repositories: String,

    /// The port the configuration the tests start from has the reflector listen on, which is
    /// the one the world's first reflector gets.
    listen_port: Port,

    /// A port for a reflector's metrics, on 127.0.0.1.
    pub metrics_port: Port,

    /// The fingerprint of the agent's key that the upstream lets in.
    pub agent_key: String,

    /// The fingerprint of the agent's key that the upstream doesn't know.
    pub other_agent_key: String,

    /// Whether the world's first reflector is still to be started.
    first_reflector: std::sync::atomic::AtomicBool,
}

/// Where a world is.
#[derive(Debug)]
enum Home {
    /// In a container, which goes with the world.
    Container(Container),

    /// On the host, in the world's directory.
    Host(HostWorld),
}

/// What a world on the host has there: its directory, and the programs it started. They go
/// with it: the programs are ended, and the directory is taken away.
#[derive(Debug)]
struct HostWorld {
    /// The host as a place programs run in, with the world's directory for all of theirs.
    site: Site,

    /// The world's directory.
    dir: String,

    /// The upstream's `sshd` and the agent.
    daemons: Vec<crate::process::Handle>,
}

impl Drop for HostWorld {
    fn drop(&mut self) {
        for daemon in &mut self.daemons {
            daemon.kill();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Which of the end-to-end tests were asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// None.
    Nothing,

    /// Those that run in Docker.
    InDocker,

    /// Those that need a world and nothing else, with it on the host.
    OnHost,
}

/// Which of the end-to-end tests were asked for, as the environment said when it was first
/// looked at.
#[track_caller]
fn asked() -> Asked {
    static ASKED: std::sync::OnceLock<Asked> = std::sync::OnceLock::new();
    *ASKED.get_or_init(|| match (flag(IN_DOCKER), flag(ON_HOST)) {
        (true, true) => panic!(
            "{IN_DOCKER} and {ON_HOST} are both on: the tests run in Docker or on the host, and \
             it has to be said which"
        ),
        (true, false) => Asked::InDocker,
        (false, true) => Asked::OnHost,
        (false, false) => Asked::Nothing,
    })
}

/// A world is a site, with more in it: what a test does at a site, it does in a world.
impl std::ops::Deref for World {
    type Target = Site;

    fn deref(&self) -> &Site {
        match &self.home {
            Home::Container(container) => container,
            Home::Host(host) => &host.site,
        }
    }
}

/// A TCP port on 127.0.0.1: a number that is one, and not any number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port(std::num::NonZeroU16);

impl Port {
    /// The port of this number, which isn't 0.
    pub const fn new(number: u16) -> Self {
        Self(std::num::NonZeroU16::new(number).expect("a port is not 0"))
    }

    /// Its number, for what takes a port as one.
    pub const fn number(self) -> u16 {
        self.0.get()
    }

    /// The port `places` after this one.
    fn after(self, places: u16) -> Self {
        Self(self.0.checked_add(places).expect("a port there is"))
    }
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A port on 127.0.0.1 of the host that nothing listens on right now, and that no world of
/// this test program was given before.
fn free_port() -> Port {
    static GIVEN: std::sync::Mutex<std::collections::BTreeSet<Port>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut given = GIVEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("binding a free port");
        let port = Port::new(listener.local_addr().expect("the port's address").port());
        if given.insert(port) {
            return port;
        }
    }
}

/// Whether the environment variable `name`, a switch, is on: `true` is, and `false` or none
/// isn't. Anything else is a mistake, and is said to be one: a switch is never on for being
/// there.
#[track_caller]
pub fn flag(name: &'static str) -> bool {
    match envfury::maybe::<bool>(name) {
        Ok(on) => on.unwrap_or(false),
        Err(error) => panic!("{name} is to be `true` or `false`: {error}"),
    }
}

/// Whether a test that changes the machine it runs on was asked for, which it is with the
/// environment variable `asked_with` set to `true`; says that it wasn't otherwise, for the test
/// to pass on.
///
/// Such a test installs or starts something on the host itself, where no container can stand
/// in for it, such as a service of the logged-in user. Each has a variable of its own, named
/// after what it does, as in `GR_E2E_LAUNCHD_SERVICE`: `GR_E2E=true` asks for none of them, and
/// asking for one asks for no other, so nobody gets their machine changed in a way they didn't
/// name.
pub fn alters_host(asked_with: &'static str) -> bool {
    let asked = flag(asked_with);
    if !asked {
        eprintln!(
            "skipped: this test changes the machine it runs on, and runs with {asked_with}=true"
        );
    }
    asked
}

/// Waits for `done` to say yes, for [`WAIT`] at most. Returns whether it did.
pub fn wait_for(done: impl FnMut() -> bool) -> bool {
    wait_up_to(WAIT, done)
}

/// Waits for `done` to say yes, for `limit` at most. Returns whether it did.
pub fn wait_up_to(limit: std::time::Duration, mut done: impl FnMut() -> bool) -> bool {
    let started = std::time::Instant::now();
    loop {
        if done() {
            return true;
        }
        if started.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

impl World {
    /// Makes a world, if the tests were asked for: in a container with `GR_E2E=true`, where
    /// Docker is there, or on the host with `GR_E2E_ON_HOST=true`. Says why not otherwise, for
    /// a test to pass on.
    pub fn start() -> Option<Self> {
        match asked() {
            Asked::OnHost => Some(Self::on_host()),
            // Says so itself where it has nothing to run in.
            Asked::InDocker | Asked::Nothing => Self::in_container(),
        }
    }

    /// Makes a world in a container, if the tests were asked for and Docker is there.
    fn in_container() -> Option<Self> {
        let container = Container::idle(&IMAGE)?;
        let fingerprints = container.sh(SETUP).ok("setting the world up");
        let mut fingerprints = fingerprints.lines();
        Some(Self {
            dir: "/w".to_owned(),
            bin: crate::container::BIN.to_owned(),
            upstream_user: "up".to_owned(),
            upstream_port: Port::new(2201),
            repositories: "/srv/git".to_owned(),
            listen_port: Port::new(2222),
            metrics_port: Port::new(9464),
            agent_key: fingerprints.next().expect("a fingerprint").to_owned(),
            other_agent_key: fingerprints.next().expect("a fingerprint").to_owned(),
            first_reflector: std::sync::atomic::AtomicBool::new(true),
            home: Home::Container(container),
        })
    }

    /// Makes a world on the host, in a directory of its own.
    fn on_host() -> Self {
        let bin = crate::container::host_bin()
            .canonicalize()
            .expect("the binary's path");
        let number = HOST_WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // A short path: the agent's and the control API's sockets go under it, and a socket's
        // path has to fit in about a hundred bytes.
        let dir = format!("/tmp/gr-e2e-{}-{number}", std::process::id());
        // Made here, for the user alone, and never taken over: a directory of that name that
        // is there already is somebody else's, and the keys the upstream lets in go in it.
        #[cfg_attr(
            not(unix),
            expect(unused_mut, reason = "only Unix has a mode to make it with")
        )]
        let mut made = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut made, 0o700);
        if let Err(error) = made.create(&dir) {
            panic!("making the world's directory {dir}, which is to be new: {error}");
        }
        // Whole, with symlinks followed, as the reflector names its files.
        let dir = std::path::Path::new(&dir)
            .canonicalize()
            .expect("the world's directory")
            .display()
            .to_string();
        // From here on the directory, and what is started in it, goes with this.
        let mut host = HostWorld {
            site: Site::host_in(&dir),
            dir: dir.clone(),
            daemons: Vec::new(),
        };
        std::fs::create_dir(format!("{dir}/home")).expect("making the programs' home");
        let site = &host.site;
        let user = site
            .program("id")
            .arg("-un")
            .ok("asking who runs the tests");
        let upstream_port = free_port();
        let fingerprints = site
            .sh(HOST_SETUP)
            .env("W", &dir)
            .env("PORT", &upstream_port.to_string())
            .ok("setting the world up on the host");
        let mut fingerprints = fingerprints.lines();
        let agent_key = fingerprints.next().expect("a fingerprint").to_owned();
        let other_agent_key = fingerprints.next().expect("a fingerprint").to_owned();

        // The upstream's sshd and the agent run as programs of the test's own, not as daemons
        // of their own: what ends the test from a terminal ends them with it.
        let sshd = site
            .sh("exec \"$(command -v sshd || echo /usr/sbin/sshd)\" -D -e -f \"$0\"")
            .arg(format!("{dir}/up_sshd"))
            .hold();
        let agent_socket = format!("{dir}/agent.sock");
        let agent = site
            .program("ssh-agent")
            .args(["-D", "-a", &agent_socket])
            .hold();
        // And if the test is killed outright, what stands by takes the world away.
        site.program("sh")
            .args([
                "-c",
                "\"$@\" </dev/null >/dev/null 2>&1 &",
                "sh",
                "sh",
                "-c",
                HOST_WATCH,
            ])
            .args(["sh", &std::process::id().to_string(), &dir])
            .ok("starting what stands by the world");
        host.daemons.extend([sshd, agent]);
        let site = &host.site;
        assert!(
            wait_for(|| site.listens(upstream_port)),
            "the upstream's sshd didn't come up:\n{}",
            host.daemons[0].stderr()
        );
        assert!(
            wait_for(|| site.test(&format!("-S {agent_socket}"))),
            "the agent didn't come up"
        );
        site.sh("cd \"$0\" && ssh-add -q other_agent_key host_key_in_agent")
            .arg(&dir)
            .env("SSH_AUTH_SOCK", &agent_socket)
            .ok("giving the agent its keys");
        Self {
            repositories: format!("{dir}/git"),
            bin: bin.display().to_string(),
            upstream_user: user.trim().to_owned(),
            upstream_port,
            listen_port: free_port(),
            metrics_port: free_port(),
            agent_key,
            other_agent_key,
            first_reflector: std::sync::atomic::AtomicBool::new(true),
            home: Home::Host(host),
            dir,
        }
    }

    /// The path in the world of `name` in the directory the test's files are in.
    pub fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.dir)
    }

    /// The upstream's URL up to where the repositories' names start.
    pub fn upstream(&self) -> String {
        format!(
            "ssh://{}@127.0.0.1:{}{}",
            self.upstream_user, self.upstream_port, self.repositories
        )
    }

    /// The path in the world of `file` in the upstream repository `name`, such as
    /// `myorg/backend`.
    pub fn in_repository(&self, name: &str, file: &str) -> String {
        format!("{}/{name}.git/{file}", self.repositories)
    }

    /// A port on 127.0.0.1 of the world for the reflector the test starts next: the one the
    /// configuration the tests start from names for the world's first, and one nothing
    /// listens on for each after it.
    pub(crate) fn reflector_port(&self) -> Port {
        let first = self
            .first_reflector
            .swap(false, std::sync::atomic::Ordering::Relaxed);
        match (&self.home, first) {
            (_, true) => self.listen_port,
            // A container has its ports to itself.
            (Home::Container(container), false) => Port::new(2223).after(container.next()),
            (Home::Host(_), false) => free_port(),
        }
    }

    /// Makes an Ed25519 key pair at `name` and `name.pub` in the test's directory, with `name`
    /// as its comment.
    pub fn make_key(&self, name: &str) {
        self.program("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(self.at(name))
            .ok("making a key");
    }

    /// The public key `name`, as configuration files and `known_hosts` spell one:
    /// `<algorithm> <base64>`.
    pub fn public_key(&self, name: &str) -> String {
        let text = self.read(&self.at(&format!("{name}.pub")));
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `git` with `args` in the upstream repository `name`, such as `myorg/backend`.
    pub fn upstream_git(&self, name: &str, args: &[&str]) -> crate::process::Command {
        self.program("git")
            .args(["-c", "safe.directory=*", "-C"])
            .arg(format!("{}/{name}.git", self.repositories))
            .args(args)
    }

    /// Writes the reflector's `known_hosts`, with the key `name` as the upstream's.
    pub fn write_known_hosts(&self, name: &str) {
        let line = format!(
            "[127.0.0.1]:{} {}\n",
            self.upstream_port,
            self.public_key(name)
        );
        self.write(&self.at("reflector/known_hosts"), &line);
    }

    /// The configuration the tests start from: alice and bob, the upstream as a file system,
    /// and rules that let alice push her own branches of the backend and read the rest of
    /// `myorg`, and bob push anything to the docs.
    pub fn config(&self) -> String {
        indoc::formatdoc!(
            r#"
            listen = "127.0.0.1:{listen}"
            audit_log = "audit.jsonl"
            known_hosts = "known_hosts"
            agent = "{agent}"

            [identities]
            alice = ["{alice}"]
            bob = ["{bob}"]

            # The test upstream is a plain git server: a file system, with only backend.git, which git
            # also opens for backend.
            [[upstream_paths]]
            url = "ssh://{user}@127.0.0.1:{port}/**"
            mode = "filesystem"

            [[upstream_paths]]
            url = "git@github.com:**"
            mode = "forge"

            # Its host key is pinned here by some tests.
            [hosts."127.0.0.1"]

            [upstream_credentials]
            host-agent  = [{{ agent = "{agent_key}" }}]
            wrong-agent = [{{ agent = "{other_agent_key}" }}]
            any-agent   = [{{ agent = "*" }}]
            fallback    = [{{ agent = "{other_agent_key}" }}, {{ key_file = "{deploy}" }}]

            [[rewrites]]
            path = "/up/*"
            url = "{up}/*"

            [[rewrites]]
            path = "/backend"
            url = "{up}/myorg/backend.git"

            [[rewrites]]
            path = "/github/*"
            url = "git@github.com:*"

            [[repositories]]
            identities = ["alice"]
            url = "{up}/myorg/backend"
            push = [
              {{ refs = ["refs/heads/agent/frozen"], readonly = true }},
              {{ refs = ["refs/heads/agent/*"], delete = false }},
            ]
            upstream_credential = "host-agent"

            [[repositories]]
            identities = ["alice"]
            url = "{up}/myorg/*"
            upstream_credential = "any-agent"

            [[repositories]]
            identities = ["bob"]
            url = "{up}/myorg/docs"
            push = true
            upstream_credential = "fallback"

            [[repositories]]
            identities = ["bob"]
            url = "{up}/otherorg/secret"
            upstream_credential = "wrong-agent"

            [[repositories]]
            identities = ["bob"]
            url = "git@github.com:torvalds/linux"
            upstream_credential = "host-agent"
            "#,
            alice = self.public_key("alice"),
            bob = self.public_key("bob"),
            listen = self.listen_port,
            agent = self.at("agent.sock"),
            user = self.upstream_user,
            port = self.upstream_port,
            deploy = self.at("deploy"),
            up = self.upstream(),
            agent_key = self.agent_key,
            other_agent_key = self.other_agent_key,
        )
    }

    /// The reflector's configuration file, in the world.
    pub fn config_path(&self) -> String {
        self.at("reflector/config.toml")
    }

    /// Writes `text` as the reflector's configuration file.
    pub fn write_config(&self, text: &str) {
        self.write(&self.config_path(), text);
    }

    /// The binary with the configuration at `config` and `args`.
    pub fn bin_with(&self, config: &str, args: &[&str]) -> crate::process::Command {
        self.program(&self.bin)
            .args(["--config", config])
            .args(args)
    }

    /// The binary with the reflector's configuration file and `args`.
    pub fn bin(&self, args: &[&str]) -> crate::process::Command {
        self.bin_with(&self.config_path(), args)
    }

    /// Writes the configuration the tests start from and starts a reflector with it.
    pub fn reflector(&self) -> Reflector<'_> {
        self.write_config(&self.config());
        self.serve(&self.config_path())
    }

    /// Starts a reflector with the configuration at `config`, on a port of its own, and tells
    /// the clients its host key.
    pub fn serve(&self, config: &str) -> Reflector<'_> {
        Reflector::start(self, config)
    }

    /// The options every client `ssh` runs with as `who`: that key and no other, and the
    /// reflectors' host keys.
    pub fn ssh_options(&self, who: &str) -> Vec<String> {
        vec![
            // Nothing of the user's own: not their settings for ssh, and not their agent.
            "-F".to_owned(),
            "/dev/null".to_owned(),
            "-o".to_owned(),
            "IdentityAgent=none".to_owned(),
            "-o".to_owned(),
            "GlobalKnownHostsFile=/dev/null".to_owned(),
            "-i".to_owned(),
            self.at(who),
            "-o".to_owned(),
            "IdentitiesOnly=yes".to_owned(),
            "-o".to_owned(),
            format!("UserKnownHostsFile={}", self.at("client_known_hosts")),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
        ]
    }

    /// Stock `git` with `args` as the client `who`, whose `ssh` logs in with `who`'s key.
    pub fn git(&self, who: &str, args: &[&str]) -> crate::process::Command {
        let ssh = format!("ssh {}", self.ssh_options(who).join(" "));
        self.program("git")
            .env("HOME", &self.at(&format!("home-{who}")))
            .env("GIT_SSH_COMMAND", &ssh)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=client",
                "-c",
                "user.email=client@example.com",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
    }

    /// Stock `ssh` to `reflector` as the client `who`. Of `args`, those that start with `-` go
    /// before the host, as options, and the rest after it, as the command.
    pub fn ssh(&self, who: &str, reflector: &Reflector, args: &[&str]) -> crate::process::Command {
        self.program("ssh")
            .args(self.ssh_options(who))
            .arg("-p")
            .arg(reflector.port.to_string())
            .args(args.iter().filter(|arg| arg.starts_with('-')))
            .arg("git@127.0.0.1")
            .args(args.iter().filter(|arg| !arg.starts_with('-')))
    }

    /// Stock `ssh` straight to the upstream, not through a reflector, logging in with the key
    /// `key` and asking for `command`, or for a shell if there is none.
    pub fn upstream_ssh(&self, key: &str, command: &[&str]) -> crate::process::Command {
        self.program("ssh")
            .args([
                "-F",
                "/dev/null",
                "-o",
                "IdentityAgent=none",
                "-o",
                "IdentitiesOnly=yes",
            ])
            .args([
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
            ])
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                self.at("reflector/known_hosts")
            ))
            .arg("-i")
            .arg(self.at(key))
            .arg("-p")
            .arg(self.upstream_port.to_string())
            .arg(format!("{}@127.0.0.1", self.upstream_user))
            .args(command)
    }

    /// A bare `git-upload-pack` of `path` on `reflector` as `who`. With nothing on its input
    /// it fails once the refs are advertised, and the advertisement is what shows the request
    /// was served.
    pub fn upload_pack(
        &self,
        who: &str,
        reflector: &Reflector,
        path: &str,
    ) -> crate::process::Command {
        self.ssh(who, reflector, &[&format!("git-upload-pack '{path}'")])
    }

    /// Starts a fetch of `path` on `reflector` as `who` that stays open until it is let go:
    /// upload-pack waits for the client's wants until its input closes. Returns once the
    /// upstream's refs have come through, which is when the transfer is under way.
    #[track_caller]
    pub fn hold_fetch(
        &self,
        who: &str,
        reflector: &Reflector,
        path: &str,
    ) -> crate::process::Handle {
        let held = self.upload_pack(who, reflector, path).hold();
        assert!(
            wait_for(|| held.stdout().contains("refs/heads/main")),
            "the held fetch didn't get its refs: {}",
            held.stderr()
        );
        held
    }
}
