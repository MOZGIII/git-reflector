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
//! A test that can't run in a container, and changes the machine it runs on instead, is asked
//! for apart from the rest and from every other such test, with a word of its own: see
//! [`alters_host`].

mod container;
mod process;
mod reflector;

pub use self::container::{BIN, Container, Image, host_bin};
pub use self::process::{Held, LIMIT, Ran, Run};
pub use self::reflector::Reflector;

/// How long a test waits for something it expects before it gives up on it.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The image the worlds are containers of: Debian with git and OpenSSH, and the user `up`,
/// whose shell is `git-shell`, for the upstream to log in.
static IMAGE: Image = Image::new(
    "git-reflector-e2e",
    include_str!("../images/world.Dockerfile"),
);

/// The directory in a world that a test's files are in.
const DIR: &str = "/w";

/// The port the upstream's `sshd` listens on in a world, on 127.0.0.1.
pub const UPSTREAM_PORT: u16 = 2201;

/// The upstream's URL up to where the repositories' names start.
pub const UPSTREAM: &str = "ssh://up@127.0.0.1:2201/srv/git";

/// Sets a world up: the upstream's repositories and its `sshd`, the agent with two keys, one
/// the upstream lets in and one it doesn't know, and the clients' keys. It prints the two
/// fingerprints.
const SETUP: &str = include_str!("world-setup.sh");

/// A throwaway container with an upstream, an agent and the keys of some clients in it:
/// everything a test needs before it starts its reflector. The container goes with it.
#[derive(Debug)]
pub struct World {
    /// The container.
    container: Container,

    /// The fingerprint of the agent's key that the upstream lets in.
    pub agent_key: String,

    /// The fingerprint of the agent's key that the upstream doesn't know.
    pub other_agent_key: String,
}

/// A world is its container, with more in it: what runs in a container runs in a world.
impl std::ops::Deref for World {
    type Target = Container;

    fn deref(&self) -> &Container {
        &self.container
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
    /// Makes a world, if the tests were asked for and Docker is there; says why not otherwise,
    /// for a test to pass on.
    pub fn start() -> Option<Self> {
        let container = Container::idle(&IMAGE)?;
        let fingerprints = container.sh(SETUP).ok("setting the world up");
        let mut fingerprints = fingerprints.lines();
        Some(Self {
            agent_key: fingerprints.next().expect("a fingerprint").to_owned(),
            other_agent_key: fingerprints.next().expect("a fingerprint").to_owned(),
            container,
        })
    }

    /// The path in the world of `name` in the directory the test's files are in.
    pub fn at(&self, name: &str) -> String {
        format!("{DIR}/{name}")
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
    pub fn upstream_git(&self, name: &str, args: &[&str]) -> Run {
        self.program("git")
            .args(["-c", "safe.directory=*", "-C"])
            .arg(format!("/srv/git/{name}.git"))
            .args(args)
    }

    /// Writes the reflector's `known_hosts`, with the key `name` as the upstream's.
    pub fn write_known_hosts(&self, name: &str) {
        let line = format!("[127.0.0.1]:{UPSTREAM_PORT} {}\n", self.public_key(name));
        self.write(&self.at("reflector/known_hosts"), &line);
    }

    /// The configuration the tests start from: alice and bob, the upstream as a file system,
    /// and rules that let alice push her own branches of the backend and read the rest of
    /// `myorg`, and bob push anything to the docs.
    pub fn config(&self) -> String {
        indoc::formatdoc!(
            r#"
            listen = "127.0.0.1:2222"
            audit_log = "audit.jsonl"
            known_hosts = "known_hosts"
            agent = "/w/agent.sock"

            [identities]
            alice = ["{alice}"]
            bob = ["{bob}"]

            # The test upstream is a plain git server: a file system, with only backend.git, which git
            # also opens for backend.
            [[upstream_paths]]
            url = "ssh://up@127.0.0.1:2201/**"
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
            fallback    = [{{ agent = "{other_agent_key}" }}, {{ key_file = "/w/deploy" }}]

            [[rewrites]]
            path = "/up/*"
            url = "{UPSTREAM}/*"

            [[rewrites]]
            path = "/backend"
            url = "{UPSTREAM}/myorg/backend.git"

            [[rewrites]]
            path = "/github/*"
            url = "git@github.com:*"

            [[repositories]]
            identities = ["alice"]
            url = "{UPSTREAM}/myorg/backend"
            push = [{{ refs = ["refs/heads/agent/*"], delete = false }}]
            upstream_credential = "host-agent"

            [[repositories]]
            identities = ["alice"]
            url = "{UPSTREAM}/myorg/*"
            upstream_credential = "any-agent"

            [[repositories]]
            identities = ["bob"]
            url = "{UPSTREAM}/myorg/docs"
            push = true
            upstream_credential = "fallback"

            [[repositories]]
            identities = ["bob"]
            url = "{UPSTREAM}/otherorg/secret"
            upstream_credential = "wrong-agent"

            [[repositories]]
            identities = ["bob"]
            url = "git@github.com:torvalds/linux"
            upstream_credential = "host-agent"
            "#,
            alice = self.public_key("alice"),
            bob = self.public_key("bob"),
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
    pub fn bin_with(&self, config: &str, args: &[&str]) -> Run {
        self.program(BIN).args(["--config", config]).args(args)
    }

    /// The binary with the reflector's configuration file and `args`.
    pub fn bin(&self, args: &[&str]) -> Run {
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
    fn ssh_options(&self, who: &str) -> Vec<String> {
        vec![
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
    pub fn git(&self, who: &str, args: &[&str]) -> Run {
        let ssh = format!("ssh {}", self.ssh_options(who).join(" "));
        self.program("git")
            .env("HOME", &self.at(&format!("home-{who}")))
            .env("GIT_SSH_COMMAND", &ssh)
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
    pub fn ssh(&self, who: &str, reflector: &Reflector, args: &[&str]) -> Run {
        self.program("ssh")
            .args(self.ssh_options(who))
            .arg("-p")
            .arg(reflector.port.to_string())
            .args(args.iter().filter(|arg| arg.starts_with('-')))
            .arg("git@127.0.0.1")
            .args(args.iter().filter(|arg| !arg.starts_with('-')))
    }

    /// A bare `git-upload-pack` of `path` on `reflector` as `who`. With nothing on its input
    /// it fails once the refs are advertised, and the advertisement is what shows the request
    /// was served.
    pub fn upload_pack(&self, who: &str, reflector: &Reflector, path: &str) -> Run {
        self.ssh(who, reflector, &[&format!("git-upload-pack '{path}'")])
    }

    /// Starts a fetch of `path` on `reflector` as `who` that stays open until it is let go:
    /// upload-pack waits for the client's wants until its input closes. Returns once the
    /// upstream's refs have come through, which is when the transfer is under way.
    #[track_caller]
    pub fn hold_fetch(&self, who: &str, reflector: &Reflector, path: &str) -> Held {
        let held = self.upload_pack(who, reflector, path).hold();
        assert!(
            wait_for(|| held.stdout().contains("refs/heads/main")),
            "the held fetch didn't get its refs: {}",
            held.stderr()
        );
        held
    }
}
