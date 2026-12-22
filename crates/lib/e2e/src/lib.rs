//! What the end-to-end tests stand on: the built `git-reflector` binary between stock `git` and
//! `ssh` clients and an OpenSSH server that plays the upstream, with a real `ssh-agent`.
//!
//! The tests run on the host and everything they test runs in Docker. Each test makes a
//! [`World`], which is a throwaway container of its own with the upstream, the agent, the
//! clients' keys and the binary in it, and runs every program there with `docker exec`. So any
//! test runs by itself, all of them run side by side, and nothing of the host is touched but
//! Docker.
//!
//! They are asked for with `GR_E2E=1`, as in `GR_E2E=1 cargo test -p gr-e2e`, since they need
//! Docker and take their time. Without it, or where there is no Docker, each test says so and
//! passes.

mod process;
mod reflector;

pub use self::process::{Held, Ran, Run};
pub use self::reflector::Reflector;

/// How long a test waits for something it expects before it gives up on it.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The image the worlds are containers of. Its number goes up when [`IMAGE_RECIPE`] changes.
const IMAGE: &str = "git-reflector-e2e:1";

/// How the image is made: Debian with git and OpenSSH, and the user `up`, whose shell is
/// `git-shell`, for the upstream to log in.
const IMAGE_RECIPE: &str = "\
FROM debian:trixie
RUN apt-get update -qq \\
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      git openssh-server openssh-client openssh-sftp-server ca-certificates >/dev/null \\
 && rm -rf /var/lib/apt/lists/* \\
 && mkdir -p /run/sshd /w \\
 && useradd -m -s /usr/bin/git-shell up \\
 && passwd -d up >/dev/null
";

/// The directory in a world that a test's files are in.
const DIR: &str = "/w";

/// Where the binary under test is in a world.
const BIN: &str = "/usr/local/bin/git-reflector";

/// The port the upstream's `sshd` listens on in a world, on 127.0.0.1.
pub const UPSTREAM_PORT: u16 = 2201;

/// The upstream's URL up to where the repositories' names start.
pub const UPSTREAM: &str = "ssh://up@127.0.0.1:2201/srv/git";

/// Sets a world up: the upstream's repositories and its `sshd`, the agent with two keys, one
/// the upstream lets in and one it doesn't know, and the clients' keys. It prints the two
/// fingerprints.
const SETUP: &str = r#"
set -eu
cd /w
for key in up_hostkey host_key_in_agent other_agent_key deploy alice bob rogue; do
  ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$key"
done
install -d -o up -m 700 /home/up/.ssh
{ cat host_key_in_agent.pub; echo "restrict $(cat deploy.pub)"; } > /home/up/.ssh/authorized_keys
chown up /home/up/.ssh/authorized_keys

git init -q -b main seed
git -C seed -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m init
for repository in myorg/backend myorg/docs otherorg/secret; do
  git init -q --bare -b main "/srv/git/$repository.git"
  git -C seed -c push.negotiate=false push -q "/srv/git/$repository.git" main
done
# The backend asks for signed pushes, and keeps the certificate of the last one.
git -C /srv/git/myorg/backend.git config receive.certNonceSeed e2e
printf '%s\n' '#!/bin/sh' \
  '[ -z "$GIT_PUSH_CERT" ] || git cat-file blob "$GIT_PUSH_CERT" > "$GIT_DIR/last-push-cert"' \
  > /srv/git/myorg/backend.git/hooks/pre-receive
chmod 755 /srv/git/myorg/backend.git/hooks/pre-receive
chown -R up /srv/git
printf '%s\n' 'Port 2201' 'ListenAddress 127.0.0.1' 'HostKey /w/up_hostkey' 'AllowUsers up' \
  'PasswordAuthentication no' 'AcceptEnv GIT_PROTOCOL' 'LogLevel ERROR' > up_sshd
/usr/sbin/sshd -f /w/up_sshd

eval "$(ssh-agent -s -a /w/agent.sock)" >/dev/null
ssh-add -q other_agent_key host_key_in_agent
mkdir -p reflector home-alice home-bob home-rogue
echo "[127.0.0.1]:2201 $(cut -d' ' -f1,2 up_hostkey.pub)" > reflector/known_hosts
ssh-keygen -lf host_key_in_agent.pub | cut -d' ' -f2
ssh-keygen -lf other_agent_key.pub | cut -d' ' -f2
"#;

/// Numbers the worlds of one test program, for their containers' names.
static WORLDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Whether the image is there, made on the first ask.
static IMAGE_MADE: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();

/// A throwaway container with an upstream, an agent and the keys of some clients in it:
/// everything a test needs before it starts its reflector. The container goes with it.
#[derive(Debug)]
pub struct World {
    /// The container's name.
    container: String,

    /// The fingerprint of the agent's key that the upstream lets in.
    pub agent_key: String,

    /// The fingerprint of the agent's key that the upstream doesn't know.
    pub other_agent_key: String,

    /// Numbers what the world starts, for ports and file names.
    started: std::sync::atomic::AtomicU16,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.container]);
    }
}

/// Runs `docker` with `args` to its end.
fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    std::process::Command::new("docker")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
}

/// Makes the image if it isn't there. Docker keeps it from one run to the next.
fn make_image() -> Result<(), String> {
    if docker(&["image", "inspect", IMAGE]).is_ok_and(|found| found.status.success()) {
        return Ok(());
    }
    let mut build = std::process::Command::new("docker")
        .args(["build", "-q", "-t", IMAGE, "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("running docker build: {error}"))?;
    if let Some(mut recipe) = build.stdin.take() {
        std::io::Write::write_all(&mut recipe, IMAGE_RECIPE.as_bytes())
            .map_err(|error| format!("handing docker the recipe: {error}"))?;
    }
    let built = build
        .wait_with_output()
        .map_err(|error| format!("waiting for docker build: {error}"))?;
    if built.status.success() {
        Ok(())
    } else {
        Err(format!(
            "building the image failed:\n{}",
            String::from_utf8_lossy(&built.stderr)
        ))
    }
}

/// The binary under test, on the host: the one `GIT_REFLECTOR_BIN` names, or the workspace's
/// debug build. It has to be one that runs in the image.
fn host_bin() -> std::path::PathBuf {
    match envfury::maybe::<std::path::PathBuf>("GIT_REFLECTOR_BIN") {
        Ok(Some(bin)) => bin,
        _ => std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/debug/git-reflector"),
    }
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
        if !matches!(envfury::maybe::<String>("GR_E2E"), Ok(Some(asked)) if asked == "1") {
            eprintln!("skipped: the end-to-end tests run with GR_E2E=1, in Docker");
            return None;
        }
        if !docker(&["version"]).is_ok_and(|answer| answer.status.success()) {
            eprintln!("skipped: there is no Docker to run the end-to-end tests in");
            return None;
        }
        if let Err(error) = IMAGE_MADE.get_or_init(make_image) {
            panic!("{error}");
        }
        let bin = host_bin();
        assert!(
            bin.is_file(),
            "no git-reflector binary at {}: build it, or name one in GIT_REFLECTOR_BIN",
            bin.display()
        );
        let bin = bin.canonicalize().expect("the binary's path");
        let number = WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let container = format!("gr-e2e-{}-{number}", std::process::id());
        let mount = format!("{}:{BIN}:ro", bin.display());
        // The container lasts as long as its world, and an hour at most if the test program
        // is killed before it takes the container away.
        let run = [
            "run", "-d", "--rm", "--init", "--name", &container, "-v", &mount, IMAGE, "sleep",
            "3600",
        ];
        let ran = docker(&run).expect("running docker");
        assert!(
            ran.status.success(),
            "starting a container failed:\n{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let mut world = Self {
            container,
            agent_key: String::new(),
            other_agent_key: String::new(),
            started: std::sync::atomic::AtomicU16::new(0),
        };
        let fingerprints = world.sh(SETUP).ok("setting the world up");
        let mut fingerprints = fingerprints.lines();
        world.agent_key = fingerprints.next().expect("a fingerprint").to_owned();
        world.other_agent_key = fingerprints.next().expect("a fingerprint").to_owned();
        Some(world)
    }

    /// The next number of what the world starts.
    pub(crate) fn next(&self) -> u16 {
        self.started
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// The path in the world of `name` in the directory the test's files are in.
    pub fn at(&self, name: &str) -> String {
        format!("{DIR}/{name}")
    }

    /// `program`, to be run in the world.
    pub fn program(&self, program: &str) -> Run {
        Run::new(&self.container, program)
    }

    /// `script`, to be run by `bash` in the world.
    pub fn sh(&self, script: &str) -> Run {
        self.program("bash").args(["-c", script])
    }

    /// Writes `text` to the file at `path` in the world.
    pub fn write(&self, path: &str, text: &str) {
        let ran = self
            .program("sh")
            .args(["-c", "cat > \"$0\"", path])
            .run_with_input(text);
        assert!(ran.success, "writing {path} failed:\n{}", ran.text());
    }

    /// What the file at `path` in the world holds, or nothing if there is no such file.
    pub fn read(&self, path: &str) -> String {
        self.program("cat").arg(path).run().stdout
    }

    /// Whether `test`, an expression of the shell's `test`, holds in the world.
    pub fn test(&self, test: &str) -> bool {
        self.sh(&format!("test {test}")).run().success
    }

    /// Whether something listens on `port` of 127.0.0.1 in the world.
    pub fn listens(&self, port: u16) -> bool {
        self.sh(&format!("echo > /dev/tcp/127.0.0.1/{port}"))
            .run()
            .success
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
        format!(
            r#"listen = "127.0.0.1:2222"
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
        let held = self.upload_pack(who, reflector, path).hold(self);
        assert!(
            wait_for(|| held.stdout().contains("refs/heads/main")),
            "the held fetch didn't get its refs: {}",
            held.stderr()
        );
        held
    }
}
