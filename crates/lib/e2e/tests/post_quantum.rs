//! Post-quantum interop with OpenSSH 10.6 or later, both ways: stock `ssh` and `git` log in to
//! the reflector with ML-DSA keys, and the reflector logs in to a stock `sshd` with them, from
//! a key file and from a stock `ssh-agent`. Every hop uses a post-quantum hybrid key exchange,
//! and `sshd`, which warns about any other, doesn't warn.

/// Debian sid, whose OpenSSH is 10.6 or later, with git and the user `up`, whose shell is
/// `git-shell`, for the upstream to log in.
static IMAGE: gr_e2e::Image = gr_e2e::Image::new(
    "git-reflector-e2e-post-quantum",
    include_str!("../images/post-quantum.Dockerfile"),
);

/// Sets the container up: an upstream `sshd` with an ML-DSA host key that lets in two ML-DSA
/// keys, one the reflector has in a file and one an agent holds; and a reflector with an
/// ML-DSA host key only, for a client whose key is ML-DSA. It prints the fingerprints of the
/// key in the file and of the agent's.
const SETUP: &str = include_str!("post-quantum-setup.sh");

/// The client's `ssh` to the reflector, with stock settings: nothing here names an algorithm.
const SSH: &str = "ssh -i /w/client -o IdentitiesOnly=yes -o UserKnownHostsFile=/w/known_hosts \
                   -o BatchMode=yes -p 2222";

/// A container that is set up, and the fingerprints of the reflector's two upstream keys.
struct Setup {
    /// The container.
    container: gr_e2e::Container,

    /// The fingerprint of the key the reflector has in a file.
    key_file: String,

    /// The fingerprint of the key the agent holds.
    agent_key: String,
}

/// Starts a container and sets it up, if the tests are to run.
fn start() -> Option<Setup> {
    let container = gr_e2e::Container::idle(&IMAGE)?;
    let fingerprints = container.sh(SETUP).ok("setting the container up");
    let mut fingerprints = fingerprints.lines();
    Some(Setup {
        key_file: fingerprints.next().expect("a fingerprint").to_owned(),
        agent_key: fingerprints.next().expect("a fingerprint").to_owned(),
        container,
    })
}

impl Setup {
    /// Fetches the refs of `repository` through the reflector with stock `git`, and checks
    /// that the upstream's `sshd` let the reflector in with the ML-DSA key `fingerprint`, and
    /// has nothing to say about its key exchange.
    #[track_caller]
    fn fetch_logs_in_with(&self, repository: &str, fingerprint: &str) {
        let url = format!("ssh://git@127.0.0.1:2222/up/{repository}");
        let refs = self
            .container
            .program("git")
            .args(["ls-remote", &url])
            .env("GIT_SSH_COMMAND", SSH)
            .ok("a fetch through the reflector");
        assert!(refs.contains("refs/heads/main"), "{refs}");
        let log = self.container.read("/w/up_sshd.log");
        let accepted = log.lines().any(|line| {
            line.contains("Accepted publickey for up")
                && line.contains(&format!("MLDSA44-ED25519 {fingerprint}"))
        });
        assert!(
            accepted,
            "sshd has no ML-DSA login with {fingerprint}:\n{log}"
        );
        assert!(
            !log.to_lowercase().contains("post-quantum"),
            "sshd warns about the reflector's key exchange:\n{log}"
        );
    }
}

#[test]
fn stock_ssh_logs_in_with_an_ml_dsa_key_over_ml_kem() {
    let Some(setup) = start() else {
        return;
    };
    let ssh = |options: &str| {
        let ran = setup
            .container
            .sh(&format!("{SSH} {options} git@127.0.0.1"))
            .run();
        ran.text()
    };
    let verbose = ssh("-v");
    assert!(
        verbose.contains("hi alice, you are logged in"),
        "ssh didn't check the reflector's ML-DSA host key and log in with an ML-DSA key:\n{verbose}"
    );
    assert!(
        verbose.contains("kex: algorithm: mlkem768x25519-sha256"),
        "ssh and the reflector didn't agree on ML-KEM:\n{verbose}"
    );
    let older = ssh("-o KexAlgorithms=sntrup761x25519-sha512");
    assert!(
        older.contains("hi alice"),
        "the reflector didn't take sntrup761x25519 from an older client:\n{older}"
    );
}

#[test]
fn the_reflector_logs_in_upstream_with_an_ml_dsa_key_file() {
    let Some(setup) = start() else {
        return;
    };
    setup.fetch_logs_in_with("repo.git", &setup.key_file);
}

#[test]
fn the_reflector_logs_in_upstream_with_an_ml_dsa_key_of_the_agent() {
    let Some(setup) = start() else {
        return;
    };
    let listed = setup
        .container
        .program(gr_e2e::BIN)
        .args(["-c", "/w/reflector/config.toml", "agent-keys"])
        .run();
    assert!(
        listed.text().contains(&setup.agent_key),
        "agent-keys doesn't list the agent's ML-DSA key:\n{}",
        listed.text()
    );
    setup.fetch_logs_in_with("agent.git", &setup.agent_key);
}
