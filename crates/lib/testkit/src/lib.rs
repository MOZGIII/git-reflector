//! Tools for testing the reflector from Rust, in one process: the real server on a port of its
//! own, a fake upstream whose behaviour each test scripts, a client that sends what stock `ssh`
//! won't, builders for git's pkt-lines, and an audit log to look into.
//!
//! A test sets up a [`Scenario`]: an upstream, a reflector in front of it, and a client key the
//! reflector knows, then drives it with a [`Client`].

#[cfg(unix)]
pub mod agent;
pub mod audit;
pub mod client;
pub mod keys;
pub mod pkt;
pub mod reflector;
pub mod upstream;

#[cfg(unix)]
pub use self::agent::FakeAgent;
pub use self::audit::MemoryAudit;
pub use self::client::{Client, Output};
pub use self::reflector::Reflector;
pub use self::upstream::{Exec, ExecReply, FakeUpstream, Login};

/// How long a test waits for something it expects before it fails.
pub const PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);

/// A fake upstream, a reflector in front of it, and a client key the reflector knows as
/// `alice`, with the standard configuration: [`Scenario::config`].
pub struct Scenario {
    /// The upstream.
    pub upstream: FakeUpstream,

    /// The reflector.
    pub reflector: Reflector,

    /// The key alice logs in with.
    pub alice: ssh_key::PrivateKey,

    /// The key the reflector logs in to the upstream with.
    pub upstream_key: ssh_key::PrivateKey,
}

impl Scenario {
    /// Starts an upstream that logs in as `login` says, answers each command as `reply` says
    /// and then runs `script`, and a reflector with the standard configuration and `rules`
    /// added to it.
    pub async fn start<F, S>(login: Login, reply: ExecReply, rules: &str, script: S) -> Self
    where
        S: Fn(Exec) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let upstream_key = keys::generate();
        let upstream = FakeUpstream::start(login, reply, script).await;
        let alice = keys::generate();
        let config = Self::config(&upstream, &alice, rules);
        let key_files = reflector::key_files([("upstream_key", &upstream_key)]);
        let reflector = Reflector::start(&config, key_files).await;
        Self {
            upstream,
            reflector,
            alice,
            upstream_key,
        }
    }

    /// The standard configuration: alice may fetch from and push to every repository under
    /// `/srv/` on `upstream`, as `/up/...`, with `rules` added at the end. The upstream's host
    /// key is pinned, and the reflector logs in to it with the key file `upstream_key`.
    pub fn config(upstream: &FakeUpstream, alice: &ssh_key::PrivateKey, rules: &str) -> String {
        let port = upstream.addr.port();
        format!(
            "[identities]\n\
             alice = [\"{alice}\"]\n\
             [upstream_credentials]\n\
             up = [{{ key_file = \"upstream_key\" }}]\n\
             [hosts.\"127.0.0.1:{port}\"]\n\
             git_suffix = \"ignored\"\n\
             keys = [\"{host_key}\"]\n\
             [[rewrites]]\n\
             path = \"/up/*\"\n\
             url = \"ssh://git@127.0.0.1:{port}/srv/*\"\n\
             {rules}\n\
             [[repositories]]\n\
             identities = [\"alice\"]\n\
             url = \"ssh://git@127.0.0.1:{port}/srv/*\"\n\
             allow = \"rw\"\n\
             upstream_credential = \"up\"\n",
            alice = keys::line(alice.public_key()),
            host_key = keys::line(&upstream.host_key),
        )
    }

    /// Logs in as alice.
    pub async fn alice(&self) -> Client {
        Client::connect(self.reflector.addr, &self.alice).await
    }
}
