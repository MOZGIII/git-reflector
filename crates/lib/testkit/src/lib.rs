//! Tools for testing the reflector from Rust, in one process: the real server on a port of its
//! own, a fake upstream whose behaviour each test scripts, a client that sends what stock `ssh`
//! won't, builders for git's pkt-lines, and an audit log to look into.
//!
//! A test sets up a [`Scenario`]: an upstream, a reflector in front of it, and a client key the
//! reflector knows, then drives it with a [`Client`].

pub mod client;
#[cfg(unix)]
mod fake_agent;
pub mod fake_upstream;
pub mod keys;
mod memory_audit_log;
pub mod pkt;
pub mod reflector;

pub use self::client::Client;
#[cfg(unix)]
pub use self::fake_agent::FakeAgent;
pub use self::fake_upstream::FakeUpstream;
pub use self::memory_audit_log::MemoryAuditLog;
pub use self::reflector::Reflector;

/// How long a test waits for something it expects before it fails.
pub const WAIT_TIMEOUT: gr_nonzero_duration::NonZeroDuration =
    gr_nonzero_duration::NonZeroDuration::from_secs(10).unwrap();

/// A fake upstream, a reflector in front of it, and a client key the reflector knows as
/// `alice`, with the standard configuration: [`Scenario::config`].
pub struct Scenario {
    /// The upstream the reflector's rewrites lead to.
    pub upstream: FakeUpstream,

    /// The reflector, in front of `upstream`.
    pub reflector: Reflector,

    /// The key alice logs in with.
    pub alice_key: ssh_key::PrivateKey,

    /// The key the reflector logs in to the upstream with.
    pub upstream_key: ssh_key::PrivateKey,
}

impl Scenario {
    /// Starts an upstream that logs in as `login` says, answers each command as `reply` says
    /// and then runs `script`, and a reflector with the standard configuration and `rules`
    /// added to it.
    pub async fn start<Future, ScriptFn>(
        login: fake_upstream::LoginReply,
        reply: fake_upstream::ExecReply,
        rules: &str,
        script: ScriptFn,
    ) -> Self
    where
        ScriptFn: Fn(fake_upstream::RunningCommand) -> Future + Send + Sync + 'static,
        Future: std::future::Future<Output = ()> + Send + 'static,
    {
        let upstream_key = keys::generate();
        let upstream = FakeUpstream::start(login, reply, script).await;
        let alice_key = keys::generate();
        let config = Self::config(&upstream, &alice_key, rules);
        let key_files = reflector::key_files([("upstream_key", &upstream_key)]);
        let reflector = Reflector::start(&config, key_files).await;
        Self {
            upstream,
            reflector,
            alice_key,
            upstream_key,
        }
    }

    /// The standard configuration: alice may fetch from and push to every repository under
    /// `/srv/` on `upstream`, as `/up/...`, with `rules` ahead of that rule; `{upstream}` in
    /// them stands for the upstream's URL up to its path. The upstream's host key is pinned,
    /// and the reflector logs in to it with the key file `upstream_key`.
    pub fn config(upstream: &FakeUpstream, alice_key: &ssh_key::PrivateKey, rules: &str) -> String {
        let port = upstream.addr.port();
        indoc::formatdoc!(
            r#"
            [identities]
            alice = ["{alice}"]
            [upstream_credentials]
            up = [{{ key_file = "upstream_key" }}]
            [hosts."127.0.0.1:{port}"]
            keys = ["{host_key}"]
            [[upstream_paths]]
            url = "ssh://git@127.0.0.1:{port}/**"
            mode = "filesystem"
            [[rewrites]]
            path = "/up/*"
            url = "ssh://git@127.0.0.1:{port}/srv/*"
            {rules}
            [[repositories]]
            identities = ["alice"]
            url = "ssh://git@127.0.0.1:{port}/srv/*"
            push = [{{ refs = ["*"], delete = false }}]
            upstream_credential = "up"
            "#,
            alice = keys::line(alice_key.public_key()),
            host_key = keys::line(&upstream.host_key),
            rules = rules.replace("{upstream}", &format!("ssh://git@127.0.0.1:{port}")),
        )
    }

    /// Logs in as alice.
    pub async fn alice(&self) -> Client {
        Client::connect(self.reflector.addr, &self.alice_key).await
    }
}
