//! A reflector the tests started: the binary, serving in a world.

/// A running reflector. It is killed when this goes.
#[derive(Debug)]
pub struct Reflector<'world> {
    /// The world it runs in.
    world: &'world crate::World,

    /// The port it serves SSH on, on 127.0.0.1 in the world.
    pub port: u16,

    /// Its configuration file, in the world.
    pub config: String,

    /// The file in the world that its log goes to.
    log: String,

    /// The process.
    process: crate::Held,
}

impl<'world> Reflector<'world> {
    /// Starts a reflector in `world` with the configuration at `config`, on a port of its own,
    /// and adds its host key to what the clients know.
    pub(crate) fn start(world: &'world crate::World, config: &str) -> Self {
        // The first reflector of a world is on the port the tests' configuration names.
        let port = match world.next() {
            0 => world.listen_port(),
            _ => world.port(),
        };
        let listen = format!("127.0.0.1:{port}");
        let host_keys = world
            .bin_with(config, &["host-key", &format!("[127.0.0.1]:{port}")])
            .ok("printing the host keys");
        let told = world
            .program("sh")
            .args(["-c", "cat >> \"$0\"", &world.at("client_known_hosts")])
            .run_with_input(&host_keys);
        assert!(
            told.success,
            "telling the clients the host key failed:\n{}",
            told.text()
        );
        let log = world.at(&format!("reflector-{port}.log"));
        // Its log goes to a file in the world, where a test reads what it has said so far.
        let serve = "exec \"$0\" --config \"$1\" serve --listen \"$2\" > \"$3\" 2>&1";
        let process = world
            .program("sh")
            .args(["-c", serve, world.bin_path(), config, &listen, &log])
            .hold();
        let reflector = Self {
            world,
            port,
            config: config.to_owned(),
            log,
            process,
        };
        assert!(
            crate::wait_for(|| world.listens(port)),
            "the reflector didn't come up:\n{}",
            reflector.log()
        );
        reflector
    }

    /// The URL clients reach it at, up to where a request path starts.
    pub fn url(&self) -> String {
        format!("ssh://git@127.0.0.1:{}", self.port)
    }

    /// Its log so far.
    pub fn log(&self) -> String {
        self.world.read(&self.log)
    }

    /// How many times it has logged the outcome of a reload.
    fn reloads(&self) -> usize {
        let log = self.log();
        log.matches("reloaded the configuration").count()
            + log.matches("keeping the one in use").count()
    }

    /// Does `change`, which changes a file the reflector goes by or tells it to load them, and
    /// waits for the reflector to load its files again.
    #[track_caller]
    pub fn reload_after(&self, change: impl FnOnce()) {
        let before = self.reloads();
        change();
        assert!(
            crate::wait_for(|| self.reloads() > before),
            "the reflector didn't reload:\n{}",
            self.log()
        );
    }

    /// Writes `text` as its configuration file and waits for it to load the file.
    #[track_caller]
    pub fn reconfigure(&self, text: &str) {
        self.reload_after(|| self.world.write(&self.config, text));
    }

    /// Runs `request`, which is to fail at `what` it is for on something about the upstream,
    /// and checks that the client is told only that the upstream couldn't be reached, while
    /// the log has `reason`.
    #[track_caller]
    pub fn upstream_refused(&self, request: &crate::Run, what: &str, reason: &str) {
        let before = self.log().len();
        let text = request.denied(what, "couldn't reach the upstream repository");
        assert!(
            !text.contains(reason),
            "{what}: the client saw the reason:\n{text}"
        );
        let log = self.log();
        let since = log.get(before..).unwrap_or_default();
        assert!(
            since.contains(reason),
            "{what}: the log doesn't say {reason:?}:\n{since}"
        );
    }

    /// Sends it the signal `name`, such as `TERM`.
    pub fn signal(&self, name: &str) {
        self.process.signal(name);
    }

    /// Whether it has ended.
    pub fn ended(&mut self) -> bool {
        self.process.ended()
    }

    /// Waits for it to end, for `limit` at most. Returns whether it did.
    pub fn ends_within(&mut self, limit: std::time::Duration) -> bool {
        self.process.ends_within(limit)
    }

    /// The entries of the audit log beside its configuration file, a JSON object each.
    pub fn audit(&self) -> Vec<String> {
        let dir = self.config.rsplit_once('/').map_or("", |(dir, _)| dir);
        let text = self.world.read(&format!("{dir}/audit.jsonl"));
        text.lines().map(str::to_owned).collect()
    }
}
