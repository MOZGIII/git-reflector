//! Programs the tests run in a container: to their end, or held open.

/// How long a program that is run to its end may take.
pub const LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Numbers the programs this test program has left running, for the files that have their
/// process ids.
static HELD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// What a program writes to one of its outputs, kept as it comes.
type Kept = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;

/// Keeps what comes on `stream`, read on a thread of its own, until the stream ends.
fn keep(stream: Option<Box<dyn std::io::Read + Send>>) -> Kept {
    let kept = Kept::default();
    let Some(mut stream) = stream else {
        return kept;
    };
    let into = std::sync::Arc::clone(&kept);
    std::thread::spawn(move || {
        let mut chunk = [0_u8; 4096];
        while let Ok(read @ 1..) = std::io::Read::read(&mut stream, &mut chunk) {
            into.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(&chunk[..read]);
        }
    });
    kept
}

/// A program about to be run in a world, and what a test does with it.
#[derive(Debug, Clone)]
pub struct Run {
    /// The world's container.
    container: String,

    /// What is set in its environment.
    env: Vec<(String, String)>,

    /// The program and its arguments.
    args: Vec<String>,
}

/// What a program that ran to its end left.
#[derive(Debug, Clone)]
pub struct Ran {
    /// Whether it exited with success.
    pub success: bool,

    /// What it wrote to its standard output.
    pub stdout: String,

    /// What it wrote to its standard error.
    pub stderr: String,
}

impl Ran {
    /// Everything it wrote, its standard output first.
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

impl Run {
    /// `program` in `container`, with no arguments yet.
    pub(crate) fn new(container: &str, program: &str) -> Self {
        Self {
            container: container.to_owned(),
            env: Vec::new(),
            args: vec![program.to_owned()],
        }
    }

    /// With `arg` after the arguments so far.
    #[must_use]
    pub fn arg(mut self, arg: impl AsRef<str>) -> Self {
        self.args.push(arg.as_ref().to_owned());
        self
    }

    /// With `args` after the arguments so far.
    #[must_use]
    pub fn args<Arg: AsRef<str>>(mut self, args: impl IntoIterator<Item = Arg>) -> Self {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
        self
    }

    /// With `key` set to `value` in its environment.
    #[must_use]
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.to_owned(), value.to_owned()));
        self
    }

    /// The `docker exec` that runs it, with its input open.
    fn command(&self) -> std::process::Command {
        let mut command = std::process::Command::new("docker");
        command.args(["exec", "-i"]);
        for (key, value) in &self.env {
            command.arg("-e").arg(format!("{key}={value}"));
        }
        command.arg(&self.container).args(&self.args);
        command
    }

    /// Runs it to its end, with nothing on its input.
    #[track_caller]
    pub fn run(&self) -> Ran {
        self.run_with_input("")
    }

    /// Runs it to its end with `input` on its input. A program that takes longer than
    /// [`LIMIT`] is given up on, and the test with it: none of them is to take that long, and
    /// one that hangs would hold its test, and its container, for good.
    #[track_caller]
    pub fn run_with_input(&self, input: &str) -> Ran {
        let mut child = self
            .command()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("running docker exec");
        if let Some(mut stdin) = child.stdin.take() {
            // A program that ends without reading its input is fine.
            let _ = std::io::Write::write_all(&mut stdin, input.as_bytes());
        }
        let stdout = keep(child.stdout.take().map(|out| Box::new(out) as _));
        let stderr = keep(child.stderr.take().map(|err| Box::new(err) as _));
        let mut status = None;
        crate::wait_up_to(LIMIT, || {
            status = child.try_wait().ok().flatten();
            status.is_some()
        });
        let Some(status) = status else {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "{:?} didn't end within {LIMIT:?}:\n{}{}",
                self.args,
                Held::text(&stdout),
                Held::text(&stderr)
            );
        };
        // What it wrote last is read a moment after it has ended.
        let read = || (Held::text(&stdout), Held::text(&stderr));
        let mut written = read();
        crate::wait_up_to(std::time::Duration::from_secs(1), || {
            let again = read();
            let settled = again == written;
            written = again;
            settled
        });
        Ran {
            success: status.success(),
            stdout: written.0,
            stderr: written.1,
        }
    }

    /// Runs it to its end, which is to be a success at `what` it is for. Returns what it wrote
    /// to its standard output.
    #[track_caller]
    pub fn ok(&self, what: &str) -> String {
        let ran = self.run();
        assert!(ran.success, "{what} failed:\n{}", ran.text());
        ran.stdout
    }

    /// Runs it to its end, which is to be a failure at `what` it is for, one that says
    /// `pattern`. Returns everything it wrote.
    #[track_caller]
    pub fn denied(&self, what: &str, pattern: &str) -> String {
        let ran = self.run();
        let text = ran.text();
        assert!(!ran.success, "{what} succeeded, and wasn't to:\n{text}");
        assert!(
            text.contains(pattern),
            "{what} failed without saying {pattern:?}:\n{text}"
        );
        text
    }

    /// Starts it and leaves it running, with its input open and what it writes kept.
    pub fn hold(&self) -> Held {
        // The program's process id in the container is kept in a file, for signals to reach
        // it: a signal to `docker exec` on the host doesn't.
        let number = HELD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid_file = format!("/tmp/held-{}-{number}.pid", std::process::id());
        let mut wrapped = self.clone();
        wrapped.args = ["sh", "-c", "echo $$ > \"$0\"; exec \"$@\"", &pid_file]
            .into_iter()
            .map(str::to_owned)
            .chain(self.args.iter().cloned())
            .collect();
        let mut child = wrapped
            .command()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("running docker exec");
        let stdout = keep(child.stdout.take().map(|out| Box::new(out) as _));
        let stderr = keep(child.stderr.take().map(|err| Box::new(err) as _));
        Held {
            signals: Run::new(&self.container, "sh"),
            pid_file,
            stdin: child.stdin.take(),
            child,
            stdout,
            stderr,
        }
    }
}

/// A program that was started in a world and left running. It is killed when this goes.
#[derive(Debug)]
pub struct Held {
    /// A shell in the program's world, for sending it signals.
    signals: Run,

    /// The file in the world that has the program's process id there.
    pid_file: String,

    /// Its input, until it is closed.
    stdin: Option<std::process::ChildStdin>,

    /// The `docker exec` that runs it, which ends when it does.
    child: std::process::Child,

    /// What it has written to its standard output so far.
    stdout: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,

    /// What it has written to its standard error so far.
    stderr: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Held {
    /// `kept`, as text.
    fn text(kept: &std::sync::Mutex<Vec<u8>>) -> String {
        let kept = kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&kept).into_owned()
    }

    /// What it has written to its standard output so far.
    pub fn stdout(&self) -> String {
        Self::text(&self.stdout)
    }

    /// What it has written to its standard error so far.
    pub fn stderr(&self) -> String {
        Self::text(&self.stderr)
    }

    /// Closes its input, as a client that has nothing more to send does.
    pub fn close_input(&mut self) {
        self.stdin = None;
    }

    /// Whether it has ended.
    pub fn ended(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    /// Waits for it to end, for `limit` at most. Returns whether it did.
    pub fn ends_within(&mut self, limit: std::time::Duration) -> bool {
        crate::wait_up_to(limit, || self.ended())
    }

    /// Sends it the signal `name`, such as `TERM`. One that has ended already gets none.
    pub fn signal(&self, name: &str) {
        // The file with its process id is written as it starts, which may be a moment away.
        let script = format!(
            "for _ in $(seq 100); do [ -s \"$0\" ] && break; sleep 0.05; done; \
             kill -{name} \"$(cat \"$0\")\" 2>/dev/null"
        );
        let _ = self
            .signals
            .clone()
            .args(["-c", &script, &self.pid_file])
            .run();
    }

    /// Kills it at once, so that it says no goodbye: to the other end its connection just
    /// ends, as when the network drops.
    pub fn kill(&mut self) {
        if !self.ended() {
            self.signal("KILL");
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
