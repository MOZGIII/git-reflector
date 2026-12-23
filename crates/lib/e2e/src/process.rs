//! Programs the tests run at a site, which is a container or the host itself: to their end, or
//! left running.

/// How long a program that is run to its end may take.
pub const LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The script that sends a signal to a program that was left running, where it runs.
const SIGNAL: &str = include_str!("process-signal.sh");

/// Numbers the programs this test program has left running, for the files that have their
/// process ids.
static HELD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// What a program writes to one of its outputs, kept as it comes.
#[derive(Debug, Default)]
struct OutputBuffer {
    /// What has come so far.
    bytes: std::sync::Mutex<Vec<u8>>,

    /// Whether the output has ended, and nothing more comes.
    ended: std::sync::atomic::AtomicBool,
}

/// What a program writes to one of its outputs, shared with the thread that reads it.
type SharedOutputBuffer = std::sync::Arc<OutputBuffer>;

/// Keeps what comes on `stream`, read on a thread of its own, until the stream ends.
fn keep(stream: Option<Box<dyn std::io::Read + Send>>) -> SharedOutputBuffer {
    let kept = SharedOutputBuffer::default();
    let Some(mut stream) = stream else {
        kept.ended.store(true, std::sync::atomic::Ordering::Relaxed);
        return kept;
    };
    let into = std::sync::Arc::clone(&kept);
    std::thread::spawn(move || {
        let mut chunk = [0_u8; 4096];
        while let Ok(read @ 1..) = std::io::Read::read(&mut stream, &mut chunk) {
            into.bytes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(&chunk[..read]);
        }
        into.ended.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    kept
}

/// A program about to be run at a site, and what a test does with it.
#[derive(Debug, Clone)]
pub struct Command {
    /// Where it runs.
    place: crate::site::Place,

    /// What is set in its environment.
    env: Vec<(String, String)>,

    /// The program, by its name or its path where it runs.
    program: String,

    /// The program's arguments.
    args: Vec<String>,
}

/// What a program that ran to its end left.
#[derive(Debug, Clone)]
pub struct Output {
    /// Whether it exited with success.
    pub success: bool,

    /// What it wrote to its standard output.
    pub stdout: String,

    /// What it wrote to its standard error.
    pub stderr: String,
}

impl Output {
    /// Everything it wrote, its standard output first.
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

impl Command {
    /// `program` at `place`, with no arguments yet.
    pub(crate) fn new(place: crate::site::Place, program: &str) -> Self {
        Self {
            place,
            env: Vec::new(),
            program: program.to_owned(),
            args: Vec::new(),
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

    /// The program and its arguments, as one list.
    fn words(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.program).chain(&self.args)
    }

    /// The command of the host's that runs it where it is to run.
    fn host_command(&self) -> std::process::Command {
        match &self.place {
            crate::site::Place::Container(container) => {
                let mut command = std::process::Command::new("docker");
                command.args(["exec", "-i"]);
                for (key, value) in &self.env {
                    command.arg("-e").arg(format!("{key}={value}"));
                }
                command.arg(container).args(self.words());
                command
            }
            crate::site::Place::Host { home, .. } => {
                let mut command = std::process::Command::new(&self.program);
                command.args(&self.args);
                // Of the environment the tests were started in, a program gets what it takes
                // to run at all, and nothing else: not the user's agent, and not their
                // settings for git, or anything else that says where to find what is theirs.
                command.env_clear();
                for kept in ["PATH", "USER", "LOGNAME", "TMPDIR"] {
                    if let Ok(Some(value)) = envfury::maybe::<String>(kept) {
                        command.env(kept, value);
                    }
                }
                let home = match home {
                    Some(home) => Some(home.clone()),
                    None => envfury::maybe::<String>("HOME").ok().flatten(),
                };
                if let Some(home) = home {
                    command.env("HOME", home);
                }
                command.envs(self.env.iter().map(|(key, value)| (key, value)));
                command
            }
        }
    }

    /// Runs it to its end, with nothing on its input.
    #[track_caller]
    pub fn run(&self) -> Output {
        self.run_with_input("")
    }

    /// Runs it to its end with `input` on its input. A program that takes longer than
    /// [`LIMIT`] is given up on, and the test with it: none of them is to take that long, and
    /// one that hangs would hold its test, and its container, for good.
    #[track_caller]
    pub fn run_with_input(&self, input: &str) -> Output {
        let mut child = self
            .host_command()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("running a program");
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
                self.words().collect::<Vec<_>>(),
                Handle::text(&stdout),
                Handle::text(&stderr)
            );
        };
        // Its outputs end when it does, unless it left something running that holds them
        // open, as a script that starts a daemon may: then what has come by now is all there
        // is to wait for.
        let ended =
            |output: &SharedOutputBuffer| output.ended.load(std::sync::atomic::Ordering::Relaxed);
        crate::wait_up_to(std::time::Duration::from_secs(2), || {
            ended(&stdout) && ended(&stderr)
        });
        let written = (Handle::text(&stdout), Handle::text(&stderr));
        Output {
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
    pub fn hold(&self) -> Handle {
        // The program's process id where it runs is kept in a file there, for signals to
        // reach it: a signal to `docker exec` on the host doesn't reach a program in a
        // container.
        let number = HELD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let scratch = self.place.scratch();
        let pid_file = format!("{scratch}/held-{}-{number}.pid", std::process::id());
        let mut wrapped = self.clone();
        wrapped.program = "sh".to_owned();
        wrapped.args = ["-c", "echo $$ > \"$0\"; exec \"$@\"", &pid_file]
            .into_iter()
            .map(str::to_owned)
            .chain(self.words().cloned())
            .collect();
        let mut child = wrapped
            .host_command()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("running a program");
        let stdout = keep(child.stdout.take().map(|out| Box::new(out) as _));
        let stderr = keep(child.stderr.take().map(|err| Box::new(err) as _));
        Handle {
            signals: Command::new(self.place.clone(), "sh"),
            pid_file,
            stdin: child.stdin.take(),
            child,
            stdout,
            stderr,
        }
    }
}

/// A program that was started at a site and left running. It is killed when this goes.
#[derive(Debug)]
pub struct Handle {
    /// A shell where the program runs, for sending it signals.
    signals: Command,

    /// The file where the program runs that has its process id there.
    pid_file: String,

    /// Its input, until it is closed.
    stdin: Option<std::process::ChildStdin>,

    /// The program, or the `docker exec` that runs it, which ends when it does.
    child: std::process::Child,

    /// What it has written to its standard output so far.
    stdout: SharedOutputBuffer,

    /// What it has written to its standard error so far.
    stderr: SharedOutputBuffer,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Handle {
    /// `kept`, as text.
    fn text(kept: &OutputBuffer) -> String {
        let kept = kept
            .bytes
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
        let _ = self
            .signals
            .clone()
            .args(["-c", SIGNAL, "sh", name, &self.pid_file])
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
