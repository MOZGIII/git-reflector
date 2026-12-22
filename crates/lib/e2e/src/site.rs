//! Where the programs of a test run: a container, or the host itself.

/// Where a program runs.
#[derive(Debug, Clone)]
pub enum Place {
    /// In this container, by `docker exec`.
    Container(String),

    /// On the host, as a process of the test program's own.
    Host {
        /// A directory to keep what running programs there needs in.
        scratch: String,

        /// The directory the programs have as their home, in place of the user's own; none
        /// for the programs of a test that is about the user's own home.
        home: Option<String>,
    },
}

impl Place {
    /// The directory where the files with the process ids of programs left running go.
    pub fn scratch(&self) -> &str {
        match self {
            Self::Container(_) => "/tmp",
            Self::Host { scratch, .. } => scratch,
        }
    }
}

/// A place programs run in, and what a test does there: runs programs, and reads and writes
/// files. It is the same to a test whether the place is a container or the host.
#[derive(Debug)]
pub struct Site {
    /// Where it is.
    place: Place,

    /// Numbers what is started there, for ports and file names.
    started: std::sync::atomic::AtomicU16,
}

impl Site {
    /// The site at `place`.
    pub(crate) fn new(place: Place) -> Self {
        Self {
            place,
            started: std::sync::atomic::AtomicU16::new(0),
        }
    }

    /// The host itself as a site for a test that is about the user's own home, and so runs
    /// its programs with that home: one that can't run in a container. The directory `scratch`
    /// there is for what running programs needs.
    pub fn host(scratch: &str) -> Self {
        Self::new(Place::Host {
            scratch: scratch.to_owned(),
            home: None,
        })
    }

    /// The host itself as a site whose programs have the directory `dir` for everything of
    /// theirs, their home included, and nothing of the user's.
    pub(crate) fn host_in(dir: &str) -> Self {
        Self::new(Place::Host {
            scratch: dir.to_owned(),
            home: Some(format!("{dir}/home")),
        })
    }

    /// Whether the site is the host itself.
    pub fn is_host(&self) -> bool {
        matches!(self.place, Place::Host { .. })
    }

    /// The next number of what is started at the site.
    pub(crate) fn next(&self) -> u16 {
        self.started
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// `program`, to be run at the site.
    pub fn program(&self, program: &str) -> crate::Run {
        crate::Run::new(self.place.clone(), program)
    }

    /// `script`, to be run by `bash` at the site.
    pub fn sh(&self, script: &str) -> crate::Run {
        self.program("bash").args(["-c", script])
    }

    /// `script`, to be run by `bash` at the site and ended, with everything it started, if it
    /// takes longer than `seconds`.
    pub fn sh_within(&self, seconds: u32, script: &str) -> crate::Run {
        // `timeout` isn't everywhere, and perl is. The script runs in a process group of its
        // own, which is what is ended.
        let limited = indoc::indoc! {r#"
            my $seconds = shift;
            my $pid = fork;
            if (!$pid) { setpgrp(0, 0); exec @ARGV or die }
            $SIG{ALRM} = sub { kill "KILL", -$pid; exit 124 };
            alarm $seconds;
            waitpid $pid, 0;
            exit($? >> 8 || ($? & 127 ? 1 : 0));
        "#};
        self.program("perl")
            .args(["-e", limited, &seconds.to_string(), "bash", "-c", script])
    }

    /// Writes `text` to the file at `path` at the site.
    pub fn write(&self, path: &str, text: &str) {
        let ran = self
            .program("sh")
            .args(["-c", "cat > \"$0\"", path])
            .run_with_input(text);
        assert!(ran.success, "writing {path} failed:\n{}", ran.text());
    }

    /// What the file at `path` at the site holds, or nothing if there is no such file.
    pub fn read(&self, path: &str) -> String {
        self.program("cat").arg(path).run().stdout
    }

    /// Whether `test`, an expression of the shell's `test`, holds at the site.
    pub fn test(&self, test: &str) -> bool {
        self.sh(&format!("test {test}")).run().success
    }

    /// The permission bits of the file at `path` at the site, as `stat` prints them: `600`.
    pub fn mode(&self, path: &str) -> String {
        // The one is GNU's way to ask, and the other BSD's.
        let asked = "stat -c %a \"$0\" 2>/dev/null || stat -f %Lp \"$0\"";
        let mode = self.program("sh").args(["-c", asked, path]).run();
        mode.stdout.trim().to_owned()
    }

    /// Whether something listens on `port` of 127.0.0.1 at the site.
    pub fn listens(&self, port: crate::Port) -> bool {
        self.sh(&format!("echo > /dev/tcp/127.0.0.1/{port}"))
            .run()
            .success
    }

    /// Whether what listens on `port` of 127.0.0.1 at the site answers with an SSH version
    /// line, as a reflector does.
    pub fn answers_ssh(&self, port: crate::Port) -> bool {
        let read = format!("read -r line < /dev/tcp/127.0.0.1/{port} && [[ $line == SSH-2.0-* ]]");
        self.sh_within(2, &read).run().success
    }
}
