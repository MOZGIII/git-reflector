//! Throwaway containers, which the tests that run in Docker run everything in.

/// Why an image couldn't be made.
#[derive(Debug, thiserror::Error)]
enum MakeImageError {
    /// `docker build` couldn't be started.
    #[error("running docker build: {0}")]
    Start(#[source] std::io::Error),

    /// `docker build` didn't take the recipe on its input.
    #[error("handing docker the recipe: {0}")]
    Recipe(#[source] std::io::Error),

    /// `docker build` couldn't be waited for.
    #[error("waiting for docker build: {0}")]
    Wait(#[source] std::io::Error),

    /// `docker build` ran, and failed.
    #[error("building {tag} failed:\n{stderr}")]
    Failed {
        /// The image's name with its tag.
        tag: String,

        /// What `docker build` wrote to its standard error.
        stderr: String,
    },
}

/// Why the workspace's binary couldn't be built.
#[derive(Debug, thiserror::Error)]
enum BuildError {
    /// `cargo build` couldn't be run.
    #[error("running cargo build: {0}")]
    Run(#[source] std::io::Error),

    /// `cargo build` ran, and failed.
    #[error("building git-reflector failed:\n{stderr}")]
    Failed {
        /// What `cargo build` wrote to its standard error.
        stderr: String,
    },
}

/// An image the tests' containers are of, made the first time one is asked for. Docker keeps
/// it from one run to the next.
#[derive(Debug)]
pub struct Image {
    /// Its name, less the tag.
    pub name: &'static str,

    /// How it is made, as a Dockerfile.
    pub recipe: &'static str,

    /// Whether it is there, once that has been seen to.
    made: std::sync::OnceLock<Result<(), MakeImageError>>,
}

impl Image {
    /// The image named `name`, made as `recipe` says.
    pub const fn new(name: &'static str, recipe: &'static str) -> Self {
        Self {
            name,
            recipe,
            made: std::sync::OnceLock::new(),
        }
    }

    /// Its name with its tag, which is taken from the recipe: a recipe that changes makes
    /// another image, and nobody has to remember to say so.
    pub fn tag(&self) -> String {
        // FNV-1a, which is the same on every machine and in every build, as the tag has to be.
        let hash = self
            .recipe
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
            });
        format!("{}:{hash:016x}", self.name)
    }

    /// Makes the image if it isn't there.
    fn make(&self) -> Result<(), MakeImageError> {
        let tag = self.tag();
        if docker(&["image", "inspect", &tag]).is_ok_and(|found| found.status.success()) {
            return Ok(());
        }
        let mut build = std::process::Command::new("docker")
            .args(["build", "-q", "-t", &tag, "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(MakeImageError::Start)?;
        if let Some(mut recipe) = build.stdin.take() {
            std::io::Write::write_all(&mut recipe, self.recipe.as_bytes())
                .map_err(MakeImageError::Recipe)?;
        }
        let built = build.wait_with_output().map_err(MakeImageError::Wait)?;
        if built.status.success() {
            Ok(())
        } else {
            Err(MakeImageError::Failed {
                tag,
                stderr: String::from_utf8_lossy(&built.stderr).into_owned(),
            })
        }
    }
}

/// Where the binary under test is in a container.
pub const BIN: &str = "/usr/local/bin/git-reflector";

/// Numbers the containers of one test program, for their names.
static CONTAINERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Runs `docker` with `args` to its end.
fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    std::process::Command::new("docker")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
}

/// Whether the workspace's debug build of the binary is fresh, once that has been seen to.
static BUILT: std::sync::OnceLock<Result<(), BuildError>> = std::sync::OnceLock::new();

/// Builds the workspace's binary, as `cargo build` does, so that what is tested is what the
/// code now says.
fn build() -> Result<(), BuildError> {
    let cargo = match envfury::maybe::<std::path::PathBuf>("CARGO") {
        Ok(Some(cargo)) => cargo,
        _ => "cargo".into(),
    };
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../Cargo.toml");
    let built = std::process::Command::new(cargo)
        .args([
            "build",
            "--locked",
            "--workspace",
            "--bin",
            "git-reflector",
            "--manifest-path",
        ])
        .arg(manifest)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(BuildError::Run)?;
    if built.status.success() {
        Ok(())
    } else {
        Err(BuildError::Failed {
            stderr: String::from_utf8_lossy(&built.stderr).into_owned(),
        })
    }
}

/// The binary under test, on the host: the one `GIT_REFLECTOR_BIN` names, or the workspace's
/// debug build, built anew first. For the containers it has to be one that runs in the images.
pub fn host_bin() -> std::path::PathBuf {
    if let Ok(Some(bin)) = envfury::maybe::<std::path::PathBuf>("GIT_REFLECTOR_BIN") {
        return bin;
    }
    if let Err(error) = BUILT.get_or_init(build) {
        panic!("{error}");
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/debug/git-reflector")
}

/// A throwaway container with the binary under test in it, at [`BIN`]. It goes with this.
#[derive(Debug)]
pub struct Container {
    /// What Docker knows it by, which is how it is taken away.
    name: String,

    /// The container as a place programs run in.
    site: crate::Site,
}

/// A container is a site: what a test does at a site, it does in a container.
impl std::ops::Deref for Container {
    type Target = crate::Site;

    fn deref(&self) -> &crate::Site {
        &self.site
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.name]);
    }
}

impl Container {
    /// Starts a container of `image` that runs `command`, with `options` to `docker run`, if
    /// the tests were asked for and Docker is there; says why not otherwise, for a test to
    /// pass on.
    pub fn start(image: &Image, options: &[&str], command: &[&str]) -> Option<Self> {
        if crate::asked() != crate::Asked::InDocker {
            eprintln!("skipped: the end-to-end tests run with GR_E2E=true, in Docker");
            return None;
        }
        if !docker(&["version"]).is_ok_and(|answer| answer.status.success()) {
            eprintln!("skipped: there is no Docker to run the end-to-end tests in");
            return None;
        }
        if let Err(error) = image.made.get_or_init(|| image.make()) {
            panic!("{error}");
        }
        let bin = host_bin();
        assert!(
            bin.is_file(),
            "no git-reflector binary at {}",
            bin.display()
        );
        let bin = bin.canonicalize().expect("the binary's path");
        let tag = image.tag();
        let number = CONTAINERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("gr-e2e-{}-{number}", std::process::id());
        let mount = format!("{}:{BIN}:ro", bin.display());
        let run = [
            &["run", "-d", "--rm", "--name", &name, "-v", &mount][..],
            options,
            &[&tag],
            command,
        ]
        .concat();
        let ran = docker(&run).expect("running docker");
        assert!(
            ran.status.success(),
            "starting a container failed:\n{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        Some(Self {
            site: crate::Site::new(crate::site::Place::Container(name.clone())),
            name,
        })
    }

    /// Starts a container of `image` that does nothing by itself. It lasts as long as this
    /// does, and an hour at most if the test program is killed before it takes it away.
    pub fn idle(image: &Image) -> Option<Self> {
        Self::start(image, &["--init"], &["sleep", "3600"])
    }
}
