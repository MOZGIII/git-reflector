//! Bringup for reloading the configuration while the reflector serves: what a reload loads and
//! where it puts it, and the tasks that reload on SIGHUP and when the files change.

/// What a reload loads, and where it goes once it is loaded.
pub struct Targets {
    /// The configuration file, as an absolute path.
    pub config_path: std::path::PathBuf,

    /// The configuration in use.
    pub config: tokio::sync::watch::Sender<std::sync::Arc<gr_config::Config>>,

    /// Where the server gets its parameters.
    pub params: tokio::sync::watch::Sender<std::sync::Arc<gr_ssh_server::Params>>,

    /// Where the audit log gets its path.
    pub audit_path: tokio::sync::watch::Sender<Option<std::path::PathBuf>>,

    /// Held while a reload runs, so reloads finish in the order they started.
    pub reloading: tokio::sync::Mutex<()>,
}

impl gr_config_reload::Reload for Targets {
    fn files(&self) -> std::collections::HashSet<std::path::PathBuf> {
        watched_files(&self.config_path, &self.config.borrow())
    }

    async fn reload(&self) {
        reload(self).await;
    }
}

/// Loads the configuration again and hands what it gives to `targets`, or keeps what is in use
/// if it fails to load.
async fn reload(targets: &Targets) {
    let _reloading = targets.reloading.lock().await;
    let config_path = targets.config_path.clone();
    let loaded =
        tokio::task::spawn_blocking(move || gr_ssh_server_bringup::load(&config_path)).await;
    let (
        gr_ssh_server_bringup::Loaded {
            config: new,
            params,
        },
        warnings,
    ) = match loaded {
        Ok(Ok(loaded)) => loaded,
        Ok(Err(error)) => {
            tracing::error!("reloading the configuration: {error}; keeping the one in use");
            return;
        }
        Err(error) => {
            tracing::error!("the configuration reload failed: {error}; keeping the one in use");
            return;
        }
    };
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    {
        let old = targets.config.borrow();
        for (field, changed) in [
            ("listen", old.listen != new.listen),
            ("host_keys", old.host_keys != new.host_keys),
            (
                "limits",
                // The upstream timeout applies to each request, and so changes at once.
                gr_config::Limits {
                    upstream_timeout: new.limits.upstream_timeout,
                    ..old.limits
                } != new.limits,
            ),
        ] {
            if changed {
                tracing::warn!("{field} changed; it takes effect when the reflector restarts");
            }
        }
    }
    targets.audit_path.send_replace(new.audit_log.clone());
    targets.params.send_replace(std::sync::Arc::new(params));
    targets.config.send_replace(std::sync::Arc::new(new));
    tracing::info!("reloaded the configuration");
}

/// The files a load of `config` reads: the configuration at `config_path`, and the files it
/// names.
fn watched_files(
    config_path: &std::path::Path,
    config: &gr_config::Config,
) -> std::collections::HashSet<std::path::PathBuf> {
    let key_files = config
        .credentials
        .values()
        .flat_map(|chain| chain.credentials.iter())
        .filter_map(|credential| match credential {
            gr_ssh_client_core::Credential::KeyFile(key_file) => Some(key_file.path.clone()),
            gr_ssh_client_core::Credential::Agent(_) => None,
        });
    std::iter::once(config_path.to_owned())
        .chain(config.known_hosts.clone())
        .chain(key_files)
        .collect()
}

/// The tasks that reload the configuration.
#[derive(Debug)]
pub struct Started {
    /// Reloads on each SIGHUP. It goes on until it is aborted.
    pub hangups: tokio::task::JoinHandle<()>,

    /// Reloads when the files change. It goes on until it is aborted.
    pub changes: tokio::task::JoinHandle<()>,
}

/// Starts reloading into `targets` on SIGHUP, and whenever one of the files the configuration
/// is read from changes: the configuration file, its `known_hosts` file and its key files.
///
/// The watches are on the files' directories, so a file an editor replaces, rather than writes
/// in place, still counts. A file that is a symlink is followed: a change to the file it leads
/// to counts, and so does a swap of a symlink on the way, as when Kubernetes updates a mounted
/// ConfigMap.
pub fn start(targets: Targets) -> Started {
    let targets = std::sync::Arc::new(targets);
    let hangups = tokio::spawn(gr_config_reload::on_hangup(std::sync::Arc::clone(&targets)));
    let changes = tokio::spawn(gr_config_reload::on_changes(targets));
    Started { hangups, changes }
}

#[cfg(all(test, unix))]
mod tests {
    /// An empty directory of its own for a test.
    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gr-config-reload-bringup-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A configuration that listens on `port` and names no other files.
    fn config(port: u16) -> String {
        format!("listen = \"127.0.0.1:{port}\"\n")
    }

    /// Watches the configuration at `config_path`, and returns what sees each reload.
    async fn watch(
        config_path: &std::path::Path,
    ) -> tokio::sync::watch::Receiver<std::sync::Arc<gr_config::Config>> {
        let (gr_ssh_server_bringup::Loaded { config, params }, _) =
            gr_ssh_server_bringup::load(config_path).unwrap();
        let (audit_path, _) = tokio::sync::watch::channel(None);
        let (params, _) = tokio::sync::watch::channel(std::sync::Arc::new(params));
        let (config, reloads) = tokio::sync::watch::channel(std::sync::Arc::new(config));
        let targets = super::Targets {
            config_path: config_path.to_owned(),
            config,
            params,
            audit_path,
            reloading: tokio::sync::Mutex::default(),
        };
        // The tasks go on until the test's runtime ends.
        let _started = super::start(targets);
        // Gives the watcher time to set up its watches.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        reloads
    }

    /// The port the next reload listens on, or `None` if there is none within `wait`.
    async fn next_reload(
        reloads: &mut tokio::sync::watch::Receiver<std::sync::Arc<gr_config::Config>>,
        wait: std::time::Duration,
    ) -> Option<u16> {
        tokio::time::timeout(wait, reloads.changed())
            .await
            .ok()?
            .ok()?;
        Some(reloads.borrow_and_update().listen.port())
    }

    #[tokio::test]
    async fn follows_a_configmap_swap() {
        // As Kubernetes mounts a ConfigMap: config.toml -> ..data/config.toml, and ..data -> a
        // directory of the current version, swapped by renaming a new symlink over it.
        let dir = temp_dir("configmap");
        std::fs::create_dir(dir.join("..v1")).unwrap();
        std::fs::write(dir.join("..v1/config.toml"), config(2301)).unwrap();
        std::os::unix::fs::symlink("..v1", dir.join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/config.toml", dir.join("config.toml")).unwrap();
        let mut reloads = watch(&dir.join("config.toml")).await;

        std::fs::create_dir(dir.join("..v2")).unwrap();
        std::fs::write(dir.join("..v2/config.toml"), config(2302)).unwrap();
        std::os::unix::fs::symlink("..v2", dir.join("..data_tmp")).unwrap();
        std::fs::rename(dir.join("..data_tmp"), dir.join("..data")).unwrap();
        let wait = std::time::Duration::from_secs(5);
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2302));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn follows_a_symlink_swap_higher_up() {
        // As a deploy does: --config app/current/config.toml, with current -> releases/N,
        // swapped in app.
        let dir = temp_dir("higher-up");
        for (release, port) in [("1", 2321), ("2", 2322)] {
            let release = dir.join("app/releases").join(release);
            std::fs::create_dir_all(&release).unwrap();
            std::fs::write(release.join("config.toml"), config(port)).unwrap();
        }
        std::os::unix::fs::symlink("releases/1", dir.join("app/current")).unwrap();
        let mut reloads = watch(&dir.join("app/current/config.toml")).await;

        std::os::unix::fs::symlink("releases/2", dir.join("app/current.new")).unwrap();
        std::fs::rename(dir.join("app/current.new"), dir.join("app/current")).unwrap();
        let wait = std::time::Duration::from_secs(5);
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2322));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn watches_a_directory_made_again() {
        let dir = temp_dir("made-again");
        std::fs::create_dir(dir.join("conf")).unwrap();
        std::fs::write(dir.join("conf/config.toml"), config(2331)).unwrap();
        let mut reloads = watch(&dir.join("conf/config.toml")).await;

        std::fs::remove_dir_all(dir.join("conf")).unwrap();
        std::fs::create_dir(dir.join("conf")).unwrap();
        std::fs::write(dir.join("conf/config.toml"), config(2332)).unwrap();
        let wait = std::time::Duration::from_secs(5);
        let mut port = next_reload(&mut reloads, wait).await;
        // The deletion may make a reload of its own, which fails and keeps the old setup.
        while port == Some(2331) {
            port = next_reload(&mut reloads, wait).await;
        }
        assert_eq!(port, Some(2332));

        // Changes in the new directory are seen too.
        std::fs::write(dir.join("conf/config.toml"), config(2333)).unwrap();
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2333));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn follows_a_symlink_to_another_directory() {
        let dir = temp_dir("elsewhere");
        std::fs::create_dir(dir.join("real")).unwrap();
        std::fs::create_dir(dir.join("link")).unwrap();
        std::fs::write(dir.join("real/config.toml"), config(2311)).unwrap();
        std::os::unix::fs::symlink(dir.join("real/config.toml"), dir.join("link/config.toml"))
            .unwrap();
        let mut reloads = watch(&dir.join("link/config.toml")).await;

        // Something else in a watched directory changes nothing.
        std::fs::write(dir.join("link/audit.jsonl"), "{}\n").unwrap();
        let quiet = std::time::Duration::from_millis(700);
        assert_eq!(next_reload(&mut reloads, quiet).await, None);

        std::fs::write(dir.join("real/config.toml"), config(2312)).unwrap();
        let wait = std::time::Duration::from_secs(5);
        assert_eq!(next_reload(&mut reloads, wait).await, Some(2312));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
