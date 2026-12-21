//! The settings as the control API shows and changes them: what the configuration file and
//! the runtime layer come to, and the requests that change one or the other.

/// The name of the layer that is the configuration file.
const CONFIG_LAYER: &str = "config";

/// The name of the layer that requests to the control API fill.
const RUNTIME_LAYER: &str = "runtime";

/// The settings that `file`, the configuration file at `config_path` as it is written, and
/// `runtime` over it come to, with the layer each item is from.
pub fn view(
    config_path: &std::path::Path,
    file: &gr_config::file::Config,
    runtime: &gr_config::file::Layer,
) -> gr_control_state::Settings {
    let keys = |identities: &std::collections::BTreeMap<String, Vec<String>>| {
        identities.values().map(Vec::len).sum::<usize>()
    };
    let layers = vec![
        gr_control_state::Layer {
            name: CONFIG_LAYER.to_owned(),
            source: gr_control_state::LayerSource::File {
                path: config_path.display().to_string(),
            },
            items: keys(&file.identities) + file.repositories.len(),
        },
        gr_control_state::Layer {
            name: RUNTIME_LAYER.to_owned(),
            source: gr_control_state::LayerSource::Runtime,
            items: keys(&runtime.identities) + runtime.repositories.len(),
        },
    ];
    let mut identities = std::collections::BTreeMap::<String, Vec<_>>::new();
    for (layer, layer_identities) in [
        (CONFIG_LAYER, &file.identities),
        (RUNTIME_LAYER, &runtime.identities),
    ] {
        for (name, keys) in layer_identities {
            let shown = identities.entry(name.clone()).or_default();
            for key in keys {
                // A key a lower layer has already is that layer's, as in the merge.
                if !shown
                    .iter()
                    .any(|have: &gr_control_state::IdentityKey| &have.key == key)
                {
                    shown.push(gr_control_state::IdentityKey {
                        key: key.clone(),
                        layer: layer.to_owned(),
                    });
                }
            }
        }
    }
    let rules = |layer: &str, rules: &[gr_config::file::Repository]| {
        rules
            .iter()
            .map(|rule| gr_control_state::LayeredRepositoryRule {
                layer: layer.to_owned(),
                rule: gr_control_state::RepositoryRule {
                    identities: rule.identities.clone(),
                    url: rule.url.clone(),
                    allow: match rule.allow {
                        gr_config::file::Permission::Ro => gr_control_state::Permission::Ro,
                        gr_config::file::Permission::Rw => gr_control_state::Permission::Rw,
                    },
                    upstream_credential: rule.upstream_credential.clone(),
                    push_refs: rule.push_refs.clone(),
                    allow_delete: rule.allow_delete,
                    confirm: rule.confirm,
                },
            })
            .collect::<Vec<_>>()
    };
    // The runtime layer's rules are tried first.
    let mut repositories = rules(RUNTIME_LAYER, &runtime.repositories);
    repositories.extend(rules(CONFIG_LAYER, &file.repositories));
    gr_control_state::Settings {
        layers,
        identities,
        repositories,
    }
}

/// The reload, shared between the tasks that run it and the control API.
pub struct Shared(pub std::sync::Arc<crate::ConfigReload>);

impl gr_config_reload::Reload for Shared {
    fn files(&self) -> std::collections::HashSet<std::path::PathBuf> {
        self.0.files()
    }

    async fn reload(&self) {
        self.0.reload().await;
    }
}

/// What changes the settings, for a control API that starts before it exists.
#[derive(Default)]
pub struct Late {
    /// What changes the settings, once there is something.
    reload: std::sync::OnceLock<std::sync::Arc<crate::ConfigReload>>,
}

impl std::fmt::Debug for Late {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Late")
            .field("set", &self.reload.get().is_some())
            .finish()
    }
}

impl Late {
    /// Hands over what changes the settings.
    pub fn set(&self, reload: std::sync::Arc<crate::ConfigReload>) {
        // It is handed over once, as the reflector starts.
        let _ = self.reload.set(reload);
    }

    /// What changes the settings, or the answer to a request that came before there was any.
    fn reload(&self) -> Result<&crate::ConfigReload, gr_control_http::SettingsError> {
        self.reload
            .get()
            .map(std::sync::Arc::as_ref)
            .ok_or_else(|| {
                gr_control_http::SettingsError::Failed("the reflector is still starting".to_owned())
            })
    }
}

/// The answer to a change of a kind the configuration file's layer doesn't take through the
/// API yet.
fn file_only_adds_keys(what: &str) -> gr_control_http::SettingsError {
    gr_control_http::SettingsError::NotSupportedInLayer(format!(
        "the {CONFIG_LAYER} layer is the configuration file, and {what} through the API isn't \
         there yet; edit the file"
    ))
}

/// The answer to a layer name that is neither layer's.
fn no_such_layer(layer: &str) -> gr_control_http::SettingsError {
    gr_control_http::SettingsError::NoSuchLayer(layer.to_owned())
}

impl crate::ConfigReload {
    /// Makes `change` to the runtime layer and puts the result in use, if the settings are
    /// valid with it.
    async fn change_runtime(
        &self,
        change: impl FnOnce(&mut gr_config::file::Layer) -> Result<(), gr_control_http::SettingsError>,
    ) -> Result<gr_control_state::Revision, gr_control_http::SettingsError> {
        let _reloading = self.reloading.lock().await;
        let mut runtime = self.runtime().clone();
        change(&mut runtime)?;
        self.apply_for_api(runtime).await
    }

    /// Puts the configuration file with `runtime` over it in use, for a request to the API.
    /// Called with `reloading` held.
    async fn apply_for_api(
        &self,
        runtime: gr_config::file::Layer,
    ) -> Result<gr_control_state::Revision, gr_control_http::SettingsError> {
        match self.apply(runtime).await {
            Ok(Some(revision)) => Ok(revision),
            Ok(None) => Err(gr_control_http::SettingsError::Failed(
                "the settings changed, and there is no state to show them in".to_owned(),
            )),
            Err(crate::ApplyError::Load(error)) => {
                Err(gr_control_http::SettingsError::Invalid(error.to_string()))
            }
            Err(error @ crate::ApplyError::Task(_)) => {
                Err(gr_control_http::SettingsError::Failed(error.to_string()))
            }
        }
    }

    /// Adds `key` to `identity` in the configuration file, and puts the file in use.
    async fn add_key_to_file(
        &self,
        identity: &str,
        key: &str,
    ) -> Result<gr_control_state::Revision, gr_control_http::SettingsError> {
        let invalid = |error: &dyn std::fmt::Display| {
            gr_control_http::SettingsError::Invalid(error.to_string())
        };
        let identity: gr_policy::IdentityName =
            identity.parse().map_err(|error| invalid(&error))?;
        let key = ssh_key::PublicKey::from_openssh(key.trim()).map_err(|error| invalid(&error))?;
        let _reloading = self.reloading.lock().await;
        let config_path = self.config_path.clone();
        let added = tokio::task::spawn_blocking(move || {
            gr_config_loader::edit::add_identity_key_to_file(&config_path, &identity, &key)
        })
        .await;
        match added {
            Ok(Ok(_)) => {}
            Ok(Err(error @ gr_config_loader::edit::AddToFileError::Io { .. })) => {
                return Err(gr_control_http::SettingsError::Failed(error.to_string()));
            }
            Ok(Err(error)) => return Err(invalid(&error)),
            Err(error) => return Err(gr_control_http::SettingsError::Failed(error.to_string())),
        }
        // The file's watcher would pick the change up too; this has it in use, and in the
        // state, by the time the request is answered. The file is written by now, and goes
        // in use as any change to it does: over a runtime layer that no longer fits it.
        match self.apply_file().await {
            Ok(Some(revision)) => Ok(revision),
            Ok(None) => Err(gr_control_http::SettingsError::Failed(
                "the settings changed, and there is no state to show them in".to_owned(),
            )),
            Err(error) => Err(gr_control_http::SettingsError::Failed(error.to_string())),
        }
    }
}

impl gr_control_http::Settings for Late {
    fn add_identity_key<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
        key: &'a str,
    ) -> gr_control_http::SettingsFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            match layer {
                CONFIG_LAYER => reload.add_key_to_file(identity, key).await,
                RUNTIME_LAYER => {
                    reload
                        .change_runtime(|runtime| {
                            let keys = runtime.identities.entry(identity.to_owned()).or_default();
                            let key = key.trim().to_owned();
                            if !keys.contains(&key) {
                                keys.push(key);
                            }
                            Ok(())
                        })
                        .await
                }
                other => Err(no_such_layer(other)),
            }
        })
    }

    fn remove_identity<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
    ) -> gr_control_http::SettingsFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            match layer {
                CONFIG_LAYER => Err(file_only_adds_keys("taking an identity out of it")),
                RUNTIME_LAYER => {
                    reload
                        .change_runtime(|runtime| {
                            runtime
                                .identities
                                .remove(identity)
                                .map(|_| ())
                                .ok_or_else(|| {
                                    gr_control_http::SettingsError::NotInLayer(format!(
                                        "the {RUNTIME_LAYER} layer has no identity {identity}"
                                    ))
                                })
                        })
                        .await
                }
                other => Err(no_such_layer(other)),
            }
        })
    }

    fn add_repository<'a>(
        &'a self,
        layer: &'a str,
        rule: gr_control_state::RepositoryRule,
    ) -> gr_control_http::SettingsFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            match layer {
                CONFIG_LAYER => Err(file_only_adds_keys("adding an access rule to it")),
                RUNTIME_LAYER => {
                    reload
                        .change_runtime(|runtime| {
                            let rule = gr_config::file::Repository {
                                identities: rule.identities,
                                url: rule.url,
                                allow: match rule.allow {
                                    gr_control_state::Permission::Ro => {
                                        gr_config::file::Permission::Ro
                                    }
                                    gr_control_state::Permission::Rw => {
                                        gr_config::file::Permission::Rw
                                    }
                                },
                                upstream_credential: rule.upstream_credential,
                                push_refs: rule.push_refs,
                                allow_delete: rule.allow_delete,
                                confirm: rule.confirm,
                            };
                            runtime.repositories.insert(0, rule);
                            Ok(())
                        })
                        .await
                }
                other => Err(no_such_layer(other)),
            }
        })
    }

    fn clear_layer<'a>(&'a self, layer: &'a str) -> gr_control_http::SettingsFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            match layer {
                CONFIG_LAYER => Err(file_only_adds_keys("emptying it")),
                RUNTIME_LAYER => {
                    reload
                        .change_runtime(|runtime| {
                            *runtime = gr_config::file::Layer::default();
                            Ok(())
                        })
                        .await
                }
                other => Err(no_such_layer(other)),
            }
        })
    }

    fn reset(&self) -> gr_control_http::SettingsFuture<'_> {
        Box::pin(async move {
            let reload = self.reload()?;
            let _reloading = reload.reloading.lock().await;
            reload
                .apply_for_api(gr_config::file::Layer::default())
                .await
        })
    }
}
