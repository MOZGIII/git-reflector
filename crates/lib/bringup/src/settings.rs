//! The reload as the control API's settings use it: shared with the tasks that run it, and
//! handed to an API that starts before it exists.

/// The reload, shared between the tasks that run it and the control API.
pub struct SharedReload(pub std::sync::Arc<crate::ConfigReload>);

impl gr_config_reload::Reload for SharedReload {
    fn files(&self) -> std::collections::HashSet<std::path::PathBuf> {
        self.0.files()
    }

    async fn reload(&self) {
        self.0.reload().await;
    }
}

/// What puts the layers in use, for a control API that starts before it exists. Its copies
/// share the reload they are handed.
#[derive(Clone, Default)]
pub struct LateLayers {
    /// The reload, once there is one.
    reload: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<crate::ConfigReload>>>,
}

impl std::fmt::Debug for LateLayers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LateLayers")
            .field("set", &self.reload.get().is_some())
            .finish()
    }
}

impl LateLayers {
    /// Hands over the reload.
    pub fn set(&self, reload: std::sync::Arc<crate::ConfigReload>) {
        // It is handed over once, as the reflector starts.
        let _ = self.reload.set(reload);
    }

    /// The reload, or the answer to a request that came before there was one.
    fn reload(&self) -> Result<&crate::ConfigReload, gr_control_http::ApplyError> {
        self.reload
            .get()
            .map(std::sync::Arc::as_ref)
            .ok_or_else(|| {
                gr_control_http::ApplyError::Failed("the reflector is still starting".to_owned())
            })
    }
}

/// Why settings didn't go in use, as the control API says it.
fn refusal(error: crate::ApplyError) -> gr_control_http::ApplyError {
    match error {
        crate::ApplyError::Load(error) => gr_control_http::ApplyError::Invalid(error.to_string()),
        error @ crate::ApplyError::Task(_) => {
            gr_control_http::ApplyError::Failed(error.to_string())
        }
    }
}

/// The revision that shows settings that went in use, for the control API.
fn shown(
    revision: Option<gr_control_state::Revision>,
) -> Result<gr_control_state::Revision, gr_control_http::ApplyError> {
    revision.ok_or_else(|| {
        let failed = "the settings changed, and there is no state to show them in".to_owned();
        gr_control_http::ApplyError::Failed(failed)
    })
}

impl gr_control_settings::Layers for LateLayers {
    fn change_runtime<'a>(
        &'a self,
        change: gr_control_settings::RuntimeChange<'a>,
    ) -> gr_control_settings::ApplyFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            let _reloading = reload.reloading.lock().await;
            let mut runtime = reload.runtime().clone();
            if let Err(not_in_layer) = change(&mut runtime) {
                return Ok(Err(not_in_layer));
            }
            let revision = reload.apply(runtime).await.map_err(refusal)?;
            shown(revision).map(Ok)
        })
    }

    fn add_key_to_file<'a>(
        &'a self,
        identity: gr_policy::IdentityName,
        key: ssh_key::PublicKey,
    ) -> gr_control_settings::ApplyFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            let _reloading = reload.reloading.lock().await;
            let config_path = reload.config_path.clone();
            let added = tokio::task::spawn_blocking(move || {
                gr_config_loader::edit::add_identity_key_to_file(&config_path, &identity, &key)
            })
            .await;
            match added {
                Ok(Ok(_)) => {}
                Ok(Err(error @ gr_config_loader::edit::AddToFileError::Io { .. })) => {
                    return Err(gr_control_http::ApplyError::Failed(error.to_string()));
                }
                Ok(Err(error)) => {
                    return Err(gr_control_http::ApplyError::Invalid(error.to_string()));
                }
                Err(error) => return Err(gr_control_http::ApplyError::Failed(error.to_string())),
            }
            // The file's watcher would pick the change up too; this has it in use, and in
            // the state, by the time the request is answered. The file is written by now, and
            // goes in use as any change to it does: over a runtime layer that no longer fits.
            let revision = reload
                .apply_file()
                .await
                .map_err(|error| gr_control_http::ApplyError::Failed(error.to_string()))?;
            shown(revision).map(Ok)
        })
    }

    fn remove_identity_from_file<'a>(
        &'a self,
        identity: gr_policy::IdentityName,
    ) -> gr_control_settings::ApplyFuture<'a> {
        Box::pin(async move {
            let reload = self.reload()?;
            let _reloading = reload.reloading.lock().await;
            let config_path = reload.config_path.clone();
            let removed = tokio::task::spawn_blocking(move || {
                gr_config_loader::edit::remove_identity_from_file(&config_path, &identity)
            })
            .await;
            match removed {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => return Ok(Err(gr_control_settings::NotInLayer)),
                Ok(Err(error @ gr_config_loader::edit::RemoveFromFileError::Io { .. })) => {
                    return Err(gr_control_http::ApplyError::Failed(error.to_string()));
                }
                Ok(Err(error)) => {
                    return Err(gr_control_http::ApplyError::Invalid(error.to_string()));
                }
                Err(error) => return Err(gr_control_http::ApplyError::Failed(error.to_string())),
            }
            // As with a key added to the file: the file is written, and goes in use over a
            // runtime layer that no longer fits it.
            let revision = reload
                .apply_file()
                .await
                .map_err(|error| gr_control_http::ApplyError::Failed(error.to_string()))?;
            shown(revision).map(Ok)
        })
    }
}
