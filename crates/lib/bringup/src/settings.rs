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
}
