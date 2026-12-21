//! The settings as the control API shows and changes them: what the configuration file and
//! the runtime layer come to, and what each request does to one layer or the other. Putting
//! settings in use is somebody else's, behind [`Layers`].

/// The settings that `file`, the configuration file at `config_path` as it is written, and
/// `runtime` over it come to, with the layer each item is from. `file_editable` is whether the
/// control API may write the file.
pub fn view(
    config_path: &std::path::Path,
    file: &gr_config::file::Config,
    runtime: &gr_config::file::Layer,
    file_editable: bool,
) -> gr_control_state::Settings {
    let keys = |identities: &std::collections::BTreeMap<String, Vec<String>>| {
        identities.values().map(Vec::len).sum::<usize>()
    };
    let layers = vec![
        gr_control_state::Layer {
            name: gr_control_http_types::CONFIG_LAYER.to_owned(),
            source: gr_control_state::LayerSource::File {
                path: config_path.display().to_string(),
            },
            items: keys(&file.identities)
                + file.repositories.len()
                + file.rewrites.len()
                + file.hosts.len()
                + file.upstream_credentials.len(),
            editable: file_editable,
        },
        gr_control_state::Layer {
            name: gr_control_http_types::RUNTIME_LAYER.to_owned(),
            source: gr_control_state::LayerSource::Runtime,
            items: keys(&runtime.identities)
                + runtime.repositories.len()
                + runtime.rewrites.len()
                + runtime.hosts.len()
                + runtime.upstream_credentials.len(),
            editable: true,
        },
    ];
    let mut identities = std::collections::BTreeMap::<String, Vec<_>>::new();
    for (layer, layer_identities) in [
        (gr_control_http_types::CONFIG_LAYER, &file.identities),
        (gr_control_http_types::RUNTIME_LAYER, &runtime.identities),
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
                id: rule_id(rule),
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
    let mut repositories = rules(gr_control_http_types::RUNTIME_LAYER, &runtime.repositories);
    repositories.extend(rules(
        gr_control_http_types::CONFIG_LAYER,
        &file.repositories,
    ));
    let shown_rewrites = |layer: &str, rewrites: &[gr_config::file::Rewrite]| {
        rewrites
            .iter()
            .map(|rewrite| gr_control_state::LayeredRewrite {
                id: rewrite_id(rewrite),
                layer: layer.to_owned(),
                rewrite: gr_control_state::Rewrite {
                    path: rewrite.path.clone(),
                    url: rewrite.url.clone(),
                },
            })
            .collect::<Vec<_>>()
    };
    // The runtime layer's rewrites are tried first, as its rules are.
    let mut rewrites = shown_rewrites(gr_control_http_types::RUNTIME_LAYER, &runtime.rewrites);
    rewrites.extend(shown_rewrites(
        gr_control_http_types::CONFIG_LAYER,
        &file.rewrites,
    ));
    // A host or a list of the runtime layer takes the place of the file's of the same name.
    let mut hosts = std::collections::BTreeMap::new();
    let mut upstream_credentials = std::collections::BTreeMap::new();
    for (layer, layer_hosts, layer_credentials) in [
        (
            gr_control_http_types::CONFIG_LAYER,
            &file.hosts,
            &file.upstream_credentials,
        ),
        (
            gr_control_http_types::RUNTIME_LAYER,
            &runtime.hosts,
            &runtime.upstream_credentials,
        ),
    ] {
        for (name, host) in layer_hosts {
            let shown = gr_control_state::LayeredHost {
                layer: layer.to_owned(),
                host: shown_host(host),
            };
            hosts.insert(name.clone(), shown);
        }
        for (name, credentials) in layer_credentials {
            let shown = gr_control_state::LayeredCredentials {
                layer: layer.to_owned(),
                credentials: credentials.iter().map(shown_credential).collect(),
            };
            upstream_credentials.insert(name.clone(), shown);
        }
    }
    gr_control_state::Settings {
        layers,
        identities,
        repositories,
        rewrites,
        hosts,
        upstream_credentials,
    }
}

/// Puts the reflector's layers in use.
pub trait Layers: std::fmt::Debug + Send + Sync {
    /// Makes `change` to the runtime layer and puts the configuration file with the result
    /// over it in use, if the two are valid together; the runtime layer stays as it was
    /// otherwise.
    fn change_runtime<'a>(&'a self, change: RuntimeChange<'a>) -> ApplyFuture<'a>;

    /// Makes `edit` to the configuration file, and puts the file in use.
    fn edit_file(&self, edit: FileEdit) -> ApplyFuture<'_>;
}

/// A change to the configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEdit {
    /// Adds a key to an identity, making the identity if the file doesn't have it.
    AddKey {
        /// The identity.
        identity: gr_policy::IdentityName,

        /// The key.
        key: ssh_key::PublicKey,
    },

    /// Takes an identity out, with its keys.
    RemoveIdentity(gr_policy::IdentityName),

    /// Adds an access rule, ahead of the file's others.
    AddRepository(gr_config::file::Repository),

    /// Takes the first access rule that has this [`rule_id`] out.
    RemoveRepository(String),

    /// Adds a rewrite, ahead of the file's others.
    AddRewrite(gr_config::file::Rewrite),

    /// Takes the first rewrite that has this [`rewrite_id`] out.
    RemoveRewrite(String),

    /// Sets what the file says of an upstream host, in place of what it said.
    SetHost {
        /// The host's name.
        name: String,

        /// What the file is to say of it.
        host: gr_config::file::Host,
    },

    /// Sets a named list of upstream credentials, in place of the file's list of that name.
    SetUpstreamCredentials {
        /// The list's name.
        name: String,

        /// The credentials.
        credentials: Vec<gr_config::file::Credential>,
    },
}

/// A change to the runtime layer. It may find that the layer doesn't have what it was to
/// take out, which it says with what that was.
pub type RuntimeChange<'a> =
    Box<dyn FnOnce(&mut gr_config::file::Layer) -> Result<(), NotInLayer> + Send + 'a>;

/// The layer doesn't have what a change was to take out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotInLayer;

/// Settings on their way into use: the revision of the state that shows them, or why they
/// didn't go in use.
pub type ApplyFuture<'a> = futures::future::BoxFuture<
    'a,
    Result<Result<gr_control_state::Revision, NotInLayer>, gr_control_http::ApplyError>,
>;

/// The control API's changes to the settings, each done to the layer it names.
#[derive(Debug)]
pub struct Settings<Layers> {
    /// What puts the layers in use.
    pub layers: Layers,
}

/// The answer to a change of a kind the configuration file's layer doesn't take.
fn file_layer_does_not_take(what: &'static str) -> gr_control_http::ChangeLayerError {
    gr_control_http::ChangeLayerError::NotSupportedInLayer {
        layer: gr_control_http_types::CONFIG_LAYER.to_owned(),
        what,
    }
}

impl<Layers: self::Layers> Settings<Layers> {
    /// Makes `change`, which takes nothing out, to the runtime layer.
    async fn add_to_runtime(
        &self,
        change: impl FnOnce(&mut gr_config::file::Layer) + Send,
    ) -> Result<gr_control_state::Revision, gr_control_http::ApplyError> {
        let change: RuntimeChange<'_> = Box::new(move |runtime| {
            change(runtime);
            Ok(())
        });
        let applied = self.layers.change_runtime(change).await?;
        // A change that takes nothing out always finds what it needs.
        applied.map_err(|NotInLayer| {
            gr_control_http::ApplyError::Failed("the runtime layer refused an addition".to_owned())
        })
    }

    /// Makes `edit`, which takes nothing out, to the configuration file.
    async fn add_to_file(
        &self,
        edit: FileEdit,
    ) -> Result<gr_control_state::Revision, gr_control_http::ApplyError> {
        let applied = self.layers.edit_file(edit).await?;
        applied.map_err(|NotInLayer| {
            let failed = "the configuration file refused an addition".to_owned();
            gr_control_http::ApplyError::Failed(failed)
        })
    }
}

impl<Layers: self::Layers> gr_control_http::Settings for Settings<Layers> {
    fn add_identity_key<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
        key: &'a str,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::ChangeLayerError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => {
                    let invalid = |error: &dyn std::fmt::Display| {
                        gr_control_http::ApplyError::Invalid(error.to_string())
                    };
                    let identity = identity.parse().map_err(|error| invalid(&error))?;
                    let key = ssh_key::PublicKey::from_openssh(key.trim())
                        .map_err(|error| invalid(&error))?;
                    let edit = FileEdit::AddKey { identity, key };
                    let applied = self.layers.edit_file(edit).await?;
                    applied.map_err(|NotInLayer| {
                        let failed = "the configuration file refused an addition".to_owned();
                        gr_control_http::ApplyError::Failed(failed).into()
                    })
                }
                gr_control_http_types::RUNTIME_LAYER => Ok(self
                    .add_to_runtime(|runtime| {
                        let keys = runtime.identities.entry(identity.to_owned()).or_default();
                        let key = key.trim().to_owned();
                        if !keys.contains(&key) {
                            keys.push(key);
                        }
                    })
                    .await?),
                other => Err(gr_control_http::ChangeLayerError::NoSuchLayer(
                    other.to_owned(),
                )),
            }
        })
    }

    fn remove_identity<'a>(
        &'a self,
        layer: &'a str,
        identity: &'a str,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::RemoveIdentityError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => {
                    let named = identity.parse().map_err(
                        |error: gr_policy::identity_name::ParseError| {
                            let invalid = gr_control_http::ApplyError::Invalid(error.to_string());
                            gr_control_http::ChangeLayerError::from(invalid)
                        },
                    )?;
                    let applied = self
                        .layers
                        .edit_file(FileEdit::RemoveIdentity(named))
                        .await
                        .map_err(gr_control_http::ChangeLayerError::from)?;
                    applied.map_err(
                        |NotInLayer| gr_control_http::RemoveIdentityError::NotInLayer {
                            layer: layer.to_owned(),
                            identity: identity.to_owned(),
                        },
                    )
                }
                gr_control_http_types::RUNTIME_LAYER => {
                    let change: RuntimeChange<'_> = Box::new(move |runtime| {
                        runtime
                            .identities
                            .remove(identity)
                            .map(|_| ())
                            .ok_or(NotInLayer)
                    });
                    let applied = self
                        .layers
                        .change_runtime(change)
                        .await
                        .map_err(gr_control_http::ChangeLayerError::from)?;
                    applied.map_err(
                        |NotInLayer| gr_control_http::RemoveIdentityError::NotInLayer {
                            layer: layer.to_owned(),
                            identity: identity.to_owned(),
                        },
                    )
                }
                other => {
                    Err(gr_control_http::ChangeLayerError::NoSuchLayer(other.to_owned()).into())
                }
            }
        })
    }

    fn add_repository<'a>(
        &'a self,
        layer: &'a str,
        rule: gr_control_state::RepositoryRule,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::ChangeLayerError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => {
                    let edit = FileEdit::AddRepository(written_rule(rule));
                    let applied = self.layers.edit_file(edit).await?;
                    applied.map_err(|NotInLayer| {
                        let failed = "the configuration file refused an addition".to_owned();
                        gr_control_http::ApplyError::Failed(failed).into()
                    })
                }
                gr_control_http_types::RUNTIME_LAYER => Ok(self
                    .add_to_runtime(|runtime| runtime.repositories.insert(0, written_rule(rule)))
                    .await?),
                other => Err(gr_control_http::ChangeLayerError::NoSuchLayer(
                    other.to_owned(),
                )),
            }
        })
    }

    fn remove_repository<'a>(
        &'a self,
        layer: &'a str,
        id: &'a str,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::RemoveRepositoryError> {
        Box::pin(async move {
            let applied = match layer {
                gr_control_http_types::CONFIG_LAYER => self
                    .layers
                    .edit_file(FileEdit::RemoveRepository(id.to_owned()))
                    .await
                    .map_err(gr_control_http::ChangeLayerError::from)?,
                gr_control_http_types::RUNTIME_LAYER => {
                    // The rule is looked for in the layer as it is when the change is made,
                    // not as it was when the client read the state.
                    let change: RuntimeChange<'_> = Box::new(move |runtime| {
                        let found = runtime
                            .repositories
                            .iter()
                            .position(|rule| rule_id(rule) == id);
                        let index = found.ok_or(NotInLayer)?;
                        runtime.repositories.remove(index);
                        Ok(())
                    });
                    self.layers
                        .change_runtime(change)
                        .await
                        .map_err(gr_control_http::ChangeLayerError::from)?
                }
                other => {
                    return Err(
                        gr_control_http::ChangeLayerError::NoSuchLayer(other.to_owned()).into(),
                    );
                }
            };
            applied.map_err(
                |NotInLayer| gr_control_http::RemoveRepositoryError::NotInLayer {
                    layer: layer.to_owned(),
                    id: id.to_owned(),
                },
            )
        })
    }

    fn add_rewrite<'a>(
        &'a self,
        layer: &'a str,
        rewrite: gr_control_state::Rewrite,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::ChangeLayerError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => {
                    let edit = FileEdit::AddRewrite(written_rewrite(rewrite));
                    Ok(self.add_to_file(edit).await?)
                }
                gr_control_http_types::RUNTIME_LAYER => Ok(self
                    .add_to_runtime(|runtime| runtime.rewrites.insert(0, written_rewrite(rewrite)))
                    .await?),
                other => Err(gr_control_http::ChangeLayerError::NoSuchLayer(
                    other.to_owned(),
                )),
            }
        })
    }

    fn remove_rewrite<'a>(
        &'a self,
        layer: &'a str,
        id: &'a str,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::RemoveRewriteError> {
        Box::pin(async move {
            let applied = match layer {
                gr_control_http_types::CONFIG_LAYER => self
                    .layers
                    .edit_file(FileEdit::RemoveRewrite(id.to_owned()))
                    .await
                    .map_err(gr_control_http::ChangeLayerError::from)?,
                gr_control_http_types::RUNTIME_LAYER => {
                    // Looked for in the layer as it is when the change is made, as a rule is.
                    let change: RuntimeChange<'_> = Box::new(move |runtime| {
                        let found = runtime
                            .rewrites
                            .iter()
                            .position(|rewrite| rewrite_id(rewrite) == id);
                        let index = found.ok_or(NotInLayer)?;
                        runtime.rewrites.remove(index);
                        Ok(())
                    });
                    self.layers
                        .change_runtime(change)
                        .await
                        .map_err(gr_control_http::ChangeLayerError::from)?
                }
                other => {
                    return Err(
                        gr_control_http::ChangeLayerError::NoSuchLayer(other.to_owned()).into(),
                    );
                }
            };
            applied.map_err(
                |NotInLayer| gr_control_http::RemoveRewriteError::NotInLayer {
                    layer: layer.to_owned(),
                    id: id.to_owned(),
                },
            )
        })
    }

    fn set_host<'a>(
        &'a self,
        layer: &'a str,
        name: &'a str,
        host: gr_control_state::Host,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::ChangeLayerError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => {
                    let edit = FileEdit::SetHost {
                        name: name.to_owned(),
                        host: written_host(host),
                    };
                    Ok(self.add_to_file(edit).await?)
                }
                gr_control_http_types::RUNTIME_LAYER => Ok(self
                    .add_to_runtime(|runtime| {
                        runtime.hosts.insert(name.to_owned(), written_host(host));
                    })
                    .await?),
                other => Err(gr_control_http::ChangeLayerError::NoSuchLayer(
                    other.to_owned(),
                )),
            }
        })
    }

    fn set_upstream_credentials<'a>(
        &'a self,
        layer: &'a str,
        name: &'a str,
        credentials: Vec<gr_control_state::Credential>,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::ChangeLayerError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => {
                    let edit = FileEdit::SetUpstreamCredentials {
                        name: name.to_owned(),
                        credentials: credentials.into_iter().map(written_credential).collect(),
                    };
                    Ok(self.add_to_file(edit).await?)
                }
                gr_control_http_types::RUNTIME_LAYER => Ok(self
                    .add_to_runtime(|runtime| {
                        let written = credentials.into_iter().map(written_credential).collect();
                        runtime
                            .upstream_credentials
                            .insert(name.to_owned(), written);
                    })
                    .await?),
                other => Err(gr_control_http::ChangeLayerError::NoSuchLayer(
                    other.to_owned(),
                )),
            }
        })
    }

    fn clear_layer<'a>(
        &'a self,
        layer: &'a str,
    ) -> gr_control_http::SettingsFuture<'a, gr_control_http::ChangeLayerError> {
        Box::pin(async move {
            match layer {
                gr_control_http_types::CONFIG_LAYER => Err(file_layer_does_not_take("emptying it")),
                gr_control_http_types::RUNTIME_LAYER => Ok(self
                    .add_to_runtime(|runtime| *runtime = gr_config::file::Layer::default())
                    .await?),
                other => Err(gr_control_http::ChangeLayerError::NoSuchLayer(
                    other.to_owned(),
                )),
            }
        })
    }

    fn reset(&self) -> gr_control_http::SettingsFuture<'_, gr_control_http::ApplyError> {
        // The configuration file is read anew whenever settings go in use, so emptying what
        // isn't a file is the whole of it.
        Box::pin(self.add_to_runtime(|runtime| *runtime = gr_config::file::Layer::default()))
    }
}

/// What names `rule` within its layer: a number made of everything the rule says, written in
/// hexadecimal. It is the same for a rule as long as the rule says the same, whatever comes
/// and goes around it, and the same for two rules that say the same.
pub fn rule_id(rule: &gr_config::file::Repository) -> String {
    let flag = |flag: Option<bool>| match flag {
        None => "-",
        Some(false) => "false",
        Some(true) => "true",
    };
    let allow = match rule.allow {
        gr_config::file::Permission::Ro => "ro",
        gr_config::file::Permission::Rw => "rw",
    };
    // The rule's parts in a fixed order, with how many of each list there are.
    let mut parts = vec![
        rule.url.clone(),
        allow.to_owned(),
        rule.upstream_credential.clone(),
        flag(rule.allow_delete).to_owned(),
        flag(rule.confirm).to_owned(),
        rule.identities.len().to_string(),
    ];
    parts.extend(rule.identities.iter().cloned());
    match &rule.push_refs {
        None => parts.push("-".to_owned()),
        Some(push_refs) => {
            parts.push(push_refs.len().to_string());
            parts.extend(push_refs.iter().cloned());
        }
    }
    id_of(&parts)
}

/// What names `rewrite` within its layer: a number made of what the rewrite says, as
/// [`rule_id`] is of a rule.
pub fn rewrite_id(rewrite: &gr_config::file::Rewrite) -> String {
    id_of(&[rewrite.path.clone(), rewrite.url.clone()])
}

/// A number made of `parts`, written in hexadecimal: FNV-1a over them, each with its length
/// before it, so that no two lists that differ run together into the same bytes.
fn id_of(parts: &[String]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        let length = u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes();
        for byte in length.iter().chain(part.as_bytes()) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// `rule` as a configuration file writes one.
fn written_rule(rule: gr_control_state::RepositoryRule) -> gr_config::file::Repository {
    gr_config::file::Repository {
        identities: rule.identities,
        url: rule.url,
        allow: match rule.allow {
            gr_control_state::Permission::Ro => gr_config::file::Permission::Ro,
            gr_control_state::Permission::Rw => gr_config::file::Permission::Rw,
        },
        upstream_credential: rule.upstream_credential,
        push_refs: rule.push_refs,
        allow_delete: rule.allow_delete,
        confirm: rule.confirm,
    }
}

/// `host`, a configuration file's entry, as the state shows one.
fn shown_host(host: &gr_config::file::Host) -> gr_control_state::Host {
    gr_control_state::Host {
        case: host.case.map(|case| match case {
            gr_config::file::Case::Sensitive => gr_control_state::Case::Sensitive,
            gr_config::file::Case::Insensitive => gr_control_state::Case::Insensitive,
        }),
        leading_slash: host.leading_slash.map(|leading_slash| match leading_slash {
            gr_config::file::LeadingSlash::Significant => {
                gr_control_state::Significance::Significant
            }
            gr_config::file::LeadingSlash::Ignored => gr_control_state::Significance::Ignored,
        }),
        git_suffix: host.git_suffix.map(|git_suffix| match git_suffix {
            gr_config::file::GitSuffix::Significant => gr_control_state::Significance::Significant,
            gr_config::file::GitSuffix::Ignored => gr_control_state::Significance::Ignored,
        }),
        keys: host.keys.clone(),
    }
}

/// `host` as a configuration file writes one.
fn written_host(host: gr_control_state::Host) -> gr_config::file::Host {
    gr_config::file::Host {
        case: host.case.map(|case| match case {
            gr_control_state::Case::Sensitive => gr_config::file::Case::Sensitive,
            gr_control_state::Case::Insensitive => gr_config::file::Case::Insensitive,
        }),
        leading_slash: host.leading_slash.map(|leading_slash| match leading_slash {
            gr_control_state::Significance::Significant => {
                gr_config::file::LeadingSlash::Significant
            }
            gr_control_state::Significance::Ignored => gr_config::file::LeadingSlash::Ignored,
        }),
        git_suffix: host.git_suffix.map(|git_suffix| match git_suffix {
            gr_control_state::Significance::Significant => gr_config::file::GitSuffix::Significant,
            gr_control_state::Significance::Ignored => gr_config::file::GitSuffix::Ignored,
        }),
        keys: host.keys,
    }
}

/// `rewrite`, as the state shows one, as a configuration file's entry.
fn written_rewrite(rewrite: gr_control_state::Rewrite) -> gr_config::file::Rewrite {
    gr_config::file::Rewrite {
        path: rewrite.path,
        url: rewrite.url,
    }
}

/// `credential`, a configuration file's entry, as the state shows one.
fn shown_credential(credential: &gr_config::file::Credential) -> gr_control_state::Credential {
    gr_control_state::Credential {
        agent: credential.agent.clone(),
        key_file: credential.key_file.clone(),
        passphrase_env: credential.passphrase_env.clone(),
    }
}

/// `credential` as a configuration file writes one.
fn written_credential(credential: gr_control_state::Credential) -> gr_config::file::Credential {
    gr_config::file::Credential {
        agent: credential.agent,
        key_file: credential.key_file,
        passphrase_env: credential.passphrase_env,
    }
}

#[cfg(test)]
mod tests {
    /// A rule for alice, read-only.
    fn rule() -> gr_config::file::Repository {
        gr_config::file::Repository {
            identities: vec!["alice".to_owned()],
            url: "git@github.com:org/*".to_owned(),
            allow: gr_config::file::Permission::Ro,
            upstream_credential: "me".to_owned(),
            push_refs: None,
            allow_delete: None,
            confirm: None,
        }
    }

    #[test]
    fn a_rewrite_id_is_made_of_what_the_rewrite_says() {
        let rewrite = |path: &str, url: &str| gr_config::file::Rewrite {
            path: path.to_owned(),
            url: url.to_owned(),
        };
        let id = super::rewrite_id(&rewrite("/gh/*", "git@github.com:*"));
        assert_eq!(id.len(), 16);
        assert_eq!(id, super::rewrite_id(&rewrite("/gh/*", "git@github.com:*")));
        assert_ne!(
            id,
            super::rewrite_id(&rewrite("/gh/*", "git@github.com:org/*"))
        );
        // Where one part ends and the next begins is part of it.
        assert_ne!(
            super::rewrite_id(&rewrite("/ab", "c")),
            super::rewrite_id(&rewrite("/a", "bc"))
        );
    }

    #[test]
    fn a_rule_id_is_made_of_all_the_rule_says() {
        let id = super::rule_id(&rule());
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // The same rule has the same one.
        assert_eq!(super::rule_id(&rule()), id);
        // A rule that differs in anything has another.
        let changes: [fn(&mut gr_config::file::Repository); 9] = [
            |rule| rule.identities.push("bob".to_owned()),
            |rule| rule.identities = vec!["alic".to_owned(), "e".to_owned()],
            |rule| rule.url.push('x'),
            |rule| rule.allow = gr_config::file::Permission::Rw,
            |rule| rule.upstream_credential = "you".to_owned(),
            |rule| rule.push_refs = Some(Vec::new()),
            |rule| rule.push_refs = Some(vec!["refs/heads/*".to_owned()]),
            |rule| rule.allow_delete = Some(false),
            |rule| rule.confirm = Some(true),
        ];
        let mut seen = std::collections::HashSet::from([id]);
        for change in changes {
            let mut changed = rule();
            change(&mut changed);
            assert!(seen.insert(super::rule_id(&changed)), "{changed:?}");
        }
        // What moves from one part to the next doesn't cancel out.
        let mut moved = rule();
        moved.url = "git@github.com:org/".to_owned();
        moved.upstream_credential = "*me".to_owned();
        assert!(seen.insert(super::rule_id(&moved)));
    }
}
