//! Tests of how changes apply, and of the messages as JSON.

use mitsein::prelude::*;

/// A transfer by `identity`.
fn transfer(identity: &str) -> super::Transfer {
    super::Transfer {
        identity: identity.to_owned(),
        peer: "192.0.2.7:50000".parse().unwrap(),
        service: super::GitService::UploadPack,
        repository: "git@github.com:org/repo.git".to_owned(),
        started_at: 1_800_000_000,
        relayed: super::RelayedBytes::default(),
    }
}

/// The changes of two transfers' lives, interleaved.
fn changes() -> Vec<super::Change> {
    let relayed = |bytes_to_upstream, bytes_to_client| super::RelayedBytes {
        bytes_to_upstream,
        bytes_to_client,
    };
    vec![
        super::Change::TransferStarted {
            id: super::TransferId(1),
            transfer: transfer("alice"),
        },
        super::Change::TransferStarted {
            id: super::TransferId(2),
            transfer: transfer("bob"),
        },
        super::Change::TransferProgressed {
            id: super::TransferId(1),
            relayed: relayed(10, 2000),
        },
        super::Change::TransferEnded {
            id: super::TransferId(2),
            relayed: relayed(0, 0),
            ending: super::Ending::Terminated,
        },
        super::Change::TransferEnded {
            id: super::TransferId(1),
            relayed: relayed(10, 5000),
            ending: super::Ending::Finished { exit_status: 0 },
        },
    ]
}

#[test]
fn changes_apply_in_order() {
    let mut state = super::State::default();
    let changes = changes();
    state.apply(&changes[0]).unwrap();
    state.apply(&changes[1]).unwrap();
    assert_eq!(state.transfers.len(), 2);
    state.apply(&changes[2]).unwrap();
    let first = &state.transfers[&super::TransferId(1)];
    assert_eq!(first.relayed.bytes_to_client, 2000);
    assert_eq!(first.identity, "alice");
    state.apply(&changes[3]).unwrap();
    assert_eq!(
        state.transfers.keys().copied().collect::<Vec<_>>(),
        [super::TransferId(1)]
    );
    state.apply(&changes[4]).unwrap();
    assert_eq!(state, super::State::default());
}

#[test]
fn a_change_that_does_not_fit_changes_nothing() {
    let mut state = super::State::default();
    let changes = changes();
    // A change whose transfer isn't there: the client lost the one that started it.
    assert_eq!(
        state.apply(&changes[2]),
        Err(super::ApplyError::NoTransfer(super::TransferId(1)))
    );
    assert_eq!(
        state.apply(&changes[4]),
        Err(super::ApplyError::NoTransfer(super::TransferId(1)))
    );
    state.apply(&changes[0]).unwrap();
    let before = state.clone();
    assert_eq!(
        state.apply(&changes[0]),
        Err(super::ApplyError::TransferExists(super::TransferId(1)))
    );
    assert_eq!(state, before);
}

#[test]
fn a_snapshot_is_one_json_object_with_its_type() {
    let mut state = super::State::default();
    state.apply(&changes()[0]).unwrap();
    let message = super::Message::Snapshot(super::Snapshot {
        instance: super::InstanceId("a1b2".to_owned()),
        revision: super::Revision(1),
        state,
    });
    let json = serde_json::to_string(&message).unwrap();
    assert_eq!(
        json,
        "{\"type\":\"snapshot\",\"instance\":\"a1b2\",\"revision\":1,\"state\":{\"transfers\":\
         {\"1\":{\"identity\":\"alice\",\"peer\":\"192.0.2.7:50000\",\
         \"service\":\"git-upload-pack\",\"repository\":\"git@github.com:org/repo.git\",\
         \"started_at\":1800000000,\"relayed\":{\"bytes_to_upstream\":0,\"bytes_to_client\":0}}},\
         \"settings\":{\"config_file\":\"\",\"identities\":{},\"repositories\":[],\"rewrites\":[],\"hosts\":{},\"upstream_paths\":[],\"upstream_credentials\":{}},\"unknown_keys\":{},\"access_refusals\":{},\"prompts\":{}}}"
    );
    assert_eq!(
        serde_json::from_str::<super::Message>(&json).unwrap(),
        message
    );
}

#[test]
fn a_change_is_one_json_object_with_its_type_and_revision() {
    let changes = changes();
    let lines: Vec<String> = changes
        .iter()
        .zip(1..)
        .map(|(change, revision)| {
            serde_json::to_string(&super::Message::Change(super::RevisedChange {
                revision: super::Revision(revision),
                change: change.clone(),
            }))
            .unwrap()
        })
        .collect();
    assert_eq!(
        lines[2],
        "{\"revision\":3,\"type\":\"transfer_progressed\",\"id\":\"1\",\
         \"relayed\":{\"bytes_to_upstream\":10,\"bytes_to_client\":2000}}"
    );
    assert_eq!(
        lines[3],
        "{\"revision\":4,\"type\":\"transfer_ended\",\"id\":\"2\",\
         \"relayed\":{\"bytes_to_upstream\":0,\"bytes_to_client\":0},\
         \"ending\":{\"outcome\":\"terminated\"}}"
    );
    assert!(
        lines[4].ends_with("\"ending\":{\"outcome\":\"finished\",\"exit_status\":0}}"),
        "{}",
        lines[4]
    );
    // Each line reads back as the change it was.
    for ((line, change), revision) in lines.iter().zip(&changes).zip(1..) {
        let message: super::Message = serde_json::from_str(line).unwrap();
        assert_eq!(
            message,
            super::Message::Change(super::RevisedChange {
                revision: super::Revision(revision),
                change: change.clone(),
            }),
            "{line}"
        );
    }
}

#[test]
fn settings_change_as_a_whole() {
    let settings = super::Settings {
        config_file: "/etc/git-reflector/config.toml".to_owned(),
        identities: [("alice".to_owned(), vec!["ssh-ed25519 AAAA".to_owned()])].into(),
        repositories: vec![super::RepositoryRule {
            identities: Vec1::from_one("alice".to_owned()),
            urls: Vec1::from_one("git@github.com:org/*".to_owned()),
            upstream_credential: "me".to_owned(),
            fetch: true,
            push: vec![super::PushRule {
                refs: Vec1::from_one("*".to_owned()),
                create: true,
                update: true,
                delete: false,
            }],
            confirm: None,
        }],
        rewrites: Vec::new(),
        hosts: std::collections::BTreeMap::new(),
        upstream_paths: Vec::new(),
        upstream_credentials: std::collections::BTreeMap::new(),
    };
    let change = super::Change::SettingsChanged {
        settings: settings.clone(),
    };
    let mut state = super::State::default();
    state.apply(&changes()[0]).unwrap();
    state.apply(&change).unwrap();
    assert_eq!(state.settings, settings);
    // The transfers are as they were.
    assert_eq!(state.transfers.len(), 1);

    let json = serde_json::to_string(&super::Message::Change(super::RevisedChange {
        revision: super::Revision(2),
        change: change.clone(),
    }))
    .unwrap();
    assert!(
        json.starts_with(
            "{\"revision\":2,\"type\":\"settings_changed\",\"settings\":{\"config_file\":\
             \"/etc/git-reflector/config.toml\",\"identities\":{\"alice\":[\"ssh-ed25519 AAAA\"]},\
             \"repositories\":[{\"identities\":[\"alice\"],\"urls\":[\"git@github.com:org/*\"],\
             \"upstream_credential\":\"me\",\"fetch\":true,\"push\":[{\"refs\":[\"*\"],\
             \"create\":true,\"update\":true,\"delete\":false}]}]"
        ),
        "{json}"
    );
    let read: super::Message = serde_json::from_str(&json).unwrap();
    assert_eq!(
        read,
        super::Message::Change(super::RevisedChange {
            revision: super::Revision(2),
            change,
        })
    );
}

#[test]
fn unknown_keys_come_are_seen_again_and_go() {
    let unknown_key = |attempts| super::UnknownKey {
        key: "ssh-ed25519 AAAA".to_owned(),
        fingerprint: "SHA256:abc".to_owned(),
        attempts,
        first_seen: 1_800_000_000,
        last_seen: 1_800_000_000 + attempts,
        last_peer: "192.0.2.9:40000".parse().unwrap(),
        last_user: "git".to_owned(),
    };
    let id = super::UnknownKeyId(4);
    let mut state = super::State::default();
    state
        .apply(&super::Change::UnknownKeySeen {
            id,
            unknown_key: unknown_key(1),
        })
        .unwrap();
    // Seen again, it is replaced by what is known of it now.
    let again = super::Change::UnknownKeySeen {
        id,
        unknown_key: unknown_key(5),
    };
    state.apply(&again).unwrap();
    assert_eq!(state.unknown_keys.len(), 1);
    assert_eq!(state.unknown_keys[&id].attempts, 5);
    let json = serde_json::to_string(&again).unwrap();
    assert_eq!(
        json,
        "{\"type\":\"unknown_key_seen\",\"id\":\"4\",\"unknown_key\":{\"key\":\"ssh-ed25519 AAAA\",\
         \"fingerprint\":\"SHA256:abc\",\"attempts\":5,\"first_seen\":1800000000,\
         \"last_seen\":1800000005,\"last_peer\":\"192.0.2.9:40000\",\"last_user\":\"git\"}}"
    );
    assert_eq!(serde_json::from_str::<super::Change>(&json).unwrap(), again);

    let forgotten = super::Change::UnknownKeyForgotten { id };
    state.apply(&forgotten).unwrap();
    assert!(state.unknown_keys.is_empty());
    assert_eq!(
        state.apply(&forgotten),
        Err(super::ApplyError::NoUnknownKey(id))
    );
}

#[test]
fn access_refusals_come_are_seen_again_and_go() {
    let access_refusal = |attempts| super::AccessRefusal {
        identity: "alice".to_owned(),
        repository: "git@github.com:org/repo.git".to_owned(),
        reason: super::AccessRefusalReason::UnknownRepository,
        read: true,
        write: attempts > 1,
        attempts,
        first_seen: 1_800_000_000,
        last_seen: 1_800_000_000 + attempts,
        last_peer: "192.0.2.9:40000".parse().unwrap(),
    };
    let id = super::AccessRefusalId(4);
    let mut state = super::State::default();
    state
        .apply(&super::Change::AccessRefusalSeen {
            id,
            access_refusal: access_refusal(1),
        })
        .unwrap();
    // Seen again, it is replaced by what is known of it now.
    let again = super::Change::AccessRefusalSeen {
        id,
        access_refusal: access_refusal(5),
    };
    state.apply(&again).unwrap();
    assert_eq!(state.access_refusals.len(), 1);
    assert_eq!(state.access_refusals[&id].attempts, 5);
    assert!(state.access_refusals[&id].write);
    let json = serde_json::to_string(&again).unwrap();
    assert_eq!(
        json,
        concat!(
            r#"{"type":"access_refusal_seen","id":"4","access_refusal":{"identity":"alice","#,
            r#""repository":"git@github.com:org/repo.git","reason":"unknown_repository","#,
            r#""read":true,"write":true,"attempts":5,"first_seen":1800000000,"#,
            r#""last_seen":1800000005,"last_peer":"192.0.2.9:40000"}}"#,
        )
    );
    assert_eq!(serde_json::from_str::<super::Change>(&json).unwrap(), again);

    let forgotten = super::Change::AccessRefusalForgotten { id };
    state.apply(&forgotten).unwrap();
    assert!(state.access_refusals.is_empty());
    assert_eq!(
        state.apply(&forgotten),
        Err(super::ApplyError::NoAccessRefusal(id))
    );
}

#[test]
fn an_access_refusals_reason_is_in_snake_case() {
    for (reason, json) in [
        (
            super::AccessRefusalReason::UnknownRepository,
            r#""unknown_repository""#,
        ),
        (super::AccessRefusalReason::NotAllowed, r#""not_allowed""#),
    ] {
        assert_eq!(serde_json::to_string(&reason).unwrap(), json);
    }
}

#[test]
fn a_prompt_opens_and_closes() {
    let id = super::PromptId(3);
    let opened = super::Change::PromptOpened {
        id,
        prompt: super::Prompt {
            identity: "alice".to_owned(),
            peer: "192.0.2.7:50000".parse().unwrap(),
            service: super::GitService::ReceivePack,
            repository: "git@github.com:org/repo.git".to_owned(),
            asked_at: 1_800_000_000,
            expires_at: 1_800_000_060,
            seen: false,
        },
    };
    let seen = super::Change::PromptSeen { id };
    let closed = super::Change::PromptClosed {
        id,
        outcome: super::PromptOutcome::Allowed,
    };
    let mut state = super::State::default();
    assert_eq!(state.apply(&closed), Err(super::ApplyError::NoPrompt(id)));
    state.apply(&opened).unwrap();
    assert_eq!(state.prompts[&id].identity, "alice");
    assert_eq!(
        state.apply(&opened),
        Err(super::ApplyError::PromptExists(id))
    );
    // A client says it has the prompt, which is seen from then on.
    assert!(!state.prompts[&id].seen);
    state.apply(&seen).unwrap();
    assert!(state.prompts[&id].seen);
    state.apply(&seen).unwrap();
    assert_eq!(
        serde_json::to_string(&seen).unwrap(),
        "{\"type\":\"prompt_seen\",\"id\":\"3\"}"
    );
    state.apply(&closed).unwrap();
    assert!(state.prompts.is_empty());
    assert_eq!(state.apply(&seen), Err(super::ApplyError::NoPrompt(id)));
    // A prompt from before there was such a thing is one nobody has said it of.
    let old = "{\"identity\":\"alice\",\"peer\":\"192.0.2.7:50000\",\"service\":\"git-receive-pack\",\
               \"repository\":\"r\",\"asked_at\":1,\"expires_at\":2}";
    assert!(!serde_json::from_str::<super::Prompt>(old).unwrap().seen);
    assert_eq!(
        serde_json::to_string(&super::PromptOutcome::Unseen).unwrap(),
        "\"unseen\""
    );
    assert_eq!(
        serde_json::to_string(&closed).unwrap(),
        "{\"type\":\"prompt_closed\",\"id\":\"3\",\"outcome\":\"allowed\"}"
    );
    let json = serde_json::to_string(&opened).unwrap();
    assert!(
        json.starts_with(
            "{\"type\":\"prompt_opened\",\"id\":\"3\",\"prompt\":{\"identity\":\"alice\""
        ),
        "{json}"
    );
    assert_eq!(
        serde_json::from_str::<super::Change>(&json).unwrap(),
        opened
    );
}

#[test]
fn a_credential_is_an_object_with_the_keys_of_its_kind() {
    let credentials = [
        (
            super::Credential::Agent {
                agent: super::AgentKey::Any,
            },
            "{\"agent\":\"*\"}",
        ),
        (
            super::Credential::Agent {
                agent: super::AgentKey::Fingerprint("SHA256:abc".to_owned()),
            },
            "{\"agent\":\"SHA256:abc\"}",
        ),
        (
            super::Credential::KeyFile {
                key_file: "/etc/gr/key".to_owned(),
                passphrase_env: None,
            },
            "{\"key_file\":\"/etc/gr/key\"}",
        ),
        (
            super::Credential::KeyFile {
                key_file: "/etc/gr/key".to_owned(),
                passphrase_env: Some("KEY_PASSPHRASE".to_owned()),
            },
            "{\"key_file\":\"/etc/gr/key\",\"passphrase_env\":\"KEY_PASSPHRASE\"}",
        ),
    ];
    for (credential, json) in credentials {
        assert_eq!(serde_json::to_string(&credential).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<super::Credential>(json).unwrap(),
            credential
        );
    }
    // A list of them is in the settings as it is in a change, which is read from its type on.
    let settings = super::Settings {
        upstream_credentials: [(
            "me".to_owned(),
            Vec1::from_one(super::Credential::Agent {
                agent: super::AgentKey::Any,
            }),
        )]
        .into(),
        ..Default::default()
    };
    let change = super::Message::Change(super::RevisedChange {
        revision: super::Revision(1),
        change: super::Change::SettingsChanged { settings },
    });
    let json = serde_json::to_string(&change).unwrap();
    assert!(
        json.ends_with("\"upstream_credentials\":{\"me\":[{\"agent\":\"*\"}]}}}"),
        "{json}"
    );
    assert_eq!(
        serde_json::from_str::<super::Message>(&json).unwrap(),
        change
    );
}

#[test]
fn a_git_service_is_the_name_of_its_program() {
    let services = [
        (super::GitService::UploadPack, "\"git-upload-pack\""),
        (super::GitService::UploadArchive, "\"git-upload-archive\""),
        (super::GitService::ReceivePack, "\"git-receive-pack\""),
    ];
    for (service, json) in services {
        assert_eq!(serde_json::to_string(&service).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<super::GitService>(json).unwrap(),
            service
        );
    }
}
