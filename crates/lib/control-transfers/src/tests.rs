//! Tests of the transfers in the state.

use gr_ssh_server::Activity as _;

/// A store and its transfers.
fn transfers() -> (std::sync::Arc<gr_control_store::Store>, super::Transfers) {
    let store = std::sync::Arc::new(gr_control_store::Store::new(gr_control_state::InstanceId(
        "test".to_owned(),
    )));
    let transfers = super::Transfers::new(std::sync::Arc::clone(&store));
    (store, transfers)
}

/// A fetch by `identity`, as the server reports it.
fn fetch(identity: &str) -> gr_ssh_server::activity::Transfer<'_> {
    gr_ssh_server::activity::Transfer {
        identity,
        peer: std::net::SocketAddr::from(([192, 0, 2, 7], 50000)),
        service: gr_ssh_server::command::GitService::UploadPack,
        repository: "git@github.com:org/repo.git",
    }
}

#[test]
fn a_transfer_is_in_the_state_from_its_start_to_its_end() {
    let (store, transfers) = transfers();
    let terminate = tokio_util::sync::CancellationToken::new();
    let running = transfers.transfer_started(&fetch("alice"), terminate);
    let state = store.snapshot().state;
    let (id, transfer) = state.transfers.iter().next().unwrap();
    assert_eq!(*id, gr_control_state::TransferId(1));
    assert_eq!(transfer.identity, "alice");
    assert_eq!(transfer.service, gr_control_state::GitService::UploadPack);
    assert_eq!(transfer.repository, "git@github.com:org/repo.git");
    assert!(transfer.started_at > 1_700_000_000);

    let mut following = store.follow();
    running.relayed(gr_ssh_server::metrics::Direction::ToClient, 700);
    running.ended(&gr_ssh_server::activity::Ending::Finished(0));
    assert!(store.snapshot().state.transfers.is_empty());
    // The end has the whole count, whatever of the progress was told before it.
    let mut last = None;
    while let Ok(revised) = following.changes.try_recv() {
        last = Some(revised);
    }
    assert_eq!(
        last.unwrap().change,
        gr_control_state::Change::TransferEnded {
            id: gr_control_state::TransferId(1),
            relayed: gr_control_state::RelayedBytes {
                bytes_to_upstream: 0,
                bytes_to_client: 700,
            },
            ending: gr_control_state::Ending::Finished { exit_status: 0 },
        }
    );

    // It ended once: letting go of it afterwards changes nothing.
    let revision = store.snapshot().revision;
    drop(running);
    assert_eq!(store.snapshot().revision, revision);
}

#[test]
fn terminating_cancels_that_transfer_only() {
    let (store, transfers) = transfers();
    let first = tokio_util::sync::CancellationToken::new();
    let second = tokio_util::sync::CancellationToken::new();
    let running_first = transfers.transfer_started(&fetch("alice"), first.clone());
    let _running_second = transfers.transfer_started(&fetch("bob"), second.clone());

    transfers
        .terminate(gr_control_state::TransferId(1))
        .unwrap();
    assert!(first.is_cancelled());
    assert!(!second.is_cancelled());
    // The transfer stays in the state until the server ends it.
    assert_eq!(store.snapshot().state.transfers.len(), 2);
    running_first.ended(&gr_ssh_server::activity::Ending::Terminated);
    assert_eq!(store.snapshot().state.transfers.len(), 1);

    // One that ended, or never was, can't be terminated.
    for id in [1, 7] {
        let id = gr_control_state::TransferId(id);
        assert_eq!(transfers.terminate(id), Err(super::TerminateError(id)));
    }
}

#[test]
fn progress_reaches_the_state_a_few_times_a_second() {
    let (store, transfers) = transfers();
    let running =
        transfers.transfer_started(&fetch("alice"), tokio_util::sync::CancellationToken::new());
    let start = store.snapshot().revision;
    for _ in 0..1000 {
        running.relayed(gr_ssh_server::metrics::Direction::ToUpstream, 10);
    }
    // A thousand pieces at once are at most one change.
    assert!(store.snapshot().revision.0 <= start.0 + 1);
    std::thread::sleep(super::PROGRESS_INTERVAL.get());
    running.relayed(gr_ssh_server::metrics::Direction::ToUpstream, 10);
    let snapshot = store.snapshot();
    let transfer = snapshot.state.transfers.values().next().unwrap();
    assert_eq!(transfer.relayed.bytes_to_upstream, 10_010);
}

#[test]
fn a_transfer_let_go_of_without_an_end_leaves_the_state() {
    let (store, transfers) = transfers();
    let running =
        transfers.transfer_started(&fetch("alice"), tokio_util::sync::CancellationToken::new());
    assert_eq!(store.snapshot().state.transfers.len(), 1);
    drop(running);
    assert!(store.snapshot().state.transfers.is_empty());
    assert_eq!(
        transfers.terminate(gr_control_state::TransferId(1)),
        Err(super::TerminateError(gr_control_state::TransferId(1)))
    );
}
