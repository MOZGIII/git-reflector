//! Tests of the store's revisions and of what its followers see.

/// A store for a run named `test`.
fn store() -> super::Store {
    super::Store::new(gr_control_state::InstanceId("test".to_owned()))
}

/// The start of transfer `id`.
fn started(id: u64) -> gr_control_state::Change {
    gr_control_state::Change::TransferStarted {
        id: gr_control_state::TransferId(id),
        transfer: gr_control_state::Transfer {
            identity: "alice".to_owned(),
            peer: "192.0.2.7:50000".parse().unwrap(),
            service: gr_control_state::GitService::UploadPack,
            repository: "git@github.com:org/repo.git".to_owned(),
            started_at: 1_800_000_000,
            relayed: gr_control_state::RelayedBytes::default(),
        },
    }
}

/// The end of transfer `id`.
fn ended(id: u64) -> gr_control_state::Change {
    gr_control_state::Change::TransferEnded {
        id: gr_control_state::TransferId(id),
        relayed: gr_control_state::RelayedBytes::default(),
        ending: gr_control_state::Ending::Terminated,
    }
}

#[test]
fn each_change_is_one_revision() {
    let store = store();
    assert_eq!(store.snapshot().revision, gr_control_state::Revision(0));
    assert_eq!(store.apply(started(1)), Ok(gr_control_state::Revision(1)));
    assert_eq!(store.apply(started(2)), Ok(gr_control_state::Revision(2)));
    // A change that doesn't fit is no change, and takes no revision.
    assert_eq!(
        store.apply(started(2)),
        Err(gr_control_state::ApplyError::TransferExists(
            gr_control_state::TransferId(2)
        ))
    );
    assert_eq!(store.apply(ended(1)), Ok(gr_control_state::Revision(3)));
    let snapshot = store.snapshot();
    assert_eq!(snapshot.revision, gr_control_state::Revision(3));
    assert_eq!(snapshot.instance.0, "test");
    assert_eq!(
        snapshot.state.transfers.keys().copied().collect::<Vec<_>>(),
        [gr_control_state::TransferId(2)]
    );
}

#[tokio::test]
async fn a_follower_gets_the_state_and_every_change_after_it() {
    let store = store();
    store.apply(started(1)).unwrap();
    let mut following = store.follow();
    assert_eq!(following.snapshot.revision, gr_control_state::Revision(1));
    store.apply(started(2)).unwrap();
    store.apply(ended(1)).unwrap();

    // The snapshot with the changes applied is the store's state, at each revision.
    let mut state = following.snapshot.state.clone();
    let mut revision = following.snapshot.revision;
    for _ in 0..2 {
        let revised = following.changes.recv().await.unwrap();
        assert_eq!(revised.revision, revision.next());
        state.apply(&revised.change).unwrap();
        revision = revised.revision;
    }
    assert_eq!(revision, store.snapshot().revision);
    assert_eq!(state, store.snapshot().state);
    assert!(following.changes.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn followers_that_join_amid_changes_miss_none() {
    let store = std::sync::Arc::new(store());
    let writer = tokio::spawn({
        let store = std::sync::Arc::clone(&store);
        async move {
            for id in 0..500 {
                store.apply(started(id)).unwrap();
                if id % 3 == 0 {
                    store.apply(ended(id)).unwrap();
                }
                tokio::task::yield_now().await;
            }
        }
    });
    let followers: Vec<_> = (0..8)
        .map(|_| {
            let store = std::sync::Arc::clone(&store);
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                store.follow()
            })
        })
        .collect();
    writer.await.unwrap();
    let end = store.snapshot();
    for follower in followers {
        let mut following = follower.await.unwrap();
        let mut state = following.snapshot.state;
        let mut revision = following.snapshot.revision;
        while let Ok(revised) = following.changes.try_recv() {
            assert_eq!(revised.revision, revision.next());
            state.apply(&revised.change).unwrap();
            revision = revised.revision;
        }
        assert_eq!(revision, end.revision);
        assert_eq!(state, end.state);
    }
}

#[tokio::test]
async fn a_follower_too_far_behind_is_dropped_with_its_changes_in_order() {
    let store = store();
    let mut slow = store.follow();
    let mut gone = store.follow();
    gone.changes.close();
    for id in 0..=u64::try_from(super::FOLLOWER_QUEUE.get()).unwrap() {
        store.apply(started(id)).unwrap();
    }
    // What the slow follower did get is whole and in order, and then its stream ends.
    let mut revision = slow.snapshot.revision;
    let mut count = 0;
    while let Some(revised) = slow.changes.recv().await {
        assert_eq!(revised.revision, revision.next());
        revision = revised.revision;
        count += 1;
    }
    assert_eq!(count, super::FOLLOWER_QUEUE.get());
    // The store goes on without either.
    assert_eq!(store.inner().followers.len(), 0);
    store.apply(ended(0)).unwrap();
}
