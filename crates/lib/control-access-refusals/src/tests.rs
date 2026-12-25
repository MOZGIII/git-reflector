//! Tests of the access refusals in the state.

use gr_ssh_server::AccessRefusals as _;
use gr_ssh_server::access_refusals::{Access, Reason};
use mitsein::prelude::*;

/// A store and its access refusals.
fn access_refusals() -> (
    std::sync::Arc<gr_control_store::Store>,
    super::AccessRefusals,
) {
    let store = std::sync::Arc::new(gr_control_store::Store::new(gr_control_state::InstanceId(
        "test".to_owned(),
    )));
    let access_refusals = super::AccessRefusals::new(std::sync::Arc::clone(&store));
    (store, access_refusals)
}

/// The identity `alice`.
fn alice() -> gr_policy::IdentityName {
    "alice".parse().unwrap()
}

/// The repository `name` of an organization on an upstream.
fn repository(name: &str) -> gr_repo_url::Url {
    format!("git@github.com:org/{name}.git").parse().unwrap()
}

/// A refusal of `access` to `repository` for `identity`, for `reason`.
fn attempt<'a>(
    identity: &'a gr_policy::IdentityName,
    repository: &'a gr_repo_url::Url,
    access: Access,
    reason: Reason,
) -> gr_ssh_server::access_refusals::Attempt<'a> {
    gr_ssh_server::access_refusals::Attempt {
        identity,
        peer: std::net::SocketAddr::from(([192, 0, 2, 9], 40000)),
        repository,
        access,
        reason,
    }
}

/// A policy whose rules, if any, let `alice` do what `allows` says with `repository`.
fn policy(
    repository: &gr_repo_url::Url,
    allows: Option<gr_policy::access::Allows>,
) -> gr_policy::Policy<()> {
    let pattern: gr_repo_url::Pattern = repository.exact_spelling().parse().unwrap();
    gr_policy::Policy {
        identities: std::collections::HashMap::new(),
        upstream_paths: vec![gr_policy::UpstreamPaths {
            url: pattern.clone(),
            options: gr_repo_url::pattern::MatchOptions::default(),
        }],
        rewrites: Vec::new(),
        access: allows
            .into_iter()
            .map(|allows| gr_policy::access::Rule {
                identities: Vec1::from_one(alice()),
                urls: Vec1::from_one(pattern.clone()),
                allows,
                upstream_credential: (),
                confirm: false,
            })
            .collect(),
    }
}

/// Push rules for a rule that allows pushing. What they say of the refs comes after the
/// access rules, and is nothing these go by.
fn push_rules() -> gr_policy::access::PushRules {
    gr_policy::access::PushRules(Vec1::from_one(gr_policy::access::PushRule {
        refs: gr_policy::access::RefFilter::Any,
        pushes: gr_policy::access::Pushes::Refused,
    }))
}

#[test]
fn a_refusal_is_kept_with_who_asked_for_what_and_why() {
    let (store, access_refusals) = access_refusals();
    let (alice, repo) = (alice(), repository("repo"));
    access_refusals.seen(&attempt(
        &alice,
        &repo,
        Access::Read,
        Reason::UnknownRepository,
    ));
    let state = store.snapshot().state;
    let (id, kept) = state.access_refusals.iter().next().unwrap();
    assert_eq!(*id, gr_control_state::AccessRefusalId(1));
    assert_eq!(kept.identity, "alice");
    assert_eq!(kept.repository, "git@github.com:org/repo.git");
    assert_eq!(
        kept.reason,
        gr_control_state::AccessRefusalReason::UnknownRepository
    );
    assert!(kept.read && !kept.write);
    assert_eq!(kept.attempts, 1);
    assert_eq!(kept.first_seen, kept.last_seen);
    assert!(kept.first_seen > 1_700_000_000);
}

#[test]
fn a_refusal_seen_again_is_one_refusal_and_seldom_a_change() {
    let (store, access_refusals) = access_refusals();
    let (alice, repo) = (alice(), repository("repo"));
    let fetch = attempt(&alice, &repo, Access::Read, Reason::UnknownRepository);
    for _ in 0..500 {
        access_refusals.seen(&fetch);
    }
    // Five hundred refusals at once are the first change and no more.
    assert_eq!(store.snapshot().revision, gr_control_state::Revision(1));
    assert_eq!(store.snapshot().state.access_refusals.len(), 1);
    // A push is news of the same refusal, and told at once.
    access_refusals.seen(&attempt(
        &alice,
        &repo,
        Access::Write,
        Reason::UnknownRepository,
    ));
    assert_eq!(store.snapshot().revision, gr_control_state::Revision(2));
    let state = store.snapshot().state;
    let kept = state.access_refusals.values().next().unwrap();
    assert!(kept.read && kept.write);
    assert_eq!(kept.attempts, 501);
    std::thread::sleep(super::SEEN_AGAIN_INTERVAL.get());
    access_refusals.seen(&fetch);
    let state = store.snapshot().state;
    assert_eq!(state.access_refusals.len(), 1);
    assert_eq!(state.access_refusals.values().next().unwrap().attempts, 502);
}

#[test]
fn another_identity_or_repository_is_another_refusal() {
    let (store, access_refusals) = access_refusals();
    let (alice, bob) = (alice(), "bob".parse().unwrap());
    let (first, second) = (repository("first"), repository("second"));
    for (identity, repo) in [(&alice, &first), (&alice, &second), (&bob, &first)] {
        access_refusals.seen(&attempt(
            identity,
            repo,
            Access::Read,
            Reason::UnknownRepository,
        ));
    }
    assert_eq!(store.snapshot().state.access_refusals.len(), 3);
}

#[test]
fn only_so_many_are_kept_and_the_oldest_goes() {
    let (store, access_refusals) = access_refusals();
    let alice = alice();
    let refuse = |name: &str| {
        let repo = repository(name);
        access_refusals.seen(&attempt(
            &alice,
            &repo,
            Access::Read,
            Reason::UnknownRepository,
        ));
    };
    for number in 0..super::KEPT_LIMIT.get() {
        refuse(&format!("repo-{number}"));
    }
    refuse("newest");
    let state = store.snapshot().state;
    assert_eq!(state.access_refusals.len(), super::KEPT_LIMIT.get());
    // The first one made room for the last.
    assert!(
        !state
            .access_refusals
            .contains_key(&gr_control_state::AccessRefusalId(1))
    );
    let newest = u64::try_from(super::KEPT_LIMIT.get()).unwrap() + 1;
    assert_eq!(
        state.access_refusals[&gr_control_state::AccessRefusalId(newest)].repository,
        "git@github.com:org/newest.git"
    );
}

#[test]
fn a_refusal_is_forgotten_by_name_and_is_a_new_one_after() {
    let (store, access_refusals) = access_refusals();
    let (alice, repo) = (alice(), repository("repo"));
    let fetch = attempt(&alice, &repo, Access::Read, Reason::UnknownRepository);
    access_refusals.seen(&fetch);
    let id = gr_control_state::AccessRefusalId(1);
    access_refusals.forget(id).unwrap();
    assert_eq!(access_refusals.forget(id), Err(super::ForgetError(id)));
    assert!(store.snapshot().state.access_refusals.is_empty());
    access_refusals.seen(&fetch);
    assert!(
        store
            .snapshot()
            .state
            .access_refusals
            .contains_key(&gr_control_state::AccessRefusalId(2))
    );
}

#[test]
fn a_refusal_goes_by_the_rules_in_use() {
    let (store, access_refusals) = access_refusals();
    let (alice, repo) = (alice(), repository("repo"));
    for access in [Access::Read, Access::Write] {
        access_refusals.seen(&attempt(&alice, &repo, access, Reason::UnknownRepository));
    }
    let kept = || {
        let state = store.snapshot().state;
        state.access_refusals.values().next().cloned()
    };
    // Rules that still refuse it all leave it as it is, and make no change.
    let revision = store.snapshot().revision;
    access_refusals.recheck(&policy(&repo, None));
    assert_eq!(store.snapshot().revision, revision);
    // A rule that lets it fetch leaves the push, which is refused for another reason now.
    access_refusals.recheck(&policy(&repo, Some(gr_policy::access::Allows::Fetch)));
    let left = kept().unwrap();
    assert_eq!(
        left.reason,
        gr_control_state::AccessRefusalReason::NotAllowed
    );
    assert!(!left.read && left.write);
    // A rule that lets it push too leaves nothing.
    let both = gr_policy::access::Allows::FetchAndPush(push_rules());
    access_refusals.recheck(&policy(&repo, Some(both)));
    assert_eq!(kept(), None);
}

#[test]
fn a_refusal_seen_for_another_reason_starts_over() {
    let (store, access_refusals) = access_refusals();
    let (alice, repo) = (alice(), repository("repo"));
    access_refusals.seen(&attempt(
        &alice,
        &repo,
        Access::Read,
        Reason::UnknownRepository,
    ));
    access_refusals.seen(&attempt(&alice, &repo, Access::Write, Reason::NotAllowed));
    let state = store.snapshot().state;
    let kept = state.access_refusals.values().next().unwrap();
    assert_eq!(
        kept.reason,
        gr_control_state::AccessRefusalReason::NotAllowed
    );
    assert!(!kept.read && kept.write);
    assert_eq!(kept.attempts, 2);
}

#[test]
fn a_repository_with_too_long_a_name_is_not_kept() {
    let (store, access_refusals) = access_refusals();
    let (alice, repo) = (alice(), repository(&"x".repeat(100_000)));
    access_refusals.seen(&attempt(
        &alice,
        &repo,
        Access::Read,
        Reason::UnknownRepository,
    ));
    assert!(store.snapshot().state.access_refusals.is_empty());
}
