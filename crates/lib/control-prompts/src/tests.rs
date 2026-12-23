//! Tests of the prompts in the state and of their answers.

use gr_ssh_server::Confirmations as _;

/// A store and its prompts, which wait a minute.
fn prompts() -> (std::sync::Arc<gr_control_store::Store>, super::Prompts) {
    let store = std::sync::Arc::new(gr_control_store::Store::new(gr_control_state::InstanceId(
        "test".to_owned(),
    )));
    let timeout = gr_nonzero_duration::NonZeroDuration::from_secs(60).unwrap();
    let prompts = super::Prompts::new(std::sync::Arc::clone(&store), timeout);
    (store, prompts)
}

/// A push by alice.
fn push() -> gr_ssh_server::activity::Transfer<'static> {
    gr_ssh_server::activity::Transfer {
        identity: "alice",
        peer: std::net::SocketAddr::from(([192, 0, 2, 7], 50000)),
        service: gr_ssh_server::command::GitService::ReceivePack,
        repository: "git@github.com:org/repo.git",
    }
}

/// Waits until `store`'s state has a prompt, and returns its name.
async fn opened(store: &gr_control_store::Store) -> gr_control_state::PromptId {
    loop {
        if let Some(id) = store.snapshot().state.prompts.keys().next() {
            return *id;
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn with_nobody_to_ask_the_answer_is_at_once() {
    let (store, prompts) = prompts();
    let transfer = push();
    assert_eq!(
        prompts.confirm(&transfer).await,
        gr_ssh_server::confirmations::Answer::NobodyToAsk
    );
    assert_eq!(store.snapshot().revision, gr_control_state::Revision(0));
    // An answerer that left counts no more.
    drop(prompts.answerer());
    assert_eq!(
        prompts.confirm(&transfer).await,
        gr_ssh_server::confirmations::Answer::NobodyToAsk
    );
}

#[tokio::test]
async fn a_prompt_waits_in_the_state_for_its_answer() {
    for (allow, answer, outcome) in [
        (
            true,
            gr_ssh_server::confirmations::Answer::Allowed,
            gr_control_state::PromptOutcome::Allowed,
        ),
        (
            false,
            gr_ssh_server::confirmations::Answer::Denied,
            gr_control_state::PromptOutcome::Denied,
        ),
    ] {
        let (store, prompts) = prompts();
        let _answerer = prompts.answerer();
        let mut following = store.follow();
        let transfer = push();
        let asking = prompts.confirm(&transfer);
        let answering = async {
            let id = opened(&store).await;
            let prompt = store.snapshot().state.prompts[&id].clone();
            assert_eq!(prompt.identity, "alice");
            assert_eq!(prompt.service, gr_control_state::GitService::ReceivePack);
            assert_eq!(prompt.expires_at, prompt.asked_at + 60);
            prompts.answer(id, allow).unwrap();
            // The first answer is the answer.
            assert_eq!(prompts.answer(id, !allow), Err(super::AnswerError(id)));
            id
        };
        let (got, id) = tokio::join!(asking, answering);
        assert_eq!(got, answer);
        assert!(store.snapshot().state.prompts.is_empty());
        let mut last = None;
        while let Ok(revised) = following.changes.try_recv() {
            last = Some(revised);
        }
        assert_eq!(
            last.unwrap().change,
            gr_control_state::Change::PromptClosed { id, outcome }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_prompt_nobody_answers_times_out() {
    let (store, prompts) = prompts();
    let _answerer = prompts.answerer();
    let mut following = store.follow();
    let transfer = push();
    // A client has the prompt, and says so twice, which is as good as once.
    let seeing = async {
        let id = opened(&store).await;
        prompts.seen(id).unwrap();
        prompts.seen(id).unwrap();
        assert!(store.snapshot().state.prompts[&id].seen);
    };
    let started = tokio::time::Instant::now();
    // The clock is the test's: the minute passes as soon as nothing else can run.
    let (answer, ()) = tokio::join!(prompts.confirm(&transfer), seeing);
    assert_eq!(answer, gr_ssh_server::confirmations::Answer::Unanswered);
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(60));
    assert!(store.snapshot().state.prompts.is_empty());
    let mut last = None;
    while let Ok(revised) = following.changes.try_recv() {
        last = Some(revised);
    }
    assert!(matches!(
        last.unwrap().change,
        gr_control_state::Change::PromptClosed {
            outcome: gr_control_state::PromptOutcome::Unanswered,
            ..
        }
    ));
    // Its name is no prompt's any more.
    let id = gr_control_state::PromptId(1);
    assert_eq!(prompts.answer(id, true), Err(super::AnswerError(id)));
    assert_eq!(prompts.seen(id), Err(super::AnswerError(id)));
}

#[tokio::test(start_paused = true)]
async fn a_prompt_no_client_says_it_has_is_as_good_as_nobody_to_ask() {
    let (store, prompts) = prompts();
    // A client is counted, and takes nothing in: its stream is open and it is stalled.
    let _answerer = prompts.answerer();
    let mut following = store.follow();
    let transfer = push();
    let started = tokio::time::Instant::now();
    assert_eq!(
        prompts.confirm(&transfer).await,
        gr_ssh_server::confirmations::Answer::NobodyToAsk
    );
    // The request waited for a client's word, not for the minute an answer gets.
    assert_eq!(started.elapsed(), super::SEEN_WITHIN.get());
    let mut last = None;
    while let Ok(revised) = following.changes.try_recv() {
        last = Some(revised);
    }
    assert!(matches!(
        last.unwrap().change,
        gr_control_state::Change::PromptClosed {
            outcome: gr_control_state::PromptOutcome::Unseen,
            ..
        }
    ));
}

#[tokio::test(start_paused = true)]
async fn an_answer_needs_no_word_before_it_and_a_short_wait_runs_out_as_unanswered() {
    let (store, prompts) = prompts();
    let _answerer = prompts.answerer();
    let transfer = push();
    let answering = async {
        let id = opened(&store).await;
        prompts.answer(id, true).unwrap();
    };
    let (answer, ()) = tokio::join!(prompts.confirm(&transfer), answering);
    assert_eq!(answer, gr_ssh_server::confirmations::Answer::Allowed);

    // Where an answer gets no longer than a client's word does, the answer's time runs out.
    let timeout = gr_nonzero_duration::NonZeroDuration::from_secs(2).unwrap();
    let prompts = super::Prompts::new(std::sync::Arc::clone(&store), timeout);
    let _answerer = prompts.answerer();
    assert_eq!(
        prompts.confirm(&transfer).await,
        gr_ssh_server::confirmations::Answer::Unanswered
    );
}

#[tokio::test]
async fn a_question_that_is_dropped_withdraws_its_prompt() {
    let (store, prompts) = prompts();
    let _answerer = prompts.answerer();
    let transfer = push();
    {
        let asking = prompts.confirm(&transfer);
        tokio::pin!(asking);
        tokio::select! {
            _ = &mut asking => panic!("nobody answered"),
            id = opened(&store) => assert_eq!(id, gr_control_state::PromptId(1)),
        }
    }
    assert!(store.snapshot().state.prompts.is_empty());
    let id = gr_control_state::PromptId(1);
    assert_eq!(prompts.answer(id, true), Err(super::AnswerError(id)));
}

#[tokio::test]
async fn the_last_answerer_leaving_ends_the_prompts_that_wait() {
    let (store, prompts) = prompts();
    let first = prompts.answerer();
    let second = prompts.answerer();
    let transfer = push();
    let asking = prompts.confirm(&transfer);
    let leaving = async {
        opened(&store).await;
        // One of two leaving changes nothing.
        drop(first);
        tokio::task::yield_now().await;
        assert_eq!(store.snapshot().state.prompts.len(), 1);
        drop(second);
    };
    let (answer, ()) = tokio::join!(asking, leaving);
    assert_eq!(answer, gr_ssh_server::confirmations::Answer::Unanswered);
    assert!(store.snapshot().state.prompts.is_empty());
}
