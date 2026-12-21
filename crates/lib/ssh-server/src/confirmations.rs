//! Asking before a request goes ahead: for the rules that say someone is to confirm what
//! they allow.

/// Asks whether requests may go ahead.
pub trait Confirmations: std::fmt::Debug + Send + Sync {
    /// Asks whether `transfer`, which a rule allows if it is confirmed, may go ahead. The
    /// request waits for the answer; dropping the future withdraws the question.
    fn confirm<'a>(&'a self, transfer: &'a crate::activity::Transfer<'a>) -> ConfirmFuture<'a>;
}

/// A question on its way to an answer.
pub type ConfirmFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Answer> + Send + 'a>>;

/// What became of a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The request may go ahead.
    Allowed,

    /// The request may not go ahead.
    Denied,

    /// Nobody answered in time.
    Unanswered,

    /// There is nobody to ask.
    NobodyToAsk,
}

/// Has nobody to ask.
impl Confirmations for () {
    fn confirm<'a>(&'a self, _transfer: &'a crate::activity::Transfer<'a>) -> ConfirmFuture<'a> {
        Box::pin(std::future::ready(Answer::NobodyToAsk))
    }
}
