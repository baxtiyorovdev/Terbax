//! Questions a server asks during keyboard-interactive login: one-time codes, passwords,
//! or a choice of the second factor.

use crate::SessionId;
use crypto::SecretBytes;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use tokio::sync::{mpsc, oneshot};

/// Most questions accepted in one request.
pub(crate) const MAX_PROMPTS: usize = 16;

const MAX_LINE_CHARS: usize = 300;
const MAX_INSTRUCTION_CHARS: usize = 2000;

/// One question of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractivePrompt {
    /// Text of the question, for example `Verification code:`.
    pub text: String,
    /// Whether the answer may be shown while it is typed.
    pub echo: bool,
}

/// Questions that the user has to answer to continue logging in.
///
/// The texts come from the server, without control characters and cut to a sane length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveAuthRequest {
    /// Session that is waiting for the answers.
    pub session_id: SessionId,
    /// Server that asks. With jump hosts this may be one of them.
    pub hostname: String,
    /// Port of that server.
    pub port: u16,
    /// User who logs in there.
    pub username: String,
    /// Optional heading from the server.
    pub name: String,
    /// Optional explanation from the server.
    pub instructions: String,
    /// The questions, never empty.
    pub prompts: Vec<InteractivePrompt>,
    /// The server refused the previous answers and asks again.
    pub retry: bool,
}

/// Asks the user to answer the questions of a server.
pub trait InteractiveAuthHandler: Send + Sync + fmt::Debug {
    /// Returns one answer per prompt, or `None` to give up on the connection.
    fn answer(
        &self,
        request: InteractiveAuthRequest,
    ) -> Pin<Box<dyn Future<Output = Option<Vec<SecretBytes>>> + Send>>;
}

/// Gives up on every request. Used when no user interface is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectInteractiveAuth;

impl InteractiveAuthHandler for RejectInteractiveAuth {
    fn answer(
        &self,
        _request: InteractiveAuthRequest,
    ) -> Pin<Box<dyn Future<Output = Option<Vec<SecretBytes>>> + Send>> {
        Box::pin(async { None })
    }
}

/// A request waiting for the user. Dropping it gives up on the connection.
pub struct PendingInteractiveAuth {
    /// What to ask.
    pub request: InteractiveAuthRequest,
    responder: oneshot::Sender<Vec<SecretBytes>>,
}

impl PendingInteractiveAuth {
    /// Sends the answers, one per prompt.
    pub fn respond(self, answers: Vec<SecretBytes>) {
        let _ = self.responder.send(answers);
    }

    /// Returns `true` once the connection no longer waits, for example after it was cancelled.
    #[must_use]
    pub fn is_abandoned(&self) -> bool {
        self.responder.is_closed()
    }
}

impl fmt::Debug for PendingInteractiveAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInteractiveAuth")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// [`InteractiveAuthHandler`] that hands the requests to a user interface over a channel.
#[derive(Debug)]
pub struct ChannelInteractiveAuthHandler {
    requests: mpsc::Sender<PendingInteractiveAuth>,
}

impl ChannelInteractiveAuthHandler {
    /// Creates the handler and the receiving end for the user interface.
    #[must_use]
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<PendingInteractiveAuth>) {
        let (requests, receiver) = mpsc::channel(capacity.max(1));
        (Self { requests }, receiver)
    }
}

impl InteractiveAuthHandler for ChannelInteractiveAuthHandler {
    fn answer(
        &self,
        request: InteractiveAuthRequest,
    ) -> Pin<Box<dyn Future<Output = Option<Vec<SecretBytes>>> + Send>> {
        let requests = self.requests.clone();
        Box::pin(async move {
            let (responder, answers) = oneshot::channel();
            requests
                .send(PendingInteractiveAuth { request, responder })
                .await
                .ok()?;
            answers.await.ok()
        })
    }
}

/// Shows the requests of several connections one after another.
#[derive(Debug, Default)]
pub struct InteractiveAuthQueue {
    active: Option<PendingInteractiveAuth>,
    waiting: VecDeque<PendingInteractiveAuth>,
}

impl InteractiveAuthQueue {
    /// Adds a request. Returns the one to show now, if the user is not busy with another.
    pub fn push(&mut self, pending: PendingInteractiveAuth) -> Option<&InteractiveAuthRequest> {
        self.waiting.push_back(pending);
        if self.active.is_some() {
            return None;
        }
        self.advance()
    }

    /// Finishes the shown request, with `None` to give up on its connection. Returns the
    /// next one to show.
    pub fn finish(&mut self, answers: Option<Vec<SecretBytes>>) -> Option<&InteractiveAuthRequest> {
        if let (Some(pending), Some(answers)) = (self.active.take(), answers) {
            pending.respond(answers);
        }
        self.advance()
    }

    fn advance(&mut self) -> Option<&InteractiveAuthRequest> {
        self.active = loop {
            match self.waiting.pop_front() {
                Some(pending) if pending.is_abandoned() => {}
                next => break next,
            }
        };
        self.active.as_ref().map(|pending| &pending.request)
    }
}

/// Makes a one-line text from a server or an agent safe to show.
pub(crate) fn clean_line(text: &str) -> String {
    let line: String = text
        .trim()
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .filter(|c| is_visible(*c))
        .take(MAX_LINE_CHARS)
        .collect();
    line
}

/// Like [`clean_line`], but keeps line breaks.
pub(crate) fn clean_text(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| *c == '\n' || is_visible(*c))
        .take(MAX_INSTRUCTION_CHARS)
        .collect()
}

/// Control characters and the marks that reorder text could disguise what is being asked.
fn is_visible(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(name: &str) -> InteractiveAuthRequest {
        InteractiveAuthRequest {
            session_id: SessionId(name.to_owned()),
            hostname: "example.com".to_owned(),
            port: 22,
            username: "alice".to_owned(),
            name: String::new(),
            instructions: String::new(),
            prompts: vec![InteractivePrompt {
                text: "Code:".to_owned(),
                echo: false,
            }],
            retry: false,
        }
    }

    fn pending(name: &str) -> (PendingInteractiveAuth, oneshot::Receiver<Vec<SecretBytes>>) {
        let (responder, answers) = oneshot::channel();
        let request = request(name);
        (PendingInteractiveAuth { request, responder }, answers)
    }

    #[test]
    fn requests_are_shown_one_at_a_time() {
        let mut queue = InteractiveAuthQueue::default();
        let (first, mut first_answers) = pending("first");
        let (second, second_answers) = pending("second");
        let (third, mut third_answers) = pending("third");

        assert_eq!(queue.push(first), Some(&request("first")));
        assert_eq!(queue.push(second), None);
        assert_eq!(queue.push(third), None);

        // The second connection was cancelled while it waited for its turn.
        drop(second_answers);
        let code = vec![SecretBytes::from_string("123456".to_owned())];
        assert_eq!(queue.finish(Some(code)), Some(&request("third")));
        assert_eq!(first_answers.try_recv().map(|a| a.len()), Ok(1));

        assert_eq!(queue.finish(None), None);
        assert!(third_answers.try_recv().is_err());
    }

    #[test]
    fn server_texts_are_cleaned() {
        assert_eq!(clean_line(" Code\u{1b}[2J\u{202e}:\r\n"), "Code[2J:");
        assert_eq!(
            clean_text("Push sent\r\nto your\u{7} phone\n"),
            "Push sent\nto your phone"
        );
        assert_eq!(clean_line(&"x".repeat(5000)).len(), MAX_LINE_CHARS);
    }
}
