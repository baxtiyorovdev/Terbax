//! Shows the questions that a server asks during keyboard-interactive login.

use crate::ui::{InteractiveAuthField, InteractiveAuthUi, MobileWindow};
use crypto::SecretBytes;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use ssh_core::{InteractiveAuthQueue, InteractiveAuthRequest, PendingInteractiveAuth};
use std::cell::RefCell;
use std::rc::Rc;
use tokio::sync::mpsc;

thread_local! {
    static QUEUE: RefCell<InteractiveAuthQueue> = RefCell::default();
}

/// Connects the dialog, and forwards `requests` from the SSH runtime to it.
pub fn install(
    window: &MobileWindow,
    runtime: &ssh_core::SharedRuntime,
    mut requests: mpsc::Receiver<PendingInteractiveAuth>,
) {
    let ui = window.global::<InteractiveAuthUi>();
    let weak = window.as_weak();
    ui.on_submitted(move || {
        if let Some(window) = weak.upgrade() {
            let answers = window
                .global::<InteractiveAuthUi>()
                .get_fields()
                .iter()
                .map(|field| SecretBytes::from_string(field.answer.into()))
                .collect();
            finish(&window, Some(answers));
        }
    });
    let weak = window.as_weak();
    ui.on_cancelled(move || {
        if let Some(window) = weak.upgrade() {
            finish(&window, None);
        }
    });

    let weak = window.as_weak();
    runtime.spawn(async move {
        while let Some(pending) = requests.recv().await {
            let _ = weak.upgrade_in_event_loop(move |window| {
                QUEUE.with_borrow_mut(|queue| {
                    if let Some(request) = queue.push(pending) {
                        show(&window, request);
                    }
                });
            });
        }
    });
}

fn finish(window: &MobileWindow, answers: Option<Vec<SecretBytes>>) {
    let ui = window.global::<InteractiveAuthUi>();
    ui.set_open(false);
    ui.set_fields(ModelRc::default());
    QUEUE.with_borrow_mut(|queue| {
        if let Some(request) = queue.finish(answers) {
            show(window, request);
        }
    });
}

fn show(window: &MobileWindow, request: &InteractiveAuthRequest) {
    let fields: Vec<_> = request
        .prompts
        .iter()
        .map(|prompt| InteractiveAuthField {
            label: if prompt.text.is_empty() {
                "Answer".into()
            } else {
                prompt.text.as_str().into()
            },
            secret: !prompt.echo,
            answer: SharedString::new(),
        })
        .collect();
    let ui = window.global::<InteractiveAuthUi>();
    ui.set_endpoint(format!("{}@{}:{}", request.username, request.hostname, request.port).into());
    let message = [request.name.as_str(), request.instructions.as_str()].join("\n");
    ui.set_message(message.trim().into());
    ui.set_retry(request.retry);
    ui.set_fields(ModelRc::from(Rc::new(VecModel::from(fields))));
    ui.set_request(ui.get_request().wrapping_add(1));
    ui.set_open(true);
}
