//! Details page of one SSH key: name, linked hosts, passphrase and export.

use crate::shell::{Shell, model, run_in_background, with_shell};
use crate::ui::{KeyHostItem, KeyUi, MobileWindow};
use crate::{show_toast, sync_keys};
use app_core::AppError;
use crypto::SecretBytes;
use platform::SaveDocumentRequest;
use slint::{ComponentHandle, SharedString};
use ssh_keys::{
    ExportEncryptedBackupRequest, ExportPrivateKeyRequest, KeyId, PrivateKeyExportConfirmation,
    PrivateKeyExportMode,
};
use std::sync::Arc;
use storage::{HostId, HostSort, KeyId as StorageKeyId};

const EXPORT_BACKUP: i32 = 0;
const EXPORT_DECRYPTED: i32 = 2;

pub(crate) fn install(window: &MobileWindow) {
    let ui = window.global::<KeyUi>();
    macro_rules! bind {
        ($setter:ident, |$win:ident, $shell:ident $(, $arg:ident)*| $body:expr) => {{
            let weak = window.as_weak();
            ui.$setter(move |$($arg),*| {
                if let Some($win) = weak.upgrade() {
                    let $win = &$win;
                    with_shell(|$shell| $body);
                }
            });
        }};
    }

    bind!(on_open, |win, shell, id| {
        clear_form(win);
        notice(win, "", 0);
        if render(win, shell, &KeyId(id.to_string())) {
            win.set_keys_subview(3);
        }
    });
    bind!(on_rename, |win, shell| rename(win, shell));
    bind!(on_save_public_key, |win, shell| save_public_key(win, shell));
    bind!(on_change_passphrase, |win, shell| change_passphrase(
        win, shell
    ));
    bind!(on_export_key, |win, shell| export(win, shell));
    bind!(on_toggle_host, |win, shell, host_id, linked| {
        let id = current_key(win);
        let key = StorageKeyId(id.0.clone());
        let result = shell
            .controller
            .borrow()
            .assign_key_to_host(&HostId(host_id.to_string()), linked.then_some(&key));
        if let Err(err) = result {
            notice(win, &err.to_string(), 2);
        }
        render(win, shell, &id);
        sync_keys(win, &shell.controller.borrow());
    });
}

fn current_key(window: &MobileWindow) -> KeyId {
    KeyId(window.global::<KeyUi>().get_id().to_string())
}

fn notice(window: &MobileWindow, text: &str, kind: i32) {
    let ui = window.global::<KeyUi>();
    ui.set_notice(text.into());
    ui.set_notice_kind(kind);
}

fn clear_form(window: &MobileWindow) {
    let ui = window.global::<KeyUi>();
    ui.set_current_passphrase(SharedString::new());
    ui.set_new_passphrase(SharedString::new());
    ui.set_new_passphrase_confirm(SharedString::new());
    ui.set_export_mode(EXPORT_BACKUP);
    ui.set_export_key_passphrase(SharedString::new());
    ui.set_export_backup_passphrase(SharedString::new());
    ui.set_export_backup_confirm(SharedString::new());
    ui.set_export_acknowledged(false);
}

/// Shows the stored state of the key; returns `false` if it does not exist.
fn render(window: &MobileWindow, shell: &Shell, id: &KeyId) -> bool {
    let ctrl = shell.controller.borrow();
    let Ok(Some(key)) = ctrl.get_key(id) else {
        show_toast(window, "The key no longer exists", 3);
        return false;
    };
    let hosts = ctrl.list_hosts(HostSort::default()).unwrap_or_default();
    let ui = window.global::<KeyUi>();
    ui.set_id(key.id.0.clone().into());
    ui.set_name(key.label.into());
    ui.set_algorithm(key.algorithm.display_name().into());
    ui.set_fingerprint(key.fingerprint.into());
    ui.set_public_key(key.public_key.into());
    ui.set_has_private_key(key.has_private_key);
    ui.set_passphrase_protected(key.passphrase_protected);
    ui.set_hosts(model(
        hosts
            .into_iter()
            .map(|host| KeyHostItem {
                linked: host.key_id.is_some_and(|k| k.0 == key.id.0),
                id: host.id.0.into(),
                name: host.name.into(),
                endpoint: format!("{}@{}", host.username, host.hostname).into(),
            })
            .collect(),
    ));
    true
}

fn rename(window: &MobileWindow, shell: &Shell) {
    let id = current_key(window);
    let name = window.global::<KeyUi>().get_name().trim().to_owned();
    let result = shell.controller.borrow().rename_ssh_key(&id, &name);
    match result {
        Ok(_) => notice(window, "Name saved", 1),
        Err(err) => notice(window, &err.to_string(), 2),
    }
    render(window, shell, &id);
    sync_keys(window, &shell.controller.borrow());
}

fn change_passphrase(window: &MobileWindow, shell: &Shell) {
    let ui = window.global::<KeyUi>();
    if ui.get_new_passphrase() != ui.get_new_passphrase_confirm() {
        notice(window, "The new passphrases do not match", 2);
        return;
    }
    let id = current_key(window);
    let current = secret(&ui.get_current_passphrase());
    let new = secret(&ui.get_new_passphrase());
    let result =
        shell
            .controller
            .borrow()
            .change_key_passphrase(&id, current.as_ref(), new.as_ref());
    match result {
        Ok(_) => {
            clear_form(window);
            render(window, shell, &id);
            sync_keys(window, &shell.controller.borrow());
            let text = if new.is_some() {
                "Passphrase changed"
            } else {
                "Passphrase removed"
            };
            notice(window, text, 1);
        }
        Err(err) => notice(window, &err.to_string(), 2),
    }
}

fn save_public_key(window: &MobileWindow, shell: &Shell) {
    let result = shell
        .controller
        .borrow()
        .export_public_key(&current_key(window));
    match result {
        Ok(key) => save_file(window, shell, "pub", format!("{key}\n").into_bytes()),
        Err(err) => notice(window, &err.to_string(), 2),
    }
}

fn export(window: &MobileWindow, shell: &Shell) {
    let ui = window.global::<KeyUi>();
    let mode = ui.get_export_mode();
    if mode == EXPORT_BACKUP && ui.get_export_backup_passphrase() != ui.get_export_backup_confirm()
    {
        notice(window, "The backup passphrases do not match", 2);
        return;
    }
    let confirmation = if ui.get_export_acknowledged() {
        PrivateKeyExportConfirmation::ExplicitlyConfirmed
    } else {
        PrivateKeyExportConfirmation::NotConfirmed
    };
    let key_id = current_key(window);
    let key_passphrase = secret(&ui.get_export_key_passphrase());
    let result: Result<Vec<u8>, AppError> = {
        let ctrl = shell.controller.borrow();
        if mode == EXPORT_BACKUP {
            ctrl.export_key_encrypted_backup(ExportEncryptedBackupRequest {
                key_id,
                confirmation,
                key_passphrase,
                backup_passphrase: SecretBytes::from_string(
                    ui.get_export_backup_passphrase().to_string(),
                ),
            })
            .map(String::into_bytes)
        } else {
            ctrl.export_private_key(ExportPrivateKeyRequest {
                key_id,
                confirmation,
                passphrase: key_passphrase,
                mode: if mode == EXPORT_DECRYPTED {
                    PrivateKeyExportMode::Decrypted
                } else {
                    PrivateKeyExportMode::AsStored
                },
            })
            .map(|pem| pem.as_slice().to_vec())
        }
    };
    match result {
        Ok(bytes) => {
            clear_form(window);
            let extension = if mode == EXPORT_BACKUP { "tbxkey" } else { "" };
            save_file(window, shell, extension, bytes);
        }
        Err(err) => notice(window, &err.to_string(), 2),
    }
}

/// Lets the user choose where to save `bytes`, suggesting the key's name.
fn save_file(window: &MobileWindow, shell: &Shell, extension: &str, bytes: Vec<u8>) {
    let picker = shell.controller.borrow().services().document_picker.clone();
    let Some(picker) = picker else {
        notice(window, "The system file picker is not available", 2);
        return;
    };
    let name = file_name(&window.global::<KeyUi>().get_name(), extension);
    let request = SaveDocumentRequest {
        suggested_name: name,
        // A text type would make Android append ".txt" to the name.
        mime_type: "application/octet-stream".to_owned(),
        bytes,
    };
    let picker = Arc::clone(&picker);
    run_in_background(
        window,
        move || picker.pick_save(&request),
        |win, result| match result {
            Ok(Some(saved)) => notice(win, &format!("Saved as {}", saved.display_name), 1),
            Ok(None) => {}
            Err(err) => notice(win, &err.to_string(), 2),
        },
    );
}

fn file_name(key_name: &str, extension: &str) -> String {
    let mut name: String = key_name
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if name.trim_matches('.').is_empty() {
        name = "ssh_key".to_owned();
    }
    if !extension.is_empty() {
        name.push('.');
        name.push_str(extension);
    }
    name
}

fn secret(text: &str) -> Option<SecretBytes> {
    (!text.is_empty()).then(|| SecretBytes::from_string(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::file_name;

    #[test]
    fn exported_files_get_safe_names() {
        assert_eq!(file_name("id_ed25519", "pub"), "id_ed25519.pub");
        assert_eq!(file_name("../my key", ""), ".._my_key");
        assert_eq!(file_name(" .. ", "tbxkey"), "ssh_key.tbxkey");
    }
}
