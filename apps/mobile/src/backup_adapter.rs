//! Mobile Import/Export adapter wiring `.sshx` encrypted backups to Android SAF,
//! iOS `UIDocumentPickerViewController`, and native OS Share Sheets via `platform` traits.

use crate::ui::MobileWindow;
use app_core::AppController;
use backup::{
    BackupArchive, BackupPassword, ExportKind, ExportOptions, GroupScope, HostScope, KdfParams,
    KeyScope, KnownHostScope, MIN_PASSWORD_CHARS, PrivateKeyExportConfirmation, PrivateKeyPolicy,
    ProfileScope, RestoreSelection, SnippetScope,
};
use crypto::SecretBytes;
use platform::{DocumentFilter, PickedDocument, SaveDocumentRequest, SharePayload};
use storage::now_unix_timestamp;

const SSHX_MIME_TYPE: &str = "application/octet-stream";

/// Holds a mobile-picked `.sshx` archive between Pick -> Preview -> Restore steps.
#[derive(Debug, Default)]
pub struct MobileBackupState {
    pub picked_doc: Option<PickedDocument>,
    pub opened_archive: Option<BackupArchive>,
}

impl MobileBackupState {
    /// Builds an encrypted `.sshx` backup using `window`'s export form fields.
    pub fn build_encrypted_export(
        controller: &AppController,
        window: &MobileWindow,
    ) -> Result<(String, Vec<u8>), String> {
        let password = window.get_export_password().to_string();
        let confirm = window.get_export_password_confirm().to_string();
        let include_private_keys = window.get_export_include_private_keys();
        let acknowledged = window.get_export_risk_acknowledged();

        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(format!(
                "Backup password must be at least {MIN_PASSWORD_CHARS} characters"
            ));
        }
        if password != confirm {
            return Err("Backup passwords do not match".to_owned());
        }
        if include_private_keys && !acknowledged {
            return Err("Confirm private key export risk before continuing".to_owned());
        }

        let backup_pw = BackupPassword::new(
            SecretBytes::from_string(password),
            &SecretBytes::from_string(confirm),
        )
        .map_err(|err| err.to_string())?;

        let private_keys = if include_private_keys {
            PrivateKeyPolicy::Include(PrivateKeyExportConfirmation::ExplicitlyConfirmed)
        } else {
            PrivateKeyPolicy::Exclude
        };

        let options = ExportOptions {
            kind: ExportKind::Full,
            hosts: HostScope::All,
            groups: GroupScope::All,
            include_group_members: true,
            keys: KeyScope::All,
            private_keys,
            include_settings: true,
            known_hosts: KnownHostScope::All,
            profiles: ProfileScope::All,
            snippets: SnippetScope::All,
            password: Some(backup_pw),
            kdf_params: KdfParams::default(),
        };

        let exported = controller
            .export_backup(&options)
            .map_err(|err| err.to_string())?;
        let filename = format!("terbax-backup-{}.sshx", now_unix_timestamp());
        Ok((filename, exported.bytes))
    }

    /// Exports an encrypted `.sshx` backup through the OS save document picker.
    pub fn export_via_picker(controller: &AppController, window: &MobileWindow) {
        let Some(picker) = controller.services().document_picker.as_ref() else {
            set_status(
                window,
                "System document picker is unavailable on this host",
                true,
            );
            return;
        };

        let (suggested_name, bytes) = match Self::build_encrypted_export(controller, window) {
            Ok(pair) => pair,
            Err(msg) => {
                set_status(window, &msg, true);
                return;
            }
        };

        let req = SaveDocumentRequest {
            suggested_name,
            mime_type: SSHX_MIME_TYPE.to_owned(),
            bytes,
        };
        match picker.pick_save(&req) {
            Ok(Some(saved)) => {
                window.set_export_password("".into());
                window.set_export_password_confirm("".into());
                set_status(
                    window,
                    &format!(
                        "Saved encrypted backup `{}` ({} bytes)",
                        saved.display_name, saved.bytes_written
                    ),
                    false,
                );
            }
            Ok(None) => set_status(window, "Backup export cancelled", false),
            Err(err) => set_status(window, &format!("Export failed: {err}"), true),
        }
    }

    /// Exports an encrypted `.sshx` backup through the Android/iOS Share Sheet.
    pub fn export_via_share_sheet(controller: &AppController, window: &MobileWindow) {
        let Some(share) = controller.services().share_service.as_ref() else {
            set_status(window, "Share sheet is not supported on this platform", true);
            return;
        };
        if !share.is_supported() {
            set_status(window, "Share sheet is not supported on this platform", true);
            return;
        }

        let (file_name, bytes) = match Self::build_encrypted_export(controller, window) {
            Ok(pair) => pair,
            Err(msg) => {
                set_status(window, &msg, true);
                return;
            }
        };

        let payload = SharePayload {
            title: "Terbax Encrypted Backup".to_owned(),
            file_name: file_name.clone(),
            mime_type: SSHX_MIME_TYPE.to_owned(),
            bytes,
        };
        match share.share_file(&payload) {
            Ok(()) => {
                window.set_export_password("".into());
                window.set_export_password_confirm("".into());
                set_status(
                    window,
                    &format!("Opened share sheet for `{file_name}`"),
                    false,
                );
            }
            Err(err) => set_status(window, &format!("Share failed: {err}"), true),
        }
    }

    /// Opens the OS document picker to select a `.sshx` archive and inspects its manifest.
    pub fn pick_import_archive(&mut self, controller: &AppController, window: &MobileWindow) {
        let Some(picker) = controller.services().document_picker.as_ref() else {
            set_status(
                window,
                "System document picker is unavailable on this host",
                true,
            );
            return;
        };

        match picker.pick_open(&DocumentFilter::sshx_backup()) {
            Ok(Some(doc)) => match controller.inspect_backup(&doc.bytes) {
                Ok(info) => {
                    let encrypted = info.encrypted;
                    let name = doc.display_name.clone();
                    self.picked_doc = Some(doc);
                    self.opened_archive = None;
                    window.set_picked_backup_name(name.clone().into());
                    window.set_picked_backup_encrypted(encrypted);
                    window.set_import_backup_password("".into());
                    window.set_import_ready(false);
                    window.set_import_preview_summary(
                        if encrypted {
                            format!("`{name}` is encrypted. Enter the backup password and tap Preview.")
                        } else {
                            format!("`{name}` selected. Tap Preview to inspect contents before restoring.")
                        }
                        .into(),
                    );
                    set_status(window, &format!("Loaded `{name}`"), false);
                }
                Err(err) => {
                    self.picked_doc = None;
                    self.opened_archive = None;
                    window.set_picked_backup_name("".into());
                    window.set_import_ready(false);
                    set_status(window, &format!("Invalid .sshx archive: {err}"), true);
                }
            },
            Ok(None) => set_status(window, "Import cancelled", false),
            Err(err) => set_status(window, &format!("Document picker failed: {err}"), true),
        }
    }

    /// Decrypts (when needed) and previews conflicts for the picked `.sshx` archive.
    pub fn preview_picked_archive(&mut self, controller: &AppController, window: &MobileWindow) {
        let Some(doc) = self.picked_doc.as_ref() else {
            set_status(window, "Pick a .sshx file first", true);
            return;
        };
        let pw_text = window.get_import_backup_password().to_string();
        let pw_secret = if pw_text.is_empty() {
            None
        } else {
            Some(SecretBytes::from_string(pw_text))
        };

        let archive = match controller.open_backup(&doc.bytes, pw_secret.as_ref()) {
            Ok(a) => a,
            Err(err) => {
                window.set_import_ready(false);
                set_status(window, &format!("Unable to open backup: {err}"), true);
                return;
            }
        };

        match controller.preview_backup(&archive) {
            Ok(preview) => {
                let summary = format!(
                    "Ready to restore: {} host(s), {} group(s), {} key(s), {} known host(s), {} snippet(s). Existing items will be kept safely on conflict.",
                    preview.hosts.len(),
                    preview.groups.len(),
                    preview.keys.len(),
                    preview.known_hosts.len(),
                    preview.snippets.len(),
                );
                self.opened_archive = Some(archive);
                window.set_import_preview_summary(summary.into());
                window.set_import_ready(true);
                set_status(window, "Backup verified — tap Restore to apply", false);
            }
            Err(err) => {
                window.set_import_ready(false);
                set_status(window, &format!("Preview failed: {err}"), true);
            }
        }
    }

    /// Atomically restores the previewed `.sshx` archive into local SQLite & OS Keystore/Keychain.
    pub fn restore_picked_archive(
        &mut self,
        controller: &AppController,
        window: &MobileWindow,
    ) -> bool {
        let Some(archive) = self.opened_archive.take() else {
            set_status(window, "Preview the archive before restoring", true);
            return false;
        };

        let selection = RestoreSelection::all(&archive);
        match controller.restore_backup(&archive, &selection) {
            Ok(report) => {
                self.picked_doc = None;
                window.set_picked_backup_name("".into());
                window.set_import_backup_password("".into());
                window.set_import_ready(false);
                window.set_import_preview_summary("".into());
                set_status(
                    window,
                    &format!(
                        "Restored {} host(s), {} group(s), {} key(s)",
                        report.hosts_created + report.hosts_updated,
                        report.groups_created + report.groups_updated,
                        report.keys_created + report.keys_updated,
                    ),
                    false,
                );
                true
            }
            Err(err) => {
                set_status(window, &format!("Restore failed: {err}"), true);
                false
            }
        }
    }
}

fn set_status(window: &MobileWindow, msg: &str, is_error: bool) {
    window.set_backup_status_message(msg.into());
    window.set_backup_status_error(is_error);
}
