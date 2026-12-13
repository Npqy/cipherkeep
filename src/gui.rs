use crate::{
    crypto::{self, SessionKey},
    signals,
    vault::{self, FileVersion, PathKind},
};
use blake2::{Blake2s256, Digest};
use eframe::{
    egui::{self, RichText, TextBuffer},
    CreationContext,
};
use std::{
    fs,
    ops::{Deref, DerefMut},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const MIN_MASTER_PASSWORD_CHARS: usize = 12;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024;
const MAX_EDITOR_CONTENT_BYTES: usize =
    vault::MAX_PASSWORD_BOOK_BYTES as usize - crypto::CIPHERTEXT_OVERHEAD;
const MAX_SEARCH_BYTES: usize = 4096;
const CONTENT_UNDO_DEPTH: usize = 4;
const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const FOCUS_LOCK_TIMEOUT: Duration = Duration::from_secs(60);
const JOB_TIMEOUT: Duration = Duration::from_secs(15);
const SEARCH_DEBOUNCE: Duration = Duration::from_millis(180);
const PASSWORD_FIELD_ID: &str = "cipherkeep_master_password_field";
const CONFIRMATION_FIELD_ID: &str = "cipherkeep_master_password_confirmation";
const CONTENT_EDITOR_ID: &str = "cipherkeep_password_book_editor";
const SEARCH_FIELD_ID: &str = "cipherkeep_search_field";
const ACCENT: egui::Color32 = egui::Color32::from_rgb(52, 199, 170);
const ACCENT_DARK: egui::Color32 = egui::Color32::from_rgb(29, 130, 112);
const BACKGROUND: egui::Color32 = egui::Color32::from_rgb(14, 17, 23);
const CARD: egui::Color32 = egui::Color32::from_rgb(24, 29, 38);
const EDITOR: egui::Color32 = egui::Color32::from_rgb(18, 22, 30);
const BORDER: egui::Color32 = egui::Color32::from_rgb(48, 57, 72);
const MUTED: egui::Color32 = egui::Color32::from_rgb(154, 164, 181);
const ERROR: egui::Color32 = egui::Color32::from_rgb(255, 113, 118);
const SUCCESS: egui::Color32 = egui::Color32::from_rgb(100, 220, 160);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Locked,
    Editor,
}

#[derive(Clone, Copy)]
enum StatusKind {
    Info,
    Success,
    Error,
}

struct StatusMessage {
    text: String,
    kind: StatusKind,
}

struct LockedText {
    value: Zeroizing<String>,
    locked_address: Option<(usize, usize)>,
}

impl LockedText {
    fn new(value: String) -> Self {
        Self::from_zeroizing(Zeroizing::new(value))
    }

    fn from_zeroizing(value: Zeroizing<String>) -> Self {
        let mut text = Self {
            value,
            locked_address: None,
        };
        text.ensure_locked();
        text
    }

    fn with_capacity(capacity: usize) -> Self {
        Self::new(String::with_capacity(capacity))
    }

    fn ensure_locked(&mut self) {
        if self.value.capacity() == 0 {
            return;
        }
        let current = (self.value.as_ptr() as usize, self.value.capacity());
        if self.locked_address == Some(current) {
            return;
        }
        #[cfg(unix)]
        {
            // SAFETY: the String allocation is live for the checked capacity.
            let result = unsafe {
                libc::mlock(
                    self.value.as_ptr().cast::<libc::c_void>(),
                    self.value.capacity(),
                )
            };
            self.locked_address = (result == 0).then_some(current);
        }
    }

    fn wipe(&mut self) {
        self.value.zeroize();
        #[cfg(unix)]
        if let Some((address, length)) = self.locked_address {
            if address == self.value.as_ptr() as usize {
                // SAFETY: the tracked allocation is still the current one.
                unsafe {
                    libc::munlock(address as *const libc::c_void, length);
                }
            }
        }
        self.locked_address = None;
        self.value.clear();
    }
}

struct LockedBytes {
    value: Zeroizing<Vec<u8>>,
    memory_locked: bool,
}

impl LockedBytes {
    fn new(value: Vec<u8>) -> Self {
        let mut bytes = Self {
            value: Zeroizing::new(value),
            memory_locked: false,
        };
        if bytes.value.capacity() > 0 {
            #[cfg(unix)]
            {
                // SAFETY: the vector allocation remains live for the checked capacity.
                bytes.memory_locked = unsafe {
                    libc::mlock(
                        bytes.value.as_ptr().cast::<libc::c_void>(),
                        bytes.value.capacity(),
                    ) == 0
                };
            }
        }
        bytes
    }
}

impl AsRef<[u8]> for LockedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.value
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.value.zeroize();
        #[cfg(unix)]
        if self.memory_locked {
            // SAFETY: the same allocation is still live while it is unlocked.
            unsafe {
                libc::munlock(
                    self.value.as_ptr().cast::<libc::c_void>(),
                    self.value.capacity(),
                );
            }
        }
    }
}

struct ByteLimitedText<'a> {
    text: &'a mut LockedText,
    maximum_bytes: usize,
    truncated: bool,
    undo_history: Option<&'a mut Vec<LockedText>>,
    mutation_recorded: bool,
}

impl<'a> ByteLimitedText<'a> {
    fn locked(text: &'a mut LockedText, maximum_bytes: usize) -> Self {
        Self {
            text,
            maximum_bytes,
            truncated: false,
            undo_history: None,
            mutation_recorded: false,
        }
    }

    fn with_undo_history(
        text: &'a mut LockedText,
        maximum_bytes: usize,
        undo_history: &'a mut Vec<LockedText>,
    ) -> Self {
        Self {
            text,
            maximum_bytes,
            truncated: false,
            undo_history: Some(undo_history),
            mutation_recorded: false,
        }
    }

    fn string_mut(&mut self) -> &mut String {
        self.text
    }

    fn record_undo_before_mutation(&mut self) {
        if self.mutation_recorded {
            return;
        }
        let Some(history) = self.undo_history.as_deref_mut() else {
            return;
        };
        push_bounded_history(history, LockedText::new(self.text.to_string()));
        self.mutation_recorded = true;
    }
}

impl TextBuffer for ByteLimitedText<'_> {
    fn type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<ByteLimitedText<'static>>()
    }

    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.text
    }

    fn insert_text(&mut self, text: &str, char_index: egui::text::CharIndex) -> usize {
        let current = self.as_str();
        let byte_index = current
            .char_indices()
            .nth(char_index.0)
            .map(|(index, _)| index)
            .unwrap_or(current.len());
        let remaining = self.maximum_bytes.saturating_sub(current.len());
        let insert_bytes = floor_utf8_boundary(text, remaining);
        let inserted = &text[..insert_bytes];
        if inserted.len() != text.len() {
            self.truncated = true;
        }
        if inserted.is_empty() {
            return 0;
        }
        self.record_undo_before_mutation();
        let inserted_chars = inserted.chars().count();
        self.string_mut().insert_str(byte_index, inserted);
        inserted_chars
    }

    fn delete_char_range(&mut self, char_range: std::ops::Range<egui::text::CharIndex>) {
        let current = self.as_str();
        let byte_start = current
            .char_indices()
            .nth(char_range.start.0)
            .map(|(index, _)| index)
            .unwrap_or(current.len());
        let byte_end = current
            .char_indices()
            .nth(char_range.end.0)
            .map(|(index, _)| index)
            .unwrap_or(current.len());
        if byte_start >= byte_end {
            return;
        }
        self.record_undo_before_mutation();
        let string = self.string_mut();
        let mut tail = string.split_off(byte_end);
        let mut removed = string.split_off(byte_start);
        removed.zeroize();
        string.push_str(&tail);
        tail.zeroize();
    }
}

impl Deref for LockedText {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for LockedText {
    fn deref_mut(&mut self) -> &mut Self::Target {
        #[cfg(unix)]
        if let Some((address, length)) = self.locked_address.take() {
            if address == self.value.as_ptr() as usize {
                // SAFETY: the tracked allocation is still current.
                unsafe {
                    libc::munlock(address as *const libc::c_void, length);
                }
            }
        }
        self.locked_address = None;
        &mut self.value
    }
}

impl Drop for LockedText {
    fn drop(&mut self) {
        self.value.zeroize();
        #[cfg(unix)]
        if let Some((address, length)) = self.locked_address {
            if address == self.value.as_ptr() as usize {
                // SAFETY: the tracked locked allocation is still current.
                unsafe {
                    libc::munlock(address as *const libc::c_void, length);
                }
            }
        }
    }
}

impl StatusMessage {
    fn info(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: StatusKind::Info,
        }
    }

    fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: StatusKind::Success,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: StatusKind::Error,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingAction {
    Lock,
    AutoLock,
}

enum JobMessage {
    Unlocked {
        content: Zeroizing<String>,
        session_key: SessionKey,
        file_version: FileVersion,
        path: PathBuf,
        rollback_warning: Option<String>,
    },
    Created {
        session_key: SessionKey,
        file_version: FileVersion,
        path: PathBuf,
        storage_warning: Option<String>,
        marker_warning: Option<String>,
    },
    Saved {
        file_version: FileVersion,
        path: PathBuf,
        revision: u64,
        storage_warning: Option<String>,
        marker_warning: Option<String>,
        content: LockedText,
    },
    Cancelled {
        content: Option<LockedText>,
    },
    Failed {
        error: String,
        content: Option<LockedText>,
    },
}

struct BackgroundJob {
    receiver: Receiver<JobMessage>,
    label: &'static str,
    after_save: Option<PendingAction>,
    kind: JobKind,
    started_at: Instant,
    cancel: Arc<AtomicBool>,
    timed_out: bool,
}

struct SearchCountResult {
    revision: u64,
    fingerprint: [u8; 32],
    count: Option<usize>,
}

struct SearchJob {
    receiver: Receiver<SearchCountResult>,
    revision: u64,
    fingerprint: [u8; 32],
    cancel: Arc<AtomicBool>,
}

impl Drop for SearchJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

impl Drop for BackgroundJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Unlock,
    Create,
    Save,
}

pub struct CipherKeepApp {
    ui_ctx: egui::Context,
    screen: Screen,
    path: Option<PathBuf>,
    password_input: LockedText,
    confirmation_input: LockedText,
    session_key: Option<Arc<SessionKey>>,
    file_version: Option<FileVersion>,
    content: LockedText,
    content_undo: Vec<LockedText>,
    content_redo: Vec<LockedText>,
    recovery_content: Option<LockedText>,
    recovery_discard_confirm: bool,
    dirty: bool,
    content_revision: u64,
    search: LockedText,
    search_cache: Option<(u64, [u8; 32], usize)>,
    search_snapshot: Option<(u64, Arc<LockedBytes>)>,
    search_job: Option<SearchJob>,
    search_debounce_since: Option<Instant>,
    show_passwords: bool,
    status: Option<StatusMessage>,
    busy: Option<BackgroundJob>,
    pending_action: Option<PendingAction>,
    last_activity_boot: Duration,
    focus_lost_since_boot: Option<Duration>,
    allow_close: bool,
    close_after_save: bool,
    close_failure_dialog: bool,
    rollback_warning: Option<String>,
    signal_shutdown: bool,
    failed_action: Option<PendingAction>,
    unlock_failures: u32,
    unlock_blocked_until: Option<Instant>,
}

impl CipherKeepApp {
    pub fn new(cc: &CreationContext<'_>) -> Self {
        configure_egui(&cc.egui_ctx);
        reset_text_edit_state(&cc.egui_ctx, PASSWORD_FIELD_ID, 0);
        reset_text_edit_state(&cc.egui_ctx, CONFIRMATION_FIELD_ID, 0);
        reset_text_edit_state(&cc.egui_ctx, CONTENT_EDITOR_ID, 0);
        reset_text_edit_state(&cc.egui_ctx, SEARCH_FIELD_ID, 0);

        let (path, status) = match vault::default_book_path() {
            Ok(path) => (Some(path), None),
            Err(error) => (
                None,
                Some(StatusMessage::error(format!(
                    "无法确定固定密码本位置: {error}"
                ))),
            ),
        };

        Self {
            ui_ctx: cc.egui_ctx.clone(),
            screen: Screen::Locked,
            path,
            password_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            confirmation_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            session_key: None,
            file_version: None,
            content: LockedText::new(String::new()),
            content_undo: Vec::new(),
            content_redo: Vec::new(),
            recovery_content: None,
            recovery_discard_confirm: false,
            dirty: false,
            content_revision: 0,
            search: LockedText::with_capacity(MAX_SEARCH_BYTES),
            search_cache: None,
            search_snapshot: None,
            search_job: None,
            search_debounce_since: None,
            show_passwords: false,
            status,
            busy: None,
            pending_action: None,
            last_activity_boot: boot_time(),
            focus_lost_since_boot: None,
            allow_close: false,
            close_after_save: false,
            close_failure_dialog: false,
            rollback_warning: None,
            signal_shutdown: false,
            failed_action: None,
            unlock_failures: 0,
            unlock_blocked_until: None,
        }
    }

    fn poll_job(&mut self, ctx: &egui::Context) {
        let received = self.busy.as_ref().map(|job| job.receiver.try_recv());
        match received {
            Some(Ok(message)) => {
                let after_save = self.busy.as_ref().and_then(|job| job.after_save);
                let kind = self.busy.as_ref().map(|job| job.kind);
                self.busy = None;
                self.handle_job_message(message, after_save, kind);
            }
            Some(Err(TryRecvError::Empty)) => {
                let mut cancelled_after_timeout = false;
                if let Some(job) = &self.busy {
                    if job.started_at.elapsed() >= JOB_TIMEOUT && !job.timed_out {
                        job.cancel.store(true, Ordering::Release);
                        cancelled_after_timeout = true;
                    }
                }
                if cancelled_after_timeout {
                    if let Some(job) = &mut self.busy {
                        job.timed_out = true;
                    }
                    self.status = Some(StatusMessage::info(
                        "后台操作超时，正在安全终止；敏感对象释放前不会解除阻塞",
                    ));
                    ctx.request_repaint_after(Duration::from_millis(40));
                    return;
                }
                ctx.request_repaint_after(Duration::from_millis(40));
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.busy = None;
                self.status = Some(StatusMessage::error("后台任务意外中止，请重试"));
            }
            None => {}
        }
    }

    fn handle_job_message(
        &mut self,
        message: JobMessage,
        after_save: Option<PendingAction>,
        kind: Option<JobKind>,
    ) {
        match message {
            JobMessage::Unlocked {
                content,
                session_key,
                file_version,
                path,
                rollback_warning,
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error(
                        "解锁结果对应的密码本路径已变化，已丢弃",
                    ));
                    return;
                }
                let recovered = self.recovery_content.take();
                let using_recovery = recovered.is_some();
                self.recovery_discard_confirm = false;
                self.clear_content_history();
                self.content = recovered.unwrap_or_else(|| LockedText::from_zeroizing(content));
                reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
                let memory_locked = session_key.memory_locked();
                self.session_key = Some(Arc::new(session_key));
                self.file_version = Some(file_version);
                self.dirty = using_recovery;
                self.content_revision = u64::from(using_recovery);
                self.screen = Screen::Editor;
                self.rollback_warning = rollback_warning;
                self.last_activity_boot = boot_time();
                self.unlock_failures = 0;
                self.unlock_blocked_until = None;
                self.clear_password_fields();
                self.status = Some(if self.rollback_warning.is_some() && using_recovery {
                    StatusMessage::error(
                        "已恢复自动锁定前未能保存的修改，但检测到版本异常，请先确认当前版本",
                    )
                } else if self.rollback_warning.is_some() {
                    StatusMessage::error("密码本已解锁，但检测到版本异常，请确认当前版本")
                } else if using_recovery {
                    StatusMessage::error("已恢复自动锁定前未能保存的修改，请检查内容并重新保存")
                } else if memory_locked {
                    StatusMessage::success("密码验证成功，密码本已解密，核心敏感内存已锁定")
                } else {
                    StatusMessage::info("密码本已解密，但系统不允许锁定核心敏感内存，防护已降级")
                });
            }
            JobMessage::Created {
                session_key,
                file_version,
                path,
                storage_warning,
                marker_warning,
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error(
                        "创建结果对应的密码本路径已变化，已丢弃",
                    ));
                    return;
                }
                self.clear_content_history();
                self.content = LockedText::new(String::new());
                self.recovery_discard_confirm = false;
                reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
                let memory_locked = session_key.memory_locked();
                self.session_key = Some(Arc::new(session_key));
                self.file_version = Some(file_version);
                self.dirty = false;
                self.content_revision = 0;
                self.screen = Screen::Editor;
                self.rollback_warning = None;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                self.status = Some(
                    if let Some(warning) = merge_warnings(storage_warning, marker_warning) {
                        StatusMessage::error(format!("密码本已创建，但需要确认: {warning}"))
                    } else if memory_locked {
                        StatusMessage::success("密码本已创建，核心敏感内存已锁定")
                    } else {
                        StatusMessage::info(
                            "密码本已创建，但系统不允许锁定核心敏感内存，防护已降级",
                        )
                    },
                );
            }
            JobMessage::Saved {
                file_version,
                path,
                revision,
                storage_warning,
                marker_warning,
                content,
            } => {
                self.content = content;
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error("保存结果对应的路径已变化，已忽略"));
                    return;
                }
                self.file_version = Some(file_version);
                let current_revision_saved = self.content_revision == revision;
                if current_revision_saved {
                    self.dirty = false;
                    self.status = Some(
                        if let Some(warning) = merge_warnings(storage_warning, marker_warning) {
                            StatusMessage::error(format!("修改已写入，但需要确认: {warning}"))
                        } else {
                            StatusMessage::success("修改已加密保存")
                        },
                    );
                } else {
                    self.status = Some(StatusMessage::error(
                        "保存期间内容发生变化，当前修改仍未保存",
                    ));
                }
                if !current_revision_saved {
                    self.close_after_save = false;
                    return;
                }
                if self.close_after_save
                    && !self.signal_shutdown
                    && self
                        .status
                        .as_ref()
                        .is_some_and(|status| matches!(status.kind, StatusKind::Error))
                {
                    self.close_after_save = false;
                    self.close_failure_dialog = true;
                    return;
                }
                if self.close_after_save {
                    self.close_after_save = false;
                    self.allow_close = true;
                } else if let Some(action) = after_save {
                    self.perform_action_after_save(action);
                }
            }
            JobMessage::Cancelled { content } => {
                if let Some(content) = content {
                    self.content = content;
                }
                let closing = self.signal_shutdown || self.close_after_save;
                self.signal_shutdown = false;
                self.close_after_save = false;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                if closing {
                    self.close_failure_dialog = true;
                    self.status = Some(StatusMessage::error(
                        "后台操作已取消，窗口因存在未保存修改而保持打开",
                    ));
                } else if let Some(action) = after_save {
                    if action == PendingAction::AutoLock {
                        self.lock_preserving_recovery(
                            "后台保存已取消，已安全自动锁定；未保存修改已保留，重新解锁后可恢复",
                        );
                    } else {
                        self.lock_preserving_recovery(
                            "后台保存已取消，密码本已锁定；未保存修改已保留，重新解锁后可恢复",
                        );
                    }
                } else if kind == Some(JobKind::Save) {
                    self.status = Some(StatusMessage::error(
                        "保存已安全终止，当前修改仍未保存，请重试",
                    ));
                } else {
                    self.status = Some(StatusMessage::info("后台操作已安全终止，请重试"));
                }
            }
            JobMessage::Failed { error, content } => {
                if let Some(content) = content {
                    self.content = content;
                }
                let was_closing = self.close_after_save;
                self.close_after_save = false;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                self.status = Some(StatusMessage::error(&error));
                if kind == Some(JobKind::Unlock) {
                    self.unlock_failures = self.unlock_failures.saturating_add(1);
                    let delay = 1_u64
                        .checked_shl(self.unlock_failures.min(5))
                        .unwrap_or(30)
                        .min(30);
                    self.unlock_blocked_until = Some(Instant::now() + Duration::from_secs(delay));
                }
                if self.signal_shutdown {
                    self.signal_shutdown = false;
                    self.close_after_save = false;
                    self.close_failure_dialog = true;
                } else if was_closing {
                    self.close_failure_dialog = true;
                } else if after_save == Some(PendingAction::AutoLock) {
                    self.lock_preserving_recovery(format!(
                        "{error}；保存失败，已为安全自动锁定；未保存修改已保留，重新解锁后可恢复"
                    ));
                } else if after_save.is_some() {
                    self.failed_action = after_save;
                }
            }
        }
    }

    fn clear_password_fields(&mut self) {
        self.password_input.wipe();
        self.confirmation_input.wipe();
        self.password_input = LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES);
        self.confirmation_input = LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES);
        self.show_passwords = false;
        reset_text_edit_state(&self.ui_ctx, PASSWORD_FIELD_ID, 0);
        reset_text_edit_state(&self.ui_ctx, CONFIRMATION_FIELD_ID, 0);
    }

    fn current_target(&self) -> Result<(PathBuf, PathKind), String> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| "无法确定固定密码本位置".to_owned())?;
        let kind = vault::path_kind(path).map_err(|error| error.to_string())?;
        Ok((path.clone(), kind))
    }

    fn unlock(&mut self) {
        let result = self.current_target();
        let (path, kind) = match result {
            Ok(value) => value,
            Err(error) => {
                self.status = Some(StatusMessage::error(error));
                return;
            }
        };
        if kind != PathKind::File {
            self.status = Some(StatusMessage::error("固定位置没有可解锁的密码本文件"));
            return;
        }
        if self.password_input.is_empty() {
            self.status = Some(StatusMessage::error("请输入主密码"));
            return;
        }
        if self.password_input.len() > MAX_MASTER_PASSWORD_BYTES {
            self.status = Some(StatusMessage::error("主密码长度超出限制"));
            return;
        }
        if let Some(blocked_until) = self.unlock_blocked_until {
            if Instant::now() < blocked_until {
                self.status = Some(StatusMessage::error("解锁尝试过于频繁，请稍后再试"));
                return;
            }
        }

        let job_password = LockedBytes::new(self.password_input.as_bytes().to_vec());
        self.password_input.wipe();
        let job_path = path.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::open_password_book_cancellable(
                &job_path,
                job_password.as_ref(),
                || job_cancel.load(Ordering::Acquire),
            ) {
                Ok(_) if job_cancel.load(Ordering::Acquire) => {
                    JobMessage::Cancelled { content: None }
                }
                Ok((content, session_key, file_version)) => {
                    let rollback_warning =
                        vault::rollback_status(&job_path, &file_version).warning();
                    JobMessage::Unlocked {
                        content,
                        session_key,
                        file_version,
                        rollback_warning,
                        path: job_path,
                    }
                }
                Err(_) if job_cancel.load(Ordering::Acquire) => {
                    JobMessage::Cancelled { content: None }
                }
                Err(error) => JobMessage::Failed {
                    error: error.to_string(),
                    content: None,
                },
            };
            let _ = sender.send(message);
        });

        self.path = Some(path);
        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在验证并解密",
            after_save: None,
            kind: JobKind::Unlock,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.status = None;
    }

    fn create(&mut self) {
        let result = self.current_target();
        let (path, kind) = match result {
            Ok(value) => value,
            Err(error) => {
                self.status = Some(StatusMessage::error(error));
                return;
            }
        };
        if kind != PathKind::Missing {
            self.status = Some(StatusMessage::error("该文件已经存在，请直接解锁"));
            return;
        }

        let password_text = std::str::from_utf8(self.password_input.as_bytes()).unwrap_or_default();
        if password_text.chars().count() < MIN_MASTER_PASSWORD_CHARS {
            self.status = Some(StatusMessage::error(format!(
                "主密码至少需要 {MIN_MASTER_PASSWORD_CHARS} 个字符"
            )));
            return;
        }
        if self.password_input.len() > MAX_MASTER_PASSWORD_BYTES {
            self.status = Some(StatusMessage::error("主密码不能超过 1024 字节"));
            return;
        }
        if let Err(message) = validate_master_password(password_text) {
            self.status = Some(StatusMessage::error(message));
            return;
        }
        if self.password_input.as_bytes() != self.confirmation_input.as_bytes() {
            self.status = Some(StatusMessage::error("两次输入的主密码不一致"));
            return;
        }

        let job_password = LockedBytes::new(self.password_input.as_bytes().to_vec());
        self.password_input.wipe();
        self.confirmation_input.wipe();
        let job_path = path.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::create_password_book_cancellable(
                &job_path,
                job_password.as_ref(),
                || job_cancel.load(Ordering::Acquire),
            ) {
                Ok((session_key, file_version, storage_warning)) => JobMessage::Created {
                    session_key,
                    marker_warning: version_record_warning(vault::record_current_version(
                        &job_path,
                        &file_version,
                    )),
                    file_version,
                    path: job_path,
                    storage_warning,
                },
                Err(_) if job_cancel.load(Ordering::Acquire) => {
                    JobMessage::Cancelled { content: None }
                }
                Err(error) => JobMessage::Failed {
                    error: error.to_string(),
                    content: None,
                },
            };
            let _ = sender.send(message);
        });

        self.path = Some(path);
        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在创建加密密码本",
            after_save: None,
            kind: JobKind::Create,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.status = None;
    }

    fn save(&mut self, after_save: Option<PendingAction>) {
        if self.rollback_warning.is_some() {
            self.status = Some(StatusMessage::error("请先确认当前密码本版本，再保存修改"));
            return;
        }
        if self.busy.is_some() {
            return;
        }
        let (Some(path), Some(session_key), Some(file_version)) =
            (&self.path, &self.session_key, &self.file_version)
        else {
            self.status = Some(StatusMessage::error("密码本尚未解锁"));
            return;
        };

        let job_path = path.clone();
        let job_session_key = session_key.clone();
        let job_file_version = file_version.clone();
        let revision = self.content_revision;
        let content = std::mem::replace(&mut self.content, LockedText::new(String::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let job_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::save_password_book_cancellable(
                &job_path,
                &job_session_key,
                content.as_str(),
                &job_file_version,
                || job_cancel.load(Ordering::Acquire),
            ) {
                Ok((file_version, storage_warning)) => JobMessage::Saved {
                    marker_warning: version_record_warning(vault::record_current_version(
                        &job_path,
                        &file_version,
                    )),
                    file_version,
                    path: job_path,
                    revision,
                    storage_warning,
                    content,
                },
                Err(_) if job_cancel.load(Ordering::Acquire) => JobMessage::Cancelled {
                    content: Some(content),
                },
                Err(error) => JobMessage::Failed {
                    error: error.to_string(),
                    content: Some(content),
                },
            };
            let _ = sender.send(message);
        });

        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在加密保存",
            after_save,
            kind: JobKind::Save,
            started_at: Instant::now(),
            cancel,
            timed_out: false,
        });
        self.pending_action = None;
        self.status = None;
    }

    fn request_action(&mut self, action: PendingAction) {
        if self.busy.is_some() || self.close_failure_dialog || self.rollback_warning.is_some() {
            return;
        }
        if self.dirty {
            self.pending_action = Some(action);
        } else {
            self.perform_action(action);
        }
    }

    fn perform_action(&mut self, _action: PendingAction) {
        self.lock_current();
    }

    fn perform_action_after_save(&mut self, action: PendingAction) {
        let saved_status = self.status.take();
        self.perform_action(action);
        if let Some(status) = saved_status {
            self.status = Some(status_after_lock(status));
        }
    }

    fn lock_preserving_recovery(&mut self, message: impl Into<String>) {
        let recovery = std::mem::replace(&mut self.content, LockedText::new(String::new()));
        self.lock_current();
        if let Some(mut previous) = self.recovery_content.take() {
            previous.wipe();
        }
        self.recovery_content = Some(recovery);
        self.status = Some(StatusMessage::error(message));
    }

    fn clear_content_history(&mut self) {
        clear_locked_history(&mut self.content_undo);
        clear_locked_history(&mut self.content_redo);
    }

    fn record_content_undo(&mut self) {
        push_bounded_history(
            &mut self.content_undo,
            LockedText::new(self.content.to_string()),
        );
        clear_locked_history(&mut self.content_redo);
    }

    fn handle_content_history_shortcuts(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor
            || self.busy.is_some()
            || self.rollback_warning.is_some()
            || self.pending_action.is_some()
            || self.failed_action.is_some()
            || self.close_failure_dialog
            || self.recovery_discard_confirm
        {
            return;
        }
        let redo_requested = ctx.input_mut(|input| {
            input.consume_key(
                egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
                egui::Key::Z,
            ) || input.consume_key(egui::Modifiers::COMMAND, egui::Key::Y)
        });
        if redo_requested {
            self.restore_content_history(ctx, false);
        } else if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::Z)) {
            self.restore_content_history(ctx, true);
        }
    }

    fn restore_content_history(&mut self, ctx: &egui::Context, undo: bool) {
        let (source, destination) = if undo {
            (&mut self.content_undo, &mut self.content_redo)
        } else {
            (&mut self.content_redo, &mut self.content_undo)
        };
        let Some(previous) = source.pop() else {
            return;
        };
        let current = std::mem::replace(&mut self.content, previous);
        push_bounded_history(destination, current);
        self.content_revision = self.content_revision.wrapping_add(1);
        self.dirty = true;
        self.invalidate_search_content();
        reset_text_edit_state(ctx, CONTENT_EDITOR_ID, 0);
        self.status = Some(StatusMessage::info(if undo {
            "已撤销正文修改"
        } else {
            "已重做正文修改"
        }));
    }

    fn lock_current(&mut self) {
        self.content.wipe();
        self.clear_content_history();
        reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
        self.session_key = None;
        self.file_version = None;
        self.dirty = false;
        self.search.wipe();
        self.search_cache = None;
        self.search_snapshot = None;
        self.search_job = None;
        self.search_debounce_since = None;
        reset_text_edit_state(&self.ui_ctx, SEARCH_FIELD_ID, 0);
        self.clear_password_fields();
        self.screen = Screen::Locked;
        self.pending_action = None;
        self.failed_action = None;
        self.close_failure_dialog = false;
        self.rollback_warning = None;
        self.status = Some(StatusMessage::info("密码本已锁定"));
    }

    fn insert_template(&mut self) {
        const TEMPLATE: &str = "网站: \n账号: \n密码: \n备注: \n";
        let prefix_newlines =
            usize::from(!self.content.is_empty() && !self.content.ends_with('\n'))
                + usize::from(!self.content.is_empty() && !self.content.ends_with("\n\n"));
        if self
            .content
            .len()
            .saturating_add(prefix_newlines)
            .saturating_add(TEMPLATE.len())
            > MAX_EDITOR_CONTENT_BYTES
        {
            self.status = Some(StatusMessage::error("密码本内容已达大小上限，无法插入模板"));
            return;
        }
        self.record_content_undo();
        if !self.content.is_empty() && !self.content.ends_with('\n') {
            self.content.push('\n');
        }
        if !self.content.is_empty() && !self.content.ends_with("\n\n") {
            self.content.push('\n');
        }
        self.content.push_str(TEMPLATE);
        self.content_revision = self.content_revision.wrapping_add(1);
        self.dirty = true;
        self.invalidate_search_content();
        self.status = Some(StatusMessage::info("已插入密码条目模板"));
    }

    fn invalidate_search_query(&mut self) {
        self.search_cache = None;
        self.search_job = None;
        self.search_debounce_since = Some(Instant::now());
    }

    fn invalidate_search_content(&mut self) {
        self.search_cache = None;
        self.search_snapshot = None;
        self.search_job = None;
        self.search_debounce_since = Some(Instant::now());
    }

    fn search_match_count(&mut self, ctx: &egui::Context) -> Option<usize> {
        if self.search.is_empty() {
            self.search_job = None;
            return Some(0);
        }
        let query_fingerprint: [u8; 32] = Blake2s256::digest(self.search.as_bytes()).into();
        if let Some((revision, fingerprint, count)) = self.search_cache {
            if revision == self.content_revision && fingerprint == query_fingerprint {
                return Some(count);
            }
        }

        if let Some(since) = self.search_debounce_since {
            let elapsed = since.elapsed();
            if elapsed < SEARCH_DEBOUNCE {
                ctx.request_repaint_after(SEARCH_DEBOUNCE - elapsed);
                return None;
            }
            self.search_debounce_since = None;
        }

        let revision = self.content_revision;
        if let Some(job) = &self.search_job {
            if job.revision == revision && job.fingerprint == query_fingerprint {
                match job.receiver.try_recv() {
                    Ok(result) => {
                        self.search_job = None;
                        if let Some(count) = result.count {
                            self.search_cache = Some((result.revision, result.fingerprint, count));
                            return Some(count);
                        }
                    }
                    Err(TryRecvError::Empty) => {
                        ctx.request_repaint_after(Duration::from_millis(40));
                        return None;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.search_job = None;
                    }
                }
            } else {
                self.search_job = None;
            }
        }

        let snapshot = match &self.search_snapshot {
            Some((snapshot_revision, snapshot)) if *snapshot_revision == revision => {
                snapshot.clone()
            }
            _ => {
                let snapshot = Arc::new(LockedBytes::new(self.content.as_bytes().to_vec()));
                self.search_snapshot = Some((revision, snapshot.clone()));
                snapshot
            }
        };
        let query = LockedBytes::new(self.search.as_bytes().to_vec());
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let snapshot_text = std::str::from_utf8(snapshot.as_ref().as_ref()).unwrap_or_default();
            let query_text = std::str::from_utf8(query.as_ref()).unwrap_or_default();
            let count = count_matches_cancellable(snapshot_text, query_text, || {
                worker_cancel.load(Ordering::Acquire)
            });
            if !worker_cancel.load(Ordering::Acquire) {
                let _ = sender.send(SearchCountResult {
                    revision,
                    fingerprint: query_fingerprint,
                    count,
                });
            }
        });
        self.search_job = Some(SearchJob {
            receiver,
            revision,
            fingerprint: query_fingerprint,
            cancel,
        });
        ctx.request_repaint_after(Duration::from_millis(40));
        None
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor || self.busy.is_some() || self.rollback_warning.is_some() {
            return;
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::S)) {
            self.save(None);
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::L)) {
            self.request_action(PendingAction::Lock);
        }
    }

    fn note_activity(&mut self, ctx: &egui::Context) {
        if ctx.input(|input| !input.events.is_empty()) {
            self.last_activity_boot = boot_time();
        }
    }

    fn refresh_unlock_cooldown(&mut self, ctx: &egui::Context) {
        let Some(until) = self.unlock_blocked_until else {
            return;
        };
        let now = Instant::now();
        if now < until {
            ctx.request_repaint_after(until - now);
        } else {
            self.unlock_blocked_until = None;
            ctx.request_repaint();
        }
    }

    fn maybe_idle_lock(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor || self.busy.is_some() || self.close_after_save {
            return;
        }
        let now = boot_time();
        let idle_elapsed = now.saturating_sub(self.last_activity_boot);
        let focused = ctx.input(|input| window_is_focused_for_lock(&input.raw));
        if focused {
            self.focus_lost_since_boot = None;
        } else {
            self.focus_lost_since_boot.get_or_insert(now);
        }
        let focus_elapsed = self
            .focus_lost_since_boot
            .map(|since| now.saturating_sub(since))
            .unwrap_or_default();
        if idle_elapsed >= IDLE_LOCK_TIMEOUT || focus_elapsed >= FOCUS_LOCK_TIMEOUT {
            if self.dirty {
                self.status = Some(StatusMessage::info(
                    "窗口空闲或失去焦点，正在保存并自动锁定",
                ));
                self.save(Some(PendingAction::AutoLock));
            } else {
                self.lock_current();
                self.status = Some(StatusMessage::info("窗口空闲或失去焦点，密码本已自动锁定"));
            }
        } else {
            let idle_remaining = IDLE_LOCK_TIMEOUT.saturating_sub(idle_elapsed);
            let focus_remaining = self
                .focus_lost_since_boot
                .map(|_| FOCUS_LOCK_TIMEOUT.saturating_sub(focus_elapsed))
                .unwrap_or(idle_remaining);
            ctx.request_repaint_after(idle_remaining.min(focus_remaining));
        }
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|input| input.viewport().close_requested()) || self.allow_close {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        if self.close_failure_dialog
            || self.pending_action.is_some()
            || self.failed_action.is_some()
        {
            return;
        }
        if self.recovery_content.is_some() {
            self.recovery_discard_confirm = true;
            self.status = Some(StatusMessage::error(
                "自动锁定前未能保存的内容仍保留在内存中；请先解锁恢复并保存，或继续编辑后再退出",
            ));
            return;
        }
        if self.screen == Screen::Editor {
            if self.dirty {
                self.close_after_save = true;
                if self.busy.is_none() {
                    self.save(None);
                } else {
                    self.status = Some(StatusMessage::info("正在保存修改，完成后退出"));
                }
            } else {
                self.allow_close = true;
            }
        } else {
            self.allow_close = true;
        }
    }

    fn handle_shutdown_signal(&mut self, ctx: &egui::Context) {
        if signals::shutdown_requested() && !self.signal_shutdown {
            self.signal_shutdown = true;
            if self.screen == Screen::Editor && self.dirty {
                self.close_after_save = true;
                if self.busy.is_none() {
                    self.save(None);
                }
            } else {
                self.allow_close = true;
            }
        }
        if signals::supported() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn run_lifecycle(&mut self, ctx: &egui::Context) {
        self.poll_job(ctx);
        self.handle_close_request(ctx);
        self.handle_shutdown_signal(ctx);
        self.refresh_unlock_cooldown(ctx);
        self.maybe_idle_lock(ctx);
        self.content.ensure_locked();
        self.password_input.ensure_locked();
        self.confirmation_input.ensure_locked();
        if let Some(recovery) = &mut self.recovery_content {
            recovery.ensure_locked();
        }
        if self.allow_close {
            self.clear_sensitive_state_for_close(ctx);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn clear_sensitive_state_for_close(&mut self, ctx: &egui::Context) {
        self.clear_password_fields();
        self.content.wipe();
        if let Some(mut recovery) = self.recovery_content.take() {
            recovery.wipe();
        }
        self.search.wipe();
        self.search_cache = None;
        self.search_snapshot = None;
        self.search_job = None;
        self.search_debounce_since = None;
        self.clear_content_history();
        reset_text_edit_state(ctx, CONTENT_EDITOR_ID, 0);
        reset_text_edit_state(ctx, SEARCH_FIELD_ID, 0);
    }

    fn render_locked(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default()
            .frame(egui::Frame::default().fill(BACKGROUND))
            .show(ui, |ui| {
                let top_space = (ui.available_height() * 0.10).clamp(24.0, 90.0);
                ui.add_space(top_space);
                ui.vertical_centered(|ui| {
                    egui::Frame::default()
                        .fill(CARD)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER))
                        .corner_radius(egui::CornerRadius::same(18))
                        .inner_margin(egui::Margin::symmetric(30, 26))
                        .show(ui, |ui| {
                            ui.set_width(520.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("CIPHERKEEP").size(12.0).color(ACCENT));
                                ui.add_space(4.0);
                                ui.heading(RichText::new("密码本").size(32.0).strong());
                                ui.label(
                                    RichText::new("本地加密 · 图形界面 · 仅你可见")
                                        .color(MUTED)
                                        .size(14.0),
                                );
                            });
                            ui.add_space(24.0);
                            ui.label(RichText::new("密码本文件").strong());
                            let path_text = self
                                .path
                                .as_ref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "无法确定".to_owned());
                            ui.label(
                                RichText::new(path_text)
                                    .font(egui::FontId::monospace(14.0))
                                    .color(MUTED),
                            );
                            ui.label(
                                RichText::new("固定保存在用户主目录的 .password 文件夹")
                                    .small()
                                    .color(MUTED),
                            );

                            let target = self.current_target();
                            match &target {
                                Ok((_, PathKind::File)) => {
                                    ui.label(
                                        RichText::new("检测到已有密码本，请输入主密码解锁")
                                            .color(SUCCESS)
                                            .size(13.0),
                                    );
                                }
                                Ok((_, PathKind::Missing)) => {
                                    ui.label(
                                        RichText::new("固定位置尚无密码本，将创建一个新文件")
                                            .color(MUTED)
                                            .size(13.0),
                                    );
                                }
                                Ok((_, PathKind::Directory)) => {
                                    ui.colored_label(ERROR, "固定密码本路径是一个目录");
                                }
                                Err(error) => {
                                    ui.colored_label(ERROR, error);
                                }
                            }

                            ui.add_space(15.0);
                            ui.label(RichText::new("主密码").strong());
                            let mut password_buffer = ByteLimitedText::locked(
                                &mut self.password_input,
                                MAX_MASTER_PASSWORD_BYTES,
                            );
                            let password_response = ui.add_enabled(
                                self.busy.is_none(),
                                egui::TextEdit::singleline(&mut password_buffer)
                                    .id(egui::Id::unique(PASSWORD_FIELD_ID))
                                    .password(!self.show_passwords)
                                    .char_limit(usize::MAX)
                                    .hint_text("至少 12 个字符")
                                    .desired_width(ui.available_width()),
                            );
                            let password_truncated = password_buffer.truncated;
                            let creating = matches!(target, Ok((_, PathKind::Missing)));
                            let mut confirmation_truncated = false;
                            let confirmation_response = if creating {
                                ui.add_space(10.0);
                                ui.label(RichText::new("确认主密码").strong());
                                let mut confirmation_buffer = ByteLimitedText::locked(
                                    &mut self.confirmation_input,
                                    MAX_MASTER_PASSWORD_BYTES,
                                );
                                let response = ui.add_enabled(
                                    self.busy.is_none(),
                                    egui::TextEdit::singleline(&mut confirmation_buffer)
                                        .id(egui::Id::unique(CONFIRMATION_FIELD_ID))
                                        .password(!self.show_passwords)
                                        .char_limit(usize::MAX)
                                        .hint_text("再次输入主密码")
                                        .desired_width(ui.available_width()),
                                );
                                confirmation_truncated = confirmation_buffer.truncated;
                                Some(response)
                            } else {
                                None
                            };
                            if password_truncated
                                || (password_response.changed()
                                    && truncate_utf8_to_bytes(
                                        &mut self.password_input,
                                        MAX_MASTER_PASSWORD_BYTES,
                                    ))
                            {
                                self.status =
                                    Some(StatusMessage::error("主密码不能超过 1024 字节"));
                            }
                            if confirmation_truncated
                                || (confirmation_response
                                    .is_some_and(|response| response.changed())
                                    && truncate_utf8_to_bytes(
                                        &mut self.confirmation_input,
                                        MAX_MASTER_PASSWORD_BYTES,
                                    ))
                            {
                                self.status =
                                    Some(StatusMessage::error("主密码不能超过 1024 字节"));
                            }

                            ui.horizontal(|ui| {
                                ui.add_enabled(
                                    self.busy.is_none(),
                                    egui::Checkbox::new(&mut self.show_passwords, "显示密码"),
                                );
                                ui.label(
                                    RichText::new("主密码不会被保存，遗失后无法恢复")
                                        .color(MUTED)
                                        .size(12.0),
                                );
                            });

                            ui.add_space(15.0);
                            let enter_pressed = password_response.lost_focus()
                                && ui.input(|input| input.key_pressed(egui::Key::Enter));
                            let unlock_blocked = !creating
                                && self
                                    .unlock_blocked_until
                                    .is_some_and(|until| Instant::now() < until);
                            let enabled = self.busy.is_none() && !unlock_blocked;
                            let label = if creating {
                                "创建并打开"
                            } else {
                                "解锁密码本"
                            };
                            let clicked = ui
                                .add_enabled(
                                    enabled,
                                    egui::Button::new(
                                        RichText::new(label).strong().color(egui::Color32::BLACK),
                                    )
                                    .fill(ACCENT)
                                    .min_size(egui::vec2(ui.available_width(), 42.0)),
                                )
                                .clicked();
                            if enabled && (clicked || enter_pressed) {
                                if creating {
                                    self.create();
                                } else {
                                    self.unlock();
                                }
                            }

                            if let Some(job) = &self.busy {
                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new(if job.timed_out {
                                            "后台操作超时，正在安全终止"
                                        } else {
                                            job.label
                                        })
                                        .color(MUTED),
                                    );
                                });
                            }
                            self.render_status(ui);
                            if self.recovery_content.is_some() {
                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    ui.colored_label(
                                        ERROR,
                                        "有一份自动锁定前未能保存的正文等待恢复",
                                    );
                                    if ui.button("放弃恢复内容").clicked() {
                                        self.recovery_discard_confirm = true;
                                    }
                                });
                            }
                            if unlock_blocked {
                                ui.colored_label(ERROR, "连续解锁失败，已暂时限制重试");
                            }
                        });
                });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("CipherKeep {}", env!("CARGO_PKG_VERSION")))
                            .small()
                            .color(MUTED),
                    );
                });
            });
        clear_text_edit_undoer(ui.ctx(), PASSWORD_FIELD_ID);
        clear_text_edit_undoer(ui.ctx(), CONFIRMATION_FIELD_ID);
    }

    fn render_editor(&mut self, root_ui: &mut egui::Ui) {
        let editor_enabled = self.busy.is_none() && self.rollback_warning.is_none();
        let mut save_clicked = false;
        let mut lock_clicked = false;
        let mut template_clicked = false;

        egui::Panel::top("cipherkeep_toolbar")
            .exact_size(68.0)
            .frame(
                egui::Frame::default()
                    .fill(CARD)
                    .inner_margin(egui::Margin::symmetric(18, 12))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER)),
            )
            .show(root_ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.heading(RichText::new("密码本").size(23.0));
                    ui.add_space(8.0);
                    if let Some(path) = &self.path {
                        let name = path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .unwrap_or("密码本");
                        ui.label(RichText::new(name).color(MUTED))
                            .on_hover_text(path.display().to_string());
                    }
                    if self.dirty {
                        ui.label(RichText::new("● 未保存").small().color(ACCENT));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(editor_enabled, egui::Button::new("锁定"))
                            .clicked()
                        {
                            lock_clicked = true;
                        }
                        if ui
                            .add_enabled(
                                editor_enabled,
                                egui::Button::new(
                                    RichText::new(if self.busy.is_some() {
                                        "保存中…"
                                    } else {
                                        "保存"
                                    })
                                    .color(if self.dirty {
                                        egui::Color32::BLACK
                                    } else {
                                        egui::Color32::DARK_GRAY
                                    }),
                                )
                                .fill(ACCENT_DARK),
                            )
                            .clicked()
                        {
                            save_clicked = true;
                        }
                        if ui
                            .add_enabled(editor_enabled, egui::Button::new("插入模板"))
                            .clicked()
                        {
                            template_clicked = true;
                        }
                        ui.add_space(4.0);
                    });
                });
            });

        egui::Panel::top("cipherkeep_clipboard_boundary")
            .exact_size(42.0)
            .frame(
                egui::Frame::default()
                    .fill(CARD)
                    .inner_margin(egui::Margin::symmetric(18, 7))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER)),
            )
            .show(root_ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "密码本解密后，复制、粘贴及剪贴板内容的保存与安全由用户和操作系统负责，与本程序无关。",
                        )
                        .small()
                        .color(ACCENT),
                    )
                    .wrap(),
                );
            });

        egui::Panel::bottom("cipherkeep_status")
            .exact_size(30.0)
            .frame(
                egui::Frame::default()
                    .fill(CARD)
                    .inner_margin(egui::Margin::symmetric(16, 5))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER)),
            )
            .show(root_ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(status) = &self.status {
                        let color = match status.kind {
                            StatusKind::Info => MUTED,
                            StatusKind::Success => SUCCESS,
                            StatusKind::Error => ERROR,
                        };
                        ui.colored_label(color, &status.text);
                    } else {
                        ui.label(
                            RichText::new("Ctrl+S 保存 · Ctrl+L 锁定 · 5 分钟无操作自动锁定")
                                .small()
                                .color(MUTED),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Argon2id · XChaCha20-Poly1305")
                                .small()
                                .color(MUTED),
                        );
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(BACKGROUND)
                    .inner_margin(egui::Margin::symmetric(18, 14)),
            )
            .show(root_ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("搜索").color(MUTED));
                    let mut search_buffer =
                        ByteLimitedText::locked(&mut self.search, MAX_SEARCH_BYTES);
                    let search_response = ui.add_enabled(
                        editor_enabled,
                        egui::TextEdit::singleline(&mut search_buffer)
                            .id(egui::Id::unique(SEARCH_FIELD_ID))
                            .char_limit(usize::MAX)
                            .hint_text("输入关键词，实时统计匹配数量")
                            .desired_width((ui.available_width() - 150.0).max(180.0)),
                    );
                    let search_truncated = search_buffer.truncated;
                    if search_response.changed() || search_truncated {
                        if search_truncated
                            || truncate_utf8_to_bytes(&mut self.search, MAX_SEARCH_BYTES)
                        {
                            self.status =
                                Some(StatusMessage::error("搜索词不能超过 4096 字节"));
                        }
                        self.invalidate_search_query();
                    }
                    if !self.search.is_empty()
                        && ui
                            .add_enabled(editor_enabled, egui::Button::new("清除").small())
                            .clicked()
                    {
                        self.search.wipe();
                        self.invalidate_search_query();
                    }
                    if !self.search.is_empty() {
                        match self.search_match_count(ui.ctx()) {
                            Some(matches) => {
                                ui.label(
                                    RichText::new(format!("{matches} 处匹配"))
                                        .small()
                                        .color(if matches == 0 { MUTED } else { ACCENT }),
                                );
                            }
                            None => {
                                ui.spinner();
                                ui.label(RichText::new("正在后台统计").small().color(MUTED));
                            }
                        }
                    }
                });
                ui.add_space(10.0);

                egui::Frame::default()
                    .fill(EDITOR)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER))
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("password_editor_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let (response, content_truncated) = {
                                    let mut content_buffer =
                                        ByteLimitedText::with_undo_history(
                                            &mut self.content,
                                            MAX_EDITOR_CONTENT_BYTES,
                                            &mut self.content_undo,
                                        );
                                    let response = ui.add_enabled(
                                        editor_enabled,
                                        egui::TextEdit::multiline(&mut content_buffer)
                                            .id(egui::Id::unique(CONTENT_EDITOR_ID))
                                            .char_limit(usize::MAX)
                                            .code_editor()
                                            .desired_rows(34)
                                            .desired_width(f32::INFINITY)
                                            .hint_text(
                                                "网站: example.com\n账号: name@example.com\n密码: ••••••••\n备注:",
                                            ),
                                    );
                                    (response, content_buffer.truncated)
                                };
                                if response.changed() || content_truncated {
                                    clear_locked_history(&mut self.content_redo);
                                    let too_large = content_truncated
                                        || truncate_utf8_to_bytes(
                                            &mut self.content,
                                            MAX_EDITOR_CONTENT_BYTES,
                                        );
                                    self.content_revision =
                                        self.content_revision.wrapping_add(1);
                                    self.dirty = true;
                                    if too_large {
                                        self.status = Some(StatusMessage::error(
                                            "密码本内容超过 64 MiB，超限部分已拒绝",
                                        ));
                                    } else {
                                        self.status = None;
                                    }
                                    self.invalidate_search_content();
                                }
                            });
                    });
            });

        if save_clicked {
            self.save(None);
        }
        if lock_clicked {
            self.request_action(PendingAction::Lock);
        }
        if template_clicked {
            self.insert_template();
        }
    }

    fn render_pending_dialog(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending_action else {
            return;
        };
        let mut choice = None;
        egui::Window::new("有未保存的修改")
            .id(egui::Id::unique("cipherkeep_unsaved_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label("继续操作前，建议先将修改加密保存。");
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("保存并继续").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = Some(1_u8);
                    }
                    if ui.button("放弃修改").clicked() {
                        choice = Some(2);
                    }
                    if ui.button("取消").clicked() {
                        choice = Some(0);
                    }
                });
            });

        match choice {
            Some(1) => self.save(Some(action)),
            Some(2) => {
                self.pending_action = None;
                self.perform_action(action);
            }
            Some(0) => self.pending_action = None,
            _ => {}
        }
    }

    fn render_close_failure_dialog(&mut self, ctx: &egui::Context) {
        if !self.close_failure_dialog {
            return;
        }
        let mut choice = None;
        egui::Window::new("窗口未自动关闭")
            .id(egui::Id::unique("cipherkeep_close_failure_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(400.0);
                if let Some(status) = &self.status {
                    ui.colored_label(ERROR, &status.text);
                } else {
                    ui.label("后台操作未完成，窗口暂时保持打开。");
                }
                ui.label(RichText::new("可以重试、继续编辑，或明确放弃修改并退出。").color(MUTED));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("重试保存").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = Some(1_u8);
                    }
                    if ui.button("继续编辑").clicked() {
                        choice = Some(0);
                    }
                    if ui.button("放弃并退出").clicked() {
                        choice = Some(2);
                    }
                });
            });

        match choice {
            Some(1) => {
                self.close_failure_dialog = false;
                self.close_after_save = true;
                self.save(None);
            }
            Some(2) => {
                self.close_failure_dialog = false;
                self.allow_close = true;
            }
            Some(0) => self.close_failure_dialog = false,
            _ => {}
        }
    }

    fn render_failed_action_dialog(&mut self, ctx: &egui::Context) {
        let Some(action) = self.failed_action else {
            return;
        };
        let mut choice = None;
        egui::Window::new("操作未能完成")
            .id(egui::Id::unique("cipherkeep_failed_action_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(420.0);
                ui.label("保存失败，因此锁定或切换动作没有静默执行。");
                ui.label(RichText::new("继续放弃操作可以保留当前未保存内容。").color(MUTED));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("重试保存").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = Some(1_u8);
                    }
                    if ui.button("继续编辑").clicked() {
                        choice = Some(0);
                    }
                    if ui.button("放弃修改并继续").clicked() {
                        choice = Some(2);
                    }
                });
            });
        match choice {
            Some(1) => {
                self.failed_action = None;
                self.save(Some(action));
            }
            Some(2) => {
                self.failed_action = None;
                self.perform_action(action);
            }
            Some(0) => self.failed_action = None,
            _ => {}
        }
    }

    fn render_rollback_warning_dialog(&mut self, ctx: &egui::Context) {
        let Some(warning) = self.rollback_warning.clone() else {
            return;
        };
        let mut choice = 0_u8;
        egui::Window::new("密码本版本需要确认")
            .id(egui::Id::unique("cipherkeep_rollback_warning_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(480.0);
                ui.colored_label(ERROR, warning);
                ui.add_space(10.0);
                ui.label(
                    RichText::new(
                        "如果这是主动恢复的备份，可以在确认来源正确后接受；否则请锁定密码本并检查文件。",
                    )
                    .color(MUTED),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("接受当前版本并继续").fill(ACCENT_DARK))
                        .clicked()
                    {
                        choice = 1;
                    }
                    if ui.button("锁定密码本").clicked() {
                        choice = 2;
                    }
                });
            });

        match choice {
            1 => {
                let accepted = match (&self.path, &self.file_version) {
                    (Some(path), Some(version)) => {
                        vault::acknowledge_current_version(path, version)
                            .map_err(|error| format!("{error:#}"))
                    }
                    _ => Err("当前密码本版本信息不可用".to_owned()),
                };
                match accepted {
                    Ok(update) => {
                        self.rollback_warning = None;
                        self.status = Some(if let Some(warning) = update.warning {
                            StatusMessage::error(format!(
                                "已接受当前密码本版本，但版本记录持久化状态不确定: {warning}"
                            ))
                        } else {
                            StatusMessage::info(format!(
                                "已接受当前密码本版本，本地版本代数更新为 {}",
                                update.generation
                            ))
                        });
                    }
                    Err(error) => {
                        self.status =
                            Some(StatusMessage::error(format!("无法更新版本记录: {error}")));
                    }
                }
            }
            2 => {
                self.lock_current();
                self.status = Some(StatusMessage::info(
                    "未接受版本异常，密码本已锁定；请检查备份和当前文件来源",
                ));
            }
            _ => {}
        }
    }

    fn render_recovery_discard_dialog(&mut self, ctx: &egui::Context) {
        if !self.recovery_discard_confirm || self.recovery_content.is_none() {
            return;
        }
        let mut discard_and_exit = false;
        let mut keep = false;
        egui::Window::new("放弃未保存的恢复内容？")
            .id(egui::Id::unique("cipherkeep_recovery_discard_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.colored_label(
                    ERROR,
                    "这份正文来自自动锁定前保存失败的内容，尚未可靠写入密码本。",
                );
                ui.label(
                    RichText::new(
                        "建议取消后输入主密码恢复并保存。放弃将永久清除这份内存副本并退出程序。",
                    )
                    .color(MUTED),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("保留恢复内容").fill(ACCENT_DARK))
                        .clicked()
                    {
                        keep = true;
                    }
                    if ui.button("放弃并退出").clicked() {
                        discard_and_exit = true;
                    }
                });
            });

        if keep {
            self.recovery_discard_confirm = false;
        } else if discard_and_exit {
            if let Some(mut recovery) = self.recovery_content.take() {
                recovery.wipe();
            }
            self.recovery_discard_confirm = false;
            self.status = Some(StatusMessage::info("已明确放弃未保存的恢复内容"));
            self.allow_close = true;
        }
    }

    fn render_status(&self, ui: &mut egui::Ui) {
        if let Some(status) = &self.status {
            ui.add_space(10.0);
            let color = match status.kind {
                StatusKind::Info => MUTED,
                StatusKind::Success => SUCCESS,
                StatusKind::Error => ERROR,
            };
            ui.colored_label(color, &status.text);
        }
    }
}

impl eframe::App for CipherKeepApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.run_lifecycle(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.note_activity(&ctx);
        self.handle_content_history_shortcuts(&ctx);
        match self.screen {
            Screen::Locked => self.render_locked(ui),
            Screen::Editor => self.render_editor(ui),
        }
        self.handle_shortcuts(&ctx);
        self.render_pending_dialog(&ctx);
        self.render_close_failure_dialog(&ctx);
        self.render_failed_action_dialog(&ctx);
        self.render_rollback_warning_dialog(&ctx);
        self.render_recovery_discard_dialog(&ctx);
        self.content.ensure_locked();
        self.password_input.ensure_locked();
        self.confirmation_input.ensure_locked();
        if let Some(recovery) = &mut self.recovery_content {
            recovery.ensure_locked();
        }
    }
}

impl Drop for CipherKeepApp {
    fn drop(&mut self) {
        self.content.wipe();
        if let Some(mut recovery) = self.recovery_content.take() {
            recovery.wipe();
        }
        self.password_input.wipe();
        self.confirmation_input.wipe();
        self.search.wipe();
        reset_text_edit_state(&self.ui_ctx, PASSWORD_FIELD_ID, 0);
        reset_text_edit_state(&self.ui_ctx, CONFIRMATION_FIELD_ID, 0);
        reset_text_edit_state(&self.ui_ctx, CONTENT_EDITOR_ID, 0);
        reset_text_edit_state(&self.ui_ctx, SEARCH_FIELD_ID, 0);
    }
}

#[cfg(target_os = "linux")]
fn boot_time() -> Duration {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: timestamp points to a valid timespec structure.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut timestamp) };
    if result == 0 && timestamp.tv_sec >= 0 && timestamp.tv_nsec >= 0 {
        Duration::new(timestamp.tv_sec as u64, timestamp.tv_nsec as u32)
    } else {
        wall_clock()
    }
}

#[cfg(not(target_os = "linux"))]
fn boot_time() -> Duration {
    wall_clock()
}

fn window_is_focused_for_lock(input: &egui::RawInput) -> bool {
    let viewport = input.viewport();
    if !input.focused || viewport.minimized == Some(true) || viewport.occluded == Some(true) {
        return false;
    }
    viewport.focused.unwrap_or(true)
}

fn wall_clock() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn merge_warnings(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(first), Some(second)) => Some(format!("{first}；{second}")),
        (Some(warning), None) | (None, Some(warning)) => Some(warning),
        (None, None) => None,
    }
}

fn status_after_lock(mut status: StatusMessage) -> StatusMessage {
    status.text.push_str("；密码本已锁定");
    status
}

fn version_record_warning(
    result: Result<vault::VersionRecordUpdate, anyhow::Error>,
) -> Option<String> {
    match result {
        Ok(update) => update.warning,
        Err(error) => Some(format!("{error:#}")),
    }
}

#[cfg(test)]
fn count_matches(content: &str, query: &str) -> usize {
    count_matches_cancellable(content, query, || false).unwrap_or(0)
}

fn count_matches_cancellable(
    content: &str,
    query: &str,
    is_cancelled: impl Fn() -> bool,
) -> Option<usize> {
    if query.is_empty() {
        return Some(0);
    }
    if is_cancelled() {
        return None;
    }
    if content.is_ascii() {
        if !query.is_ascii() {
            return Some(0);
        }
        let haystack = content.as_bytes();
        let needle = query.as_bytes();
        let mut count = 0;
        let mut offset = 0;
        while offset <= haystack.len() {
            if is_cancelled() {
                return None;
            }
            let Some(relative) = haystack[offset..]
                .windows(needle.len())
                .position(|candidate| candidate.eq_ignore_ascii_case(needle))
            else {
                break;
            };
            count += 1;
            offset += relative + needle.len();
        }
        return Some(count);
    }
    let lowered_content = LockedBytes::new(content.to_lowercase().into_bytes());
    let lowered_query = LockedBytes::new(query.to_lowercase().into_bytes());
    if is_cancelled() {
        return None;
    }
    let needle = std::str::from_utf8(lowered_query.as_ref()).unwrap_or_default();
    let haystack = std::str::from_utf8(lowered_content.as_ref()).unwrap_or_default();
    let mut count = 0;
    let mut offset = 0;
    while offset <= haystack.len() {
        if is_cancelled() {
            return None;
        }
        let Some(relative) = haystack[offset..].find(needle) else {
            break;
        };
        count += 1;
        offset += relative + needle.len();
    }
    Some(count)
}

fn validate_master_password(password: &str) -> Result<(), String> {
    let chars = Zeroizing::new(password.chars().collect::<Vec<_>>());
    if chars.len() < MIN_MASTER_PASSWORD_CHARS {
        return Err(format!("主密码至少需要 {MIN_MASTER_PASSWORD_CHARS} 个字符"));
    }

    let normalized = Zeroizing::new(password.to_lowercase());
    const COMMON_MARKERS: &[&str] = &[
        "password",
        "passw0rd",
        "qwerty",
        "123456",
        "letmein",
        "welcome",
        "admin",
        "iloveyou",
        "cipherkeep",
        "asdf",
        "zxcv",
        "qazwsx",
        "密码",
        "口令",
    ];
    if COMMON_MARKERS
        .iter()
        .any(|marker| normalized.contains(marker))
    {
        return Err("主密码包含常见弱口令片段，请改用不相关的多个词组成长口令".to_owned());
    }
    if chars.iter().all(|character| *character == chars[0]) {
        return Err("主密码不能由同一个字符重复组成".to_owned());
    }
    if is_repeated_pattern(&chars) {
        return Err("主密码不能由短模式简单重复组成".to_owned());
    }
    if has_long_sequential_run(&chars) {
        return Err("主密码不能包含明显的连续升序或降序字符".to_owned());
    }

    let estimated_bits = estimated_password_entropy(&chars);
    if estimated_bits < 50.0 {
        return Err("主密码过短或过于简单，建议使用至少 4 个不相关词组成的长口令".to_owned());
    }
    Ok(())
}

fn is_repeated_pattern(chars: &[char]) -> bool {
    let max_period = (chars.len() / 2).min(8);
    (1..=max_period).any(|period| {
        chars
            .iter()
            .enumerate()
            .all(|(index, character)| *character == chars[index % period])
    })
}

fn has_long_sequential_run(chars: &[char]) -> bool {
    let mut ascending = 1_u32;
    let mut descending = 1_u32;
    for pair in chars.windows(2) {
        if !pair[0].is_ascii_alphanumeric() || !pair[1].is_ascii_alphanumeric() {
            ascending = 1;
            descending = 1;
            continue;
        }
        let difference = pair[1] as i32 - pair[0] as i32;
        ascending = if difference == 1 { ascending + 1 } else { 1 };
        descending = if difference == -1 { descending + 1 } else { 1 };
        if ascending >= 8 || descending >= 8 {
            return true;
        }
    }
    false
}

fn estimated_password_entropy(chars: &[char]) -> f64 {
    let mut lower = false;
    let mut upper = false;
    let mut digits = false;
    let mut symbols = false;
    let mut other = false;
    for character in chars {
        if character.is_ascii_lowercase() {
            lower = true;
        } else if character.is_ascii_uppercase() {
            upper = true;
        } else if character.is_ascii_digit() {
            digits = true;
        } else if character.is_ascii() {
            symbols = true;
        } else {
            other = true;
        }
    }
    let pool = usize::from(lower) * 26
        + usize::from(upper) * 26
        + usize::from(digits) * 10
        + usize::from(symbols) * 33
        + usize::from(other) * 128;
    let unique = chars
        .iter()
        .enumerate()
        .filter(|(index, character)| !chars[..*index].contains(character))
        .count();
    let diversity = (unique as f64 / (chars.len() as f64 * 0.5)).min(1.0);
    (chars.len().max(1) as f64) * (pool.max(2) as f64).log2() * diversity
}

fn truncate_utf8_to_bytes(text: &mut String, maximum: usize) -> bool {
    if text.len() <= maximum {
        return false;
    }
    let boundary = floor_utf8_boundary(text, maximum);
    let mut removed = text.split_off(boundary);
    removed.zeroize();
    true
}

fn push_bounded_history(history: &mut Vec<LockedText>, snapshot: LockedText) {
    if history.len() >= CONTENT_UNDO_DEPTH {
        let mut oldest = history.remove(0);
        oldest.wipe();
    }
    history.push(snapshot);
}

fn clear_locked_history(history: &mut Vec<LockedText>) {
    for mut snapshot in history.drain(..) {
        snapshot.wipe();
    }
}

fn floor_utf8_boundary(text: &str, maximum: usize) -> usize {
    if maximum >= text.len() {
        return text.len();
    }
    let mut boundary = maximum;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    boundary
}

fn reset_text_edit_state(ctx: &egui::Context, id: &str, undo_depth: usize) {
    type EditState = <egui::TextEdit<'static> as egui::WidgetWithState>::State;
    let mut state = EditState::default();
    let undoer = egui::util::undoer::Undoer::with_settings(egui::util::undoer::Settings {
        max_undos: undo_depth,
        ..Default::default()
    });
    state.set_undoer(undoer);
    egui::TextEdit::store_state(ctx, egui::Id::unique(id), state);
}

fn clear_text_edit_undoer(ctx: &egui::Context, id: &str) {
    let widget_id = egui::Id::unique(id);
    if let Some(mut state) = egui::TextEdit::load_state(ctx, widget_id) {
        let undoer = egui::util::undoer::Undoer::with_settings(egui::util::undoer::Settings {
            max_undos: 0,
            ..Default::default()
        });
        state.set_undoer(undoer);
        state.store(ctx, widget_id);
    }
}

fn configure_egui(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let font_candidates = [
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ];
    for path in font_candidates {
        let size_ok = fs::metadata(path)
            .map(|metadata| metadata.len() <= 32 * 1024 * 1024)
            .unwrap_or(false);
        if size_ok {
            let Ok(bytes) = fs::read(path) else {
                continue;
            };
            fonts.font_data.insert(
                "cipherkeep_cjk".to_owned(),
                egui::FontData::from_owned(bytes).into(),
            );
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                if let Some(fonts) = fonts.families.get_mut(&family) {
                    fonts.insert(0, "cipherkeep_cjk".to_owned());
                }
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|style| {
        style.visuals = egui::Visuals::dark();
        style.visuals.panel_fill = BACKGROUND;
        style.visuals.window_fill = CARD;
        style.visuals.extreme_bg_color = EDITOR;
        style.visuals.faint_bg_color = egui::Color32::from_rgb(31, 37, 48);
        style.visuals.selection.bg_fill = ACCENT.gamma_multiply(0.55);
        style.visuals.hyperlink_color = ACCENT;
        style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(35, 42, 54);
        style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(46, 58, 72);
        style.visuals.widgets.active.bg_fill = ACCENT_DARK;
        style.spacing.item_spacing = egui::vec2(10.0, 9.0);
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Monospace, egui::FontId::monospace(15.0));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_cache_counts_case_insensitively() {
        let content = "Alpha beta ALPHA";
        assert_eq!(count_matches(content, "alpha"), 2);
        assert_eq!(count_matches(content, ""), 0);
    }

    #[test]
    fn clearing_password_undo_state_removes_previous_secret() {
        let ctx = egui::Context::default();
        reset_text_edit_state(&ctx, PASSWORD_FIELD_ID, 0);
        let widget_id = egui::Id::unique(PASSWORD_FIELD_ID);

        let mut state = egui::TextEdit::load_state(&ctx, widget_id).unwrap();
        let mut undoer = state.undoer();
        undoer.add_undo(&(Default::default(), "master-password".to_owned()));
        state.set_undoer(undoer);
        egui::TextEdit::store_state(&ctx, widget_id, state);

        clear_text_edit_undoer(&ctx, PASSWORD_FIELD_ID);

        let state = egui::TextEdit::load_state(&ctx, widget_id).unwrap();
        let mut undoer = state.undoer();
        let current = (Default::default(), String::new());
        assert!(undoer.undo(&current).is_none());
    }

    #[test]
    fn content_undo_history_has_a_small_hard_limit() {
        let mut content = LockedText::new(String::new());
        let mut history = Vec::new();
        for revision in 0..6 {
            let mut buffer = ByteLimitedText::with_undo_history(
                &mut content,
                MAX_EDITOR_CONTENT_BYTES,
                &mut history,
            );
            let index = egui::text::CharIndex(buffer.as_str().chars().count());
            buffer.insert_text(&revision.to_string(), index);
        }

        assert_eq!(history.len(), CONTENT_UNDO_DEPTH);
        assert_eq!(history[0].as_str(), "01");
        assert_eq!(history[3].as_str(), "01234");
    }

    #[test]
    fn byte_limits_do_not_split_utf8_characters() {
        let mut text = "abc🔐".to_owned();
        assert!(truncate_utf8_to_bytes(&mut text, 5));
        assert_eq!(text, "abc");
        assert!(!truncate_utf8_to_bytes(&mut text, 3));
    }

    #[test]
    fn byte_limited_buffer_rejects_oversize_input_before_storage() {
        let mut text = LockedText::new(String::new());
        let mut buffer = ByteLimitedText::locked(&mut text, 5);

        let inserted = buffer.insert_text("a🔐b", egui::text::CharIndex(0));

        assert_eq!(inserted, 2);
        assert_eq!(buffer.as_str(), "a🔐");
        assert_eq!(buffer.as_str().len(), 5);
        assert!(buffer.truncated);
    }

    #[test]
    fn search_count_can_abort_stale_work() {
        assert_eq!(
            count_matches_cancellable("alpha ALPHA", "alpha", || true),
            None
        );
        assert_eq!(
            count_matches_cancellable("alpha ALPHA", "alpha", || false),
            Some(2)
        );
    }

    #[test]
    fn hidden_minimized_or_occluded_windows_are_treated_as_unfocused() {
        let mut input = egui::RawInput::default();
        assert!(window_is_focused_for_lock(&input));

        input.focused = false;
        assert!(!window_is_focused_for_lock(&input));

        input.focused = true;
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .focused = Some(false);
        assert!(!window_is_focused_for_lock(&input));

        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .focused = Some(true);
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .minimized = Some(true);
        assert!(!window_is_focused_for_lock(&input));

        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .minimized = Some(false);
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .occluded = Some(true);
        assert!(!window_is_focused_for_lock(&input));

        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .occluded = Some(false);
        assert!(window_is_focused_for_lock(&input));
    }

    #[test]
    fn version_record_commit_warning_is_preserved() {
        assert_eq!(
            version_record_warning(Ok(vault::VersionRecordUpdate {
                generation: 3,
                warning: Some("durability uncertain".to_owned()),
            })),
            Some("durability uncertain".to_owned())
        );
    }

    #[test]
    fn persistence_warning_survives_save_and_lock() {
        let status = status_after_lock(StatusMessage::error("durability uncertain"));

        assert!(matches!(status.kind, StatusKind::Error));
        assert!(status.text.contains("durability uncertain"));
        assert!(status.text.contains("密码本已锁定"));
    }

    #[test]
    fn rejects_obvious_weak_master_passwords() {
        assert!(validate_master_password("correct horse battery staple").is_ok());
        assert!(validate_master_password("aaaaaaaaaaaa").is_err());
        assert!(validate_master_password("123456789012").is_err());
        assert!(validate_master_password("abcdefghijkl").is_err());
        assert!(validate_master_password("password-12345").is_err());
    }
}
