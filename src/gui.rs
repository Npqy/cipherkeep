// SPDX-License-Identifier: MIT

use crate::{
    clipboard,
    crypto::SessionKey,
    file_browser::{BrowserAction, BrowserKind, FileBrowser},
    signals,
    vault::{self, FileVersion, PathKind},
};
use blake2::{Blake2s256, Digest};
use eframe::{
    egui::{self, RichText},
    CreationContext,
};
use std::{
    fs,
    ops::{Deref, DerefMut},
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const MIN_MASTER_PASSWORD_CHARS: usize = 12;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024;
const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const FOCUS_LOCK_TIMEOUT: Duration = Duration::from_secs(60);
const CLIPBOARD_CLEAR_TIMEOUT: Duration = Duration::from_secs(30);
const JOB_TIMEOUT: Duration = Duration::from_secs(15);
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
        let mut text = Self {
            value: Zeroizing::new(value),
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
    SwitchFile,
    AutoLock,
}

enum JobMessage {
    Unlocked {
        content: Zeroizing<String>,
        session_key: SessionKey,
        file_version: FileVersion,
        path: PathBuf,
    },
    Created {
        session_key: SessionKey,
        file_version: FileVersion,
        path: PathBuf,
    },
    Saved {
        file_version: FileVersion,
        path: PathBuf,
        revision: u64,
    },
    Failed(String),
}

struct BackgroundJob {
    receiver: Receiver<JobMessage>,
    label: &'static str,
    after_save: Option<PendingAction>,
    kind: JobKind,
    started_at: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Unlock,
    Create,
    Save,
}

pub struct CipherKeepApp {
    screen: Screen,
    path: Option<PathBuf>,
    path_input: String,
    target_cache: Option<(String, Result<PathKind, String>)>,
    password_input: LockedText,
    confirmation_input: LockedText,
    session_key: Option<SessionKey>,
    file_version: Option<FileVersion>,
    content: LockedText,
    dirty: bool,
    content_revision: u64,
    search: String,
    search_cache: Option<(u64, [u8; 32], usize)>,
    show_passwords: bool,
    status: Option<StatusMessage>,
    busy: Option<BackgroundJob>,
    browser: Option<FileBrowser>,
    pending_action: Option<PendingAction>,
    last_activity_boot: Duration,
    focus_lost_since_boot: Option<Duration>,
    clipboard_clear_at: Option<Instant>,
    clipboard_fingerprint: Option<[u8; 32]>,
    clipboard_job: Option<Receiver<Result<bool, String>>>,
    allow_close: bool,
    close_after_save: bool,
    close_failure_dialog: bool,
    signal_shutdown: bool,
    failed_action: Option<PendingAction>,
    unlock_failures: u32,
    unlock_blocked_until: Option<Instant>,
}

impl CipherKeepApp {
    pub fn new(cc: &CreationContext<'_>, startup_path: Option<PathBuf>) -> Self {
        configure_egui(&cc.egui_ctx);

        let mut status = None;
        let configured_path = match startup_path {
            Some(path) => match normalize_startup_path(path) {
                Ok(path) => Some(path),
                Err(error) => {
                    status = Some(StatusMessage::error(error));
                    None
                }
            },
            None => match storage_path() {
                Ok(path) => path,
                Err(error) => {
                    status = Some(StatusMessage::error(error));
                    None
                }
            },
        };
        let path = match configured_path {
            Some(path) => Some(path),
            None => match vault::default_book_path() {
                Ok(path) => Some(path),
                Err(error) => {
                    if status.is_none() {
                        status = Some(StatusMessage::error(format!(
                            "无法建立安全默认路径: {error}"
                        )));
                    }
                    None
                }
            },
        };
        let path_input = path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_default();

        Self {
            screen: Screen::Locked,
            path,
            path_input,
            target_cache: None,
            password_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            confirmation_input: LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES),
            session_key: None,
            file_version: None,
            content: LockedText::new(String::new()),
            dirty: false,
            content_revision: 0,
            search: String::new(),
            search_cache: None,
            show_passwords: false,
            status,
            busy: None,
            browser: None,
            pending_action: None,
            last_activity_boot: boot_time(),
            focus_lost_since_boot: None,
            clipboard_clear_at: None,
            clipboard_fingerprint: None,
            clipboard_job: None,
            allow_close: false,
            close_after_save: false,
            close_failure_dialog: false,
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
                if let Some(job) = &self.busy {
                    if job.started_at.elapsed() >= JOB_TIMEOUT {
                        let after_save = job.after_save;
                        let kind = job.kind;
                        self.busy = None;
                        self.handle_job_message(
                            JobMessage::Failed("后台操作超时，已解除界面阻塞".to_owned()),
                            after_save,
                            Some(kind),
                        );
                        ctx.request_repaint();
                        return;
                    }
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
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error(
                        "解锁结果对应的密码本路径已变化，已丢弃",
                    ));
                    return;
                }
                self.content = LockedText::new(content.to_string());
                self.session_key = Some(session_key);
                self.file_version = Some(file_version);
                self.dirty = false;
                self.content_revision = 0;
                self.screen = Screen::Editor;
                self.last_activity_boot = boot_time();
                self.unlock_failures = 0;
                self.unlock_blocked_until = None;
                self.clear_password_fields();
                self.status = Some(StatusMessage::success("密码验证成功，密码本已解密"));
                self.remember_current_path();
            }
            JobMessage::Created {
                session_key,
                file_version,
                path,
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error(
                        "创建结果对应的密码本路径已变化，已丢弃",
                    ));
                    return;
                }
                self.content = LockedText::new(String::new());
                self.session_key = Some(session_key);
                self.file_version = Some(file_version);
                self.dirty = false;
                self.content_revision = 0;
                self.screen = Screen::Editor;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                self.status = Some(StatusMessage::success("密码本已创建"));
                self.remember_current_path();
            }
            JobMessage::Saved {
                file_version,
                path,
                revision,
            } => {
                if self.path.as_ref() != Some(&path) {
                    self.status = Some(StatusMessage::error("保存结果对应的路径已变化，已忽略"));
                    return;
                }
                self.file_version = Some(file_version);
                let current_revision_saved = self.content_revision == revision;
                if current_revision_saved {
                    self.dirty = false;
                    self.status = Some(StatusMessage::success("修改已加密保存"));
                } else {
                    self.status = Some(StatusMessage::error(
                        "保存期间内容发生变化，当前修改仍未保存",
                    ));
                }
                if !current_revision_saved {
                    self.close_after_save = false;
                    return;
                }
                if self.close_after_save {
                    self.close_after_save = false;
                    self.allow_close = true;
                } else if let Some(action) = after_save {
                    self.perform_action(action);
                }
            }
            JobMessage::Failed(error) => {
                let was_closing = self.close_after_save;
                self.close_after_save = false;
                self.last_activity_boot = boot_time();
                self.clear_password_fields();
                self.status = Some(StatusMessage::error(error));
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
                    self.lock_current();
                    self.status = Some(StatusMessage::error(
                        "保存失败，已为安全强制锁定；未保存修改已丢弃",
                    ));
                } else if after_save.is_some() {
                    self.failed_action = after_save;
                }
            }
        }
    }

    fn remember_current_path(&mut self) {
        let Some(path) = &self.path else {
            return;
        };
        if let Err(error) = vault::remember_path(path) {
            self.status = Some(StatusMessage::info(format!(
                "密码本已打开，但路径无法写入配置: {error}"
            )));
        }
    }

    fn clear_password_fields(&mut self) {
        self.password_input.wipe();
        self.confirmation_input.wipe();
        self.password_input = LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES);
        self.confirmation_input = LockedText::with_capacity(MAX_MASTER_PASSWORD_BYTES);
        self.show_passwords = false;
    }

    fn current_target(&mut self) -> Result<(PathBuf, PathKind), String> {
        let path =
            vault::normalize_user_path(&self.path_input).map_err(|error| error.to_string())?;
        let cached = self
            .target_cache
            .as_ref()
            .filter(|(cached_path, _)| cached_path == &self.path_input)
            .map(|(_, kind)| kind.clone());
        let kind = match cached {
            Some(result) => result?,
            None => {
                let result = vault::path_kind(&path).map_err(|error| error.to_string());
                self.target_cache = Some((self.path_input.clone(), result.clone()));
                result?
            }
        };
        Ok((path, kind))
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
            self.status = Some(StatusMessage::error("请选择已有的密码本文件"));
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
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::open_password_book(&job_path, job_password.as_ref()) {
                Ok((content, session_key, file_version)) => JobMessage::Unlocked {
                    content,
                    session_key,
                    file_version,
                    path: job_path,
                },
                Err(error) => JobMessage::Failed(error.to_string()),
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
        });
        self.browser = None;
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
        if self.password_input.as_bytes() != self.confirmation_input.as_bytes() {
            self.status = Some(StatusMessage::error("两次输入的主密码不一致"));
            return;
        }

        let job_password = LockedBytes::new(self.password_input.as_bytes().to_vec());
        self.password_input.wipe();
        self.confirmation_input.wipe();
        let job_path = path.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::create_password_book(&job_path, job_password.as_ref()) {
                Ok((session_key, file_version)) => JobMessage::Created {
                    session_key,
                    file_version,
                    path: job_path,
                },
                Err(error) => JobMessage::Failed(error.to_string()),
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
        });
        self.browser = None;
        self.status = None;
    }

    fn save(&mut self, after_save: Option<PendingAction>) {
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
        let content = LockedText::new(self.content.to_string());
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let message = match vault::save_password_book(
                &job_path,
                &job_session_key,
                content.as_str(),
                &job_file_version,
            ) {
                Ok(file_version) => JobMessage::Saved {
                    file_version,
                    path: job_path,
                    revision,
                },
                Err(error) => {
                    drop(content);
                    JobMessage::Failed(error.to_string())
                }
            };
            let _ = sender.send(message);
        });

        self.busy = Some(BackgroundJob {
            receiver,
            label: "正在加密保存",
            after_save,
            kind: JobKind::Save,
            started_at: Instant::now(),
        });
        self.pending_action = None;
        self.status = None;
    }

    fn request_action(&mut self, action: PendingAction) {
        if self.busy.is_some() || self.close_failure_dialog {
            return;
        }
        if self.dirty {
            self.pending_action = Some(action);
        } else {
            self.perform_action(action);
        }
    }

    fn perform_action(&mut self, action: PendingAction) {
        self.lock_current();
        if matches!(action, PendingAction::SwitchFile) {
            self.path = None;
            self.path_input.clear();
            self.browser = Some(FileBrowser::new(BrowserKind::Open, None));
            self.status = Some(StatusMessage::info("请选择要打开的密码本"));
        }
    }

    fn lock_current(&mut self) {
        self.content.wipe();
        self.session_key = None;
        self.file_version = None;
        self.dirty = false;
        self.search.zeroize();
        self.search_cache = None;
        self.clear_password_fields();
        self.screen = Screen::Locked;
        self.pending_action = None;
        self.failed_action = None;
        self.close_failure_dialog = false;
        self.clipboard_clear_at = Some(Instant::now());
        self.status = Some(StatusMessage::info("密码本已锁定"));
    }

    fn insert_template(&mut self) {
        if !self.content.is_empty() && !self.content.ends_with('\n') {
            self.content.push('\n');
        }
        if !self.content.is_empty() && !self.content.ends_with("\n\n") {
            self.content.push('\n');
        }
        self.content.push_str("网站: \n账号: \n密码: \n备注: \n");
        self.content_revision = self.content_revision.wrapping_add(1);
        self.dirty = true;
        self.status = Some(StatusMessage::info("已插入密码条目模板"));
    }

    fn invalidate_search_cache(&mut self) {
        self.search_cache = None;
    }

    fn search_match_count(&mut self) -> usize {
        if self.search.is_empty() {
            return 0;
        }
        let query_fingerprint: [u8; 32] = Blake2s256::digest(self.search.as_bytes()).into();
        if let Some((revision, fingerprint, count)) = self.search_cache {
            if revision == self.content_revision && fingerprint == query_fingerprint {
                return count;
            }
        }
        let count = count_matches(&self.content, &self.search);
        self.search_cache = Some((self.content_revision, query_fingerprint, count));
        count
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor || self.busy.is_some() {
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

    fn maybe_idle_lock(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Editor || self.busy.is_some() || self.close_after_save {
            return;
        }
        let now = boot_time();
        let idle_elapsed = now.saturating_sub(self.last_activity_boot);
        let focused = ctx.input(|input| input.focused);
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
            self.clipboard_clear_at = Some(Instant::now());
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
        self.clipboard_clear_at = Some(Instant::now());
        if self.close_failure_dialog
            || self.pending_action.is_some()
            || self.failed_action.is_some()
        {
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
            self.clipboard_clear_at = Some(Instant::now());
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

    fn update_clipboard_cleanup(&mut self, ctx: &egui::Context) {
        if let Some(receiver) = &self.clipboard_job {
            match receiver.try_recv() {
                Ok(Ok(true)) => {
                    self.clipboard_job = None;
                    self.status = Some(StatusMessage::info("剪贴板中的密码内容已由后台进程清理"));
                }
                Ok(Ok(false)) => {
                    self.clipboard_job = None;
                    self.status = Some(StatusMessage::info("剪贴板已被其他内容替换，未覆盖新内容"));
                }
                Ok(Err(error)) => {
                    self.clipboard_job = None;
                    self.status = Some(StatusMessage::error(error));
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(50));
                }
                Err(TryRecvError::Disconnected) => {
                    self.clipboard_job = None;
                    self.status = Some(StatusMessage::error("剪贴板清理任务意外中止"));
                }
            }
        }

        let copied_text = ctx.output_mut(|output| {
            let mut copied = None;
            output.commands.retain_mut(|command| match command {
                egui::OutputCommand::CopyText(text) => {
                    copied = Some(std::mem::take(text));
                    false
                }
                egui::OutputCommand::TextSelectionSettled(_) => false,
                _ => true,
            });
            copied
        });
        if let Some(copied_text) =
            copied_text.filter(|text| !text.is_empty() && text.as_str() != " ")
        {
            let mut copied_text = Zeroizing::new(copied_text);
            match clipboard::queue_secure_copy(copied_text.to_string()) {
                Ok(fingerprint) => {
                    self.clipboard_fingerprint = Some(fingerprint);
                    self.clipboard_clear_at = Some(Instant::now() + CLIPBOARD_CLEAR_TIMEOUT);
                    self.status = Some(StatusMessage::info("已请求安全复制，并将在 30 秒后清理"));
                }
                Err(error) => {
                    self.status = Some(StatusMessage::error(format!("安全复制失败: {error}")));
                }
            }
            copied_text.zeroize();
        }
        let Some(clear_at) = self.clipboard_clear_at else {
            return;
        };
        let now = Instant::now();
        if now >= clear_at {
            self.clipboard_clear_at = None;
            if let Some(fingerprint) = self.clipboard_fingerprint.take() {
                self.clipboard_job = Some(clipboard::start_clear(fingerprint));
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        } else {
            if self.clipboard_job.is_none() {
                ctx.request_repaint_after(clear_at - now);
            }
        }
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
                            ui.horizontal(|ui| {
                                let browse_width = 74.0;
                                let input_width =
                                    (ui.available_width() - browse_width - 8.0).max(180.0);
                                let response = ui.add_enabled(
                                    self.busy.is_none(),
                                    egui::TextEdit::singleline(&mut self.path_input)
                                        .hint_text(vault::DEFAULT_BOOK_FILE_NAME)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(input_width),
                                );
                                if response.changed() {
                                    self.target_cache = None;
                                    self.status = None;
                                    self.clear_password_fields();
                                }
                                if ui
                                    .add_enabled(
                                        self.busy.is_none(),
                                        egui::Button::new("浏览…")
                                            .min_size(egui::vec2(browse_width, 34.0)),
                                    )
                                    .clicked()
                                {
                                    let initial_path = vault::normalize_user_path(&self.path_input)
                                        .ok()
                                        .or(self.path.clone());
                                    let existing =
                                        initial_path.as_deref().is_some_and(|path| path.is_file());
                                    self.browser = Some(FileBrowser::new(
                                        if existing {
                                            BrowserKind::Open
                                        } else {
                                            BrowserKind::Save
                                        },
                                        initial_path.as_deref(),
                                    ));
                                }
                            });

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
                                        RichText::new("此位置尚无密码本，将创建一个新文件")
                                            .color(MUTED)
                                            .size(13.0),
                                    );
                                }
                                Ok((_, PathKind::Directory)) => {
                                    ui.colored_label(ERROR, "所选路径是一个目录");
                                }
                                Err(error) => {
                                    ui.colored_label(ERROR, error);
                                }
                            }

                            ui.add_space(15.0);
                            ui.label(RichText::new("主密码").strong());
                            let password_response = ui.add_enabled(
                                self.busy.is_none(),
                                egui::TextEdit::singleline(&mut *self.password_input)
                                    .password(!self.show_passwords)
                                    .hint_text("至少 12 个字符")
                                    .desired_width(ui.available_width()),
                            );

                            let creating = matches!(target, Ok((_, PathKind::Missing)));
                            if creating {
                                ui.add_space(10.0);
                                ui.label(RichText::new("确认主密码").strong());
                                ui.add_enabled(
                                    self.busy.is_none(),
                                    egui::TextEdit::singleline(&mut *self.confirmation_input)
                                        .password(!self.show_passwords)
                                        .hint_text("再次输入主密码")
                                        .desired_width(ui.available_width()),
                                );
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
                                    ui.label(RichText::new(job.label).color(MUTED));
                                });
                            }
                            self.render_status(ui);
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
    }

    fn render_editor(&mut self, root_ui: &mut egui::Ui) {
        let mut save_clicked = false;
        let mut lock_clicked = false;
        let mut switch_clicked = false;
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
                            .add_enabled(self.busy.is_none(), egui::Button::new("锁定"))
                            .clicked()
                        {
                            lock_clicked = true;
                        }
                        if ui
                            .add_enabled(self.busy.is_none(), egui::Button::new("切换文件"))
                            .clicked()
                        {
                            switch_clicked = true;
                        }
                        if ui
                            .add_enabled(
                                self.busy.is_none(),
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
                            .add_enabled(self.busy.is_none(), egui::Button::new("插入模板"))
                            .clicked()
                        {
                            template_clicked = true;
                        }
                        ui.add_space(4.0);
                    });
                });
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
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("输入关键词，实时统计匹配数量")
                            .desired_width((ui.available_width() - 150.0).max(180.0)),
                    );
                    if !self.search.is_empty()
                        && ui.add(egui::Button::new("清除").small()).clicked()
                    {
                        self.search.zeroize();
                        self.invalidate_search_cache();
                    }
                    if !self.search.is_empty() {
                        let matches = self.search_match_count();
                        ui.label(
                            RichText::new(format!("{matches} 处匹配"))
                                .small()
                                .color(if matches == 0 { MUTED } else { ACCENT }),
                        );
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
                                let response = ui.add_enabled(
                                    self.busy.is_none(),
                                    egui::TextEdit::multiline(&mut *self.content)
                                        .code_editor()
                                        .desired_rows(34)
                                        .desired_width(f32::INFINITY)
                                        .hint_text(
                                            "网站: example.com\n账号: name@example.com\n密码: ••••••••\n备注:",
                                        ),
                                );
                                if response.changed() {
                                    self.content_revision =
                                        self.content_revision.wrapping_add(1);
                                    self.dirty = true;
                                    self.status = None;
                                    self.invalidate_search_cache();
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
        if switch_clicked {
            self.request_action(PendingAction::SwitchFile);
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
        egui::Window::new("保存失败")
            .id(egui::Id::unique("cipherkeep_close_failure_dialog"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(400.0);
                ui.label("修改未能保存，窗口暂时保持打开。");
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

    fn render_browser(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            self.browser = None;
            return;
        }
        let Some(browser) = &mut self.browser else {
            return;
        };
        let action = browser.show(ctx);
        match action {
            Some(BrowserAction::Chosen(path)) => {
                let Some(path_text) = path.to_str() else {
                    self.status = Some(StatusMessage::error(
                        "不支持非 UTF-8 密码本路径，请选择其他位置",
                    ));
                    self.browser = None;
                    return;
                };
                self.path_input = path_text.to_owned();
                self.path = Some(path);
                self.target_cache = None;
                self.browser = None;
                self.status = None;
                self.clear_password_fields();
            }
            Some(BrowserAction::Cancelled) => self.browser = None,
            None => {}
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
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.note_activity(&ctx);
        self.poll_job(&ctx);
        self.handle_close_request(&ctx);
        self.handle_shutdown_signal(&ctx);
        self.handle_shortcuts(&ctx);
        self.maybe_idle_lock(&ctx);
        match self.screen {
            Screen::Locked => self.render_locked(ui),
            Screen::Editor => self.render_editor(ui),
        }
        self.render_browser(&ctx);
        self.render_pending_dialog(&ctx);
        self.render_close_failure_dialog(&ctx);
        self.render_failed_action_dialog(&ctx);
        self.content.ensure_locked();
        self.password_input.ensure_locked();
        self.confirmation_input.ensure_locked();
        self.update_clipboard_cleanup(&ctx);
        if self.allow_close {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl Drop for CipherKeepApp {
    fn drop(&mut self) {
        self.content.wipe();
        self.password_input.wipe();
        self.confirmation_input.wipe();
        self.search.zeroize();
    }
}

fn storage_path() -> Result<Option<PathBuf>, String> {
    crate::storage::load_config().map_err(|error| error.to_string())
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

fn wall_clock() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn count_matches(content: &str, query: &str) -> usize {
    if query.is_empty() {
        return 0;
    }
    let lowered_content = Zeroizing::new(content.to_lowercase());
    let lowered_query = Zeroizing::new(query.to_lowercase());
    lowered_content
        .match_indices(lowered_query.as_str())
        .count()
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

fn normalize_startup_path(path: PathBuf) -> Result<PathBuf, String> {
    let text = path
        .to_str()
        .ok_or_else(|| "启动参数中的密码本路径不是有效的 UTF-8".to_owned())?;
    vault::normalize_user_path(text).map_err(|error| error.to_string())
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

    #[cfg(unix)]
    #[test]
    fn startup_path_rejects_non_utf8_instead_of_lossy_conversion() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(OsString::from_vec(b"/tmp/cipherkeep-\xff.pmb".to_vec()));
        assert!(normalize_startup_path(path).is_err());
    }
}
