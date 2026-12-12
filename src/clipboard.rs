use blake2::{
    digest::{KeyInit, Mac},
    Blake2sMac256,
};
use rand::{rngs::OsRng, RngCore};
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "linux")]
use wl_clipboard_rs::{
    copy::{
        clear as clear_wayland_clipboard, ClipboardType as CopyClipboardType,
        MimeType as CopyMimeType, Options as CopyOptions, Seat as CopySeat, Source as CopySource,
    },
    paste::{self, ClipboardType as PasteClipboardType, MimeType as PasteMimeType, Seat},
};

const COPY_HELPER: &str = "--cipherkeep-clipboard-copy";
const CLEAR_PREFIX: &str = "--cipherkeep-clipboard-clear=";
const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
const CLEAR_TIMEOUT: Duration = Duration::from_secs(2);
const COPY_HELPER_LIFETIME: Duration = Duration::from_secs(30);
const READY_CONFIRMATION_DELAY: Duration = Duration::from_millis(100);
const READY_SIGNAL: &str = "CIPHERKEEP_CLIPBOARD_READY";

pub struct SecureCopy {
    pub cleanup: CleanupToken,
    pub receiver: Receiver<Result<(), String>>,
    cancel: Sender<()>,
}

impl SecureCopy {
    pub fn cancel(&self) {
        let _ = self.cancel.send(());
    }

    pub fn into_parts(self) -> (CleanupToken, Sender<()>) {
        (self.cleanup, self.cancel)
    }
}

pub struct CleanupToken {
    token: [u8; 32],
    tag: [u8; 32],
}

pub fn run_helper_if_requested() -> Option<i32> {
    let argument = std::env::args_os().nth(1)?;
    let argument = argument.to_str()?;
    if argument == COPY_HELPER {
        return Some(run_copy_helper());
    }
    let clear_argument = argument.strip_prefix(CLEAR_PREFIX)?;
    Some(match parse_cleanup_token(clear_argument) {
        Some((token, tag)) => run_clear_helper(&token, &tag),
        None => 2,
    })
}

pub fn queue_secure_copy(text: String) -> Result<SecureCopy, String> {
    let text = Zeroizing::new(text);
    if text.len() > MAX_CLIPBOARD_BYTES {
        return Err("复制内容超过 1 MiB 限制".to_owned());
    }
    let token = random_token()?;
    let cleanup = CleanupToken {
        token,
        tag: clipboard_tag(&token, text.as_bytes()),
    };
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let (sender, receiver) = mpsc::channel();
    let (cancel, cancelled) = mpsc::channel();
    thread::spawn(move || {
        let mut text = text;
        let mut child = match Command::new(executable)
            .arg(COPY_HELPER)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                let _ = sender.send(Err(format!("无法启动安全复制进程: {error}")));
                return;
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let write_result = stdin
                .write_all(&token)
                .and_then(|()| stdin.write_all(text.as_bytes()));
            if write_result.is_err() {
                let _ = sender.send(Err("无法将复制内容交给安全复制进程".to_owned()));
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
        text.zeroize();

        let mut ready = String::new();
        let ready_result = child
            .stdout
            .take()
            .map(|stdout| BufReader::new(stdout).read_line(&mut ready));
        match ready_result {
            Some(Ok(_)) if ready.trim_end() == READY_SIGNAL => {
                if cancelled.try_recv().is_ok() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                let _ = sender.send(Ok(()));
            }
            _ => {
                let status = child.wait();
                let detail = status
                    .ok()
                    .and_then(|status| status.code())
                    .map(|code| format!("，退出码 {code}"))
                    .unwrap_or_default();
                let _ = sender.send(Err(format!("剪贴板复制进程未确认写入{detail}")));
                return;
            }
        }
        loop {
            if cancelled.try_recv().is_ok() {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(_) => return,
            }
        }
    });
    Ok(SecureCopy {
        cleanup,
        receiver,
        cancel,
    })
}

pub fn start_clear(cleanup: CleanupToken) -> Receiver<Result<bool, String>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let executable = match std::env::current_exe() {
            Ok(executable) => executable,
            Err(error) => {
                let _ = sender.send(Err(error.to_string()));
                return;
            }
        };
        let argument = format!(
            "{CLEAR_PREFIX}{}:{}",
            encode_hex(&cleanup.token),
            encode_hex(&cleanup.tag)
        );
        let mut child = match Command::new(executable)
            .arg(argument)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                let _ = sender.send(Err(format!("无法启动剪贴板清理进程: {error}")));
                return;
            }
        };
        let deadline = Instant::now() + CLEAR_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let result = match status.code() {
                        Some(0) => Ok(true),
                        Some(3) => Ok(false),
                        _ => Err("剪贴板清理进程异常退出".to_owned()),
                    };
                    let _ = sender.send(result);
                    return;
                }
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = sender.send(Err("剪贴板读取超时，请手动清理".to_owned()));
                    return;
                }
                Err(error) => {
                    let _ = sender.send(Err(format!("无法等待剪贴板清理进程: {error}")));
                    return;
                }
            }
        }
    });
    receiver
}

fn run_copy_helper() -> i32 {
    limit_process_memory();
    exit_with_parent();
    let mut bytes = Vec::new();
    if std::io::stdin()
        .take((MAX_CLIPBOARD_BYTES + 32 + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() < 32
        || bytes.len() > MAX_CLIPBOARD_BYTES + 32
    {
        return 4;
    }
    let bytes = Zeroizing::new(bytes);
    let (_token, text) = bytes.split_at(32);
    let text = match std::str::from_utf8(text) {
        Ok(text) => Zeroizing::new(text.to_owned()),
        Err(_) => return 4,
    };

    #[cfg(target_os = "linux")]
    {
        if wayland_session() {
            run_wayland_copy_helper(text.as_str())
        } else {
            run_x11_copy_helper(text.as_str())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        match set_secure_clipboard(text.as_str(), true) {
            Ok(()) if announce_ready().is_ok() => 0,
            _ => 5,
        }
    }
}

fn run_clear_helper(token: &[u8; 32], expected_tag: &[u8; 32]) -> i32 {
    limit_process_memory();
    exit_with_parent();
    #[cfg(target_os = "linux")]
    if wayland_session() {
        return run_wayland_clear_helper(token, expected_tag);
    }
    run_arboard_clear_helper(token, expected_tag)
}

#[cfg(target_os = "linux")]
fn run_x11_copy_helper(text: &str) -> i32 {
    if arboard::Clipboard::new().is_err() {
        return 5;
    }
    let result = thread::scope(|scope| {
        let serving = scope.spawn(|| set_secure_clipboard(text, true));
        thread::sleep(READY_CONFIRMATION_DELAY);
        if serving.is_finished() {
            return serving
                .join()
                .unwrap_or_else(|_| Err("复制进程异常中止".to_owned()));
        }
        if announce_ready().is_err() {
            return Err("无法确认剪贴板写入".to_owned());
        }
        serving
            .join()
            .unwrap_or_else(|_| Err("复制进程异常中止".to_owned()))
    });
    result.map_or(5, |()| 0)
}

#[cfg(target_os = "linux")]
fn run_wayland_copy_helper(text: &str) -> i32 {
    let mut options = CopyOptions::new();
    options.sensitive(true).foreground(true);
    let source = CopySource::Bytes(text.as_bytes().to_vec().into());
    let prepared = match options.prepare_copy(source, CopyMimeType::Text) {
        Ok(prepared) => prepared,
        Err(_) => return 5,
    };
    if announce_ready().is_err() {
        return 5;
    }
    thread::spawn(|| {
        thread::sleep(COPY_HELPER_LIFETIME);
        std::process::exit(0);
    });
    prepared.serve().map_or(5, |()| 0)
}

#[cfg(target_os = "linux")]
fn run_wayland_clear_helper(token: &[u8; 32], expected_tag: &[u8; 32]) -> i32 {
    let (pipe, _) = match paste::get_contents(
        PasteClipboardType::Regular,
        Seat::Unspecified,
        PasteMimeType::Text,
    ) {
        Ok(contents) => contents,
        Err(paste::Error::NoSeats | paste::Error::ClipboardEmpty | paste::Error::NoMimeType) => {
            return 3
        }
        Err(_) => return 5,
    };
    let mut current = Zeroizing::new(Vec::new());
    if pipe
        .take((MAX_CLIPBOARD_BYTES + 1) as u64)
        .read_to_end(&mut current)
        .is_err()
        || current.len() > MAX_CLIPBOARD_BYTES
    {
        return 5;
    }
    if clipboard_tag(token, &current) != *expected_tag {
        return 3;
    }

    clear_wayland_clipboard(CopyClipboardType::Regular, CopySeat::All).map_or(5, |()| 0)
}

fn run_arboard_clear_helper(token: &[u8; 32], expected_tag: &[u8; 32]) -> i32 {
    let mut clipboard = match arboard::Clipboard::new() {
        Ok(clipboard) => clipboard,
        Err(_) => return 5,
    };
    let mut current = match clipboard.get_text() {
        Ok(current) => Zeroizing::new(current),
        Err(_) => return 5,
    };
    let current_tag = clipboard_tag(token, current.as_bytes());
    if current_tag != *expected_tag {
        current.zeroize();
        return 3;
    }
    current.zeroize();
    match write_secure_clipboard(&mut clipboard, " ", false) {
        Ok(()) => 0,
        Err(_) => 5,
    }
}

#[cfg(target_os = "linux")]
fn wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
}

fn set_secure_clipboard(text: &str, keep_serving: bool) -> Result<(), String> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|error| format!("无法访问剪贴板: {error}"))?;
    write_secure_clipboard(&mut clipboard, text, keep_serving)
}

fn write_secure_clipboard(
    clipboard: &mut arboard::Clipboard,
    text: &str,
    keep_serving: bool,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        let setter = clipboard.set().exclude_from_history();
        let setter = if keep_serving {
            setter.wait_until(Instant::now() + COPY_HELPER_LIFETIME)
        } else {
            setter.wait_until(Instant::now() + Duration::from_millis(500))
        };
        setter
            .text(text)
            .map_err(|error| format!("无法安全写入剪贴板: {error}"))
    }
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        clipboard
            .set()
            .exclude_from_history()
            .exclude_from_cloud()
            .exclude_from_monitoring()
            .text(text)
            .map_err(|error| format!("无法安全写入剪贴板: {error}"))
    }
    #[cfg(target_os = "macos")]
    {
        use arboard::SetExtApple;
        clipboard
            .set()
            .exclude_from_history()
            .text(text)
            .map_err(|error| format!("无法安全写入剪贴板: {error}"))
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = (clipboard, text);
        Err("当前平台不支持安全剪贴板操作".to_owned())
    }
}

fn announce_ready() -> Result<(), String> {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    writeln!(stdout, "{READY_SIGNAL}")
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("无法发送剪贴板完成确认: {error}"))
}

fn clipboard_tag(token: &[u8; 32], text: &[u8]) -> [u8; 32] {
    let mut mac =
        <Blake2sMac256 as KeyInit>::new_from_slice(token).expect("BLAKE2s accepts a 32-byte key");
    mac.update(text);
    mac.finalize().into_bytes().into()
}

fn random_token() -> Result<[u8; 32], String> {
    let mut token = [0_u8; 32];
    OsRng
        .try_fill_bytes(&mut token)
        .map_err(|_| "无法生成剪贴板清理令牌".to_owned())?;
    Ok(token)
}

fn parse_cleanup_token(value: &str) -> Option<([u8; 32], [u8; 32])> {
    let (token, tag) = value.split_once(':')?;
    Some((decode_hex(token)?, decode_hex(tag)?))
}

fn exit_with_parent() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl and getppid do not access Rust-managed memory here.
        let parent = unsafe { libc::getppid() };
        let result = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) };
        if result == 0 && unsafe { libc::getppid() } != parent {
            std::process::exit(3);
        }
    }
}

fn limit_process_memory() {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 512 * 1024 * 1024,
            rlim_max: 512 * 1024 * 1024,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_AS, &limit);
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut output = [0_u8; 32];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(chunk).ok()?;
        output[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_token_hex_round_trip() {
        let token = [0xab_u8; 32];
        let tag = [0xcd_u8; 32];
        let encoded = format!("{}:{}", encode_hex(&token), encode_hex(&tag));
        assert_eq!(parse_cleanup_token(&encoded), Some((token, tag)));
        assert_eq!(decode_hex(&encode_hex(&token)), Some(token));
        assert_eq!(decode_hex("bad"), None);
    }

    #[test]
    fn cleanup_tag_requires_the_random_token() {
        let token = [7_u8; 32];
        let other_token = [8_u8; 32];
        let text = b"low-entropy-password";
        assert_ne!(
            clipboard_tag(&token, text),
            clipboard_tag(&other_token, text)
        );
        assert_eq!(clipboard_tag(&token, text), clipboard_tag(&token, text));
    }
}
