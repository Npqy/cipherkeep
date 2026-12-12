// SPDX-License-Identifier: MIT

use blake2::{Blake2s256, Digest};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const COPY_HELPER: &str = "--cipherkeep-clipboard-copy";
const CLEAR_PREFIX: &str = "--cipherkeep-clipboard-clear=";
const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
const CLEAR_TIMEOUT: Duration = Duration::from_secs(2);

pub fn run_helper_if_requested() -> Option<i32> {
    let argument = std::env::args_os().nth(1)?;
    let argument = argument.to_str()?;
    if argument == COPY_HELPER {
        return Some(run_copy_helper());
    }
    let fingerprint = argument.strip_prefix(CLEAR_PREFIX)?;
    Some(run_clear_helper(fingerprint))
}

pub fn queue_secure_copy(text: String) -> Result<[u8; 32], String> {
    if text.len() > MAX_CLIPBOARD_BYTES {
        return Err("复制内容超过 1 MiB 限制".to_owned());
    }
    let fingerprint: [u8; 32] = Blake2s256::digest(text.as_bytes()).into();
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    thread::spawn(move || {
        let mut text = Zeroizing::new(text);
        let mut child = match Command::new(executable)
            .arg(COPY_HELPER)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(_) => return,
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        text.zeroize();
        let _ = child.wait();
    });
    Ok(fingerprint)
}

pub fn start_clear(fingerprint: [u8; 32]) -> Receiver<Result<bool, String>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let executable = match std::env::current_exe() {
            Ok(executable) => executable,
            Err(error) => {
                let _ = sender.send(Err(error.to_string()));
                return;
            }
        };
        let argument = format!("{CLEAR_PREFIX}{}", encode_hex(&fingerprint));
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
    let mut bytes = Vec::new();
    if std::io::stdin()
        .take((MAX_CLIPBOARD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_CLIPBOARD_BYTES
    {
        return 4;
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => Zeroizing::new(text),
        Err(_) => return 4,
    };
    match set_secure_clipboard(&text, true) {
        Ok(()) => 0,
        Err(_) => 5,
    }
}

fn run_clear_helper(fingerprint: &str) -> i32 {
    limit_process_memory();
    let Some(expected) = decode_hex(fingerprint) else {
        return 2;
    };
    let mut clipboard = match arboard::Clipboard::new() {
        Ok(clipboard) => clipboard,
        Err(_) => return 5,
    };
    let mut current = match clipboard.get_text() {
        Ok(current) => Zeroizing::new(current),
        Err(_) => return 5,
    };
    let current_fingerprint: [u8; 32] = Blake2s256::digest(current.as_bytes()).into();
    if current_fingerprint != expected {
        current.zeroize();
        return 3;
    }
    current.zeroize();
    drop(clipboard);
    match set_secure_clipboard(" ", false) {
        Ok(()) => 0,
        Err(_) => 5,
    }
}

fn set_secure_clipboard(text: &str, keep_serving: bool) -> Result<(), String> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|error| format!("无法访问剪贴板: {error}"))?;
    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        let setter = clipboard.set().exclude_from_history();
        let setter = if keep_serving {
            setter.wait()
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
    fn fingerprint_hex_round_trip() {
        let fingerprint = [0xab_u8; 32];
        assert_eq!(decode_hex(&encode_hex(&fingerprint)), Some(fingerprint));
        assert_eq!(decode_hex("bad"), None);
    }
}
