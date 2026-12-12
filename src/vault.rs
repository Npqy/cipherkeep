// SPDX-License-Identifier: MIT

use crate::{
    crypto::{self, SessionKey},
    storage,
};
use anyhow::{anyhow, bail, Context, Result};
use blake2::{Blake2s256, Digest};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(all(test, unix))]
use std::os::unix::fs::PermissionsExt;

pub const MAX_PASSWORD_BOOK_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_BOOK_FILE_NAME: &str = ".cipherkeep.pmb";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Missing,
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVersion {
    length: u64,
    digest: [u8; 32],
}

impl FileVersion {
    fn from_bytes(bytes: &[u8]) -> Self {
        let digest = Blake2s256::digest(bytes);
        Self {
            length: bytes.len() as u64,
            digest: digest.into(),
        }
    }
}

pub fn default_book_path() -> Result<PathBuf> {
    let executable = std::env::current_exe().context("无法确定 cipherkeep 可执行文件位置")?;
    let directory = executable
        .parent()
        .ok_or_else(|| anyhow!("无法确定 cipherkeep 所在目录"))?;
    let directory = storage::secure_app_directory(directory)?;
    Ok(directory.join(DEFAULT_BOOK_FILE_NAME))
}

pub fn normalize_user_path(input: &str) -> Result<PathBuf> {
    if input.is_empty() {
        bail!("请输入密码本文件路径");
    }
    let expanded = if input == "~" {
        dirs::home_dir().ok_or_else(|| anyhow!("无法确定用户主目录"))?
    } else if let Some(rest) = input.strip_prefix("~/") {
        dirs::home_dir()
            .ok_or_else(|| anyhow!("无法确定用户主目录"))?
            .join(rest)
    } else {
        PathBuf::from(input)
    };
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Ok(std::env::current_dir()?.join(expanded))
    }
}

pub fn path_kind(path: &Path) -> Result<PathKind> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("密码本路径不能是符号链接")
        }
        Ok(metadata) if metadata.is_file() => Ok(PathKind::File),
        Ok(metadata) if metadata.is_dir() => Ok(PathKind::Directory),
        Ok(_) => bail!("所选路径不是普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(PathKind::Missing),
        Err(error) => Err(error).with_context(|| format!("无法访问文件: {}", path.display())),
    }
}

fn open_for_read(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY);
    options
        .open(path)
        .with_context(|| format!("无法读取密码本: {}", path.display()))
}

fn read_snapshot(path: &Path) -> Result<(Vec<u8>, FileVersion)> {
    let file = open_for_read(path)?;
    let metadata = file
        .metadata()
        .with_context(|| format!("无法读取密码本信息: {}", path.display()))?;
    if !metadata.is_file() {
        bail!("密码本路径不是普通文件");
    }
    if metadata.len() > MAX_PASSWORD_BOOK_BYTES {
        bail!("密码本文件过大");
    }

    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_PASSWORD_BOOK_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("无法读取密码本: {}", path.display()))?;
    if bytes.len() as u64 > MAX_PASSWORD_BOOK_BYTES {
        bail!("密码本文件过大");
    }
    let version = FileVersion::from_bytes(&bytes);
    Ok((bytes, version))
}

pub fn open_password_book(
    path: &Path,
    password: &[u8],
) -> Result<(zeroize::Zeroizing<String>, SessionKey, FileVersion)> {
    let (ciphertext, version) = read_snapshot(path)?;
    let (plaintext, session) = crypto::decrypt_with_session(&ciphertext, password)?;
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| anyhow!("密码本内容不是有效的 UTF-8 文本"))?
        .to_owned();
    Ok((zeroize::Zeroizing::new(text), session, version))
}

pub fn create_password_book(path: &Path, password: &[u8]) -> Result<(SessionKey, FileVersion)> {
    let (ciphertext, session) = crypto::encrypt_new(b"", password)?;
    storage::atomic_create(path, &ciphertext)?;
    Ok((session, FileVersion::from_bytes(&ciphertext)))
}

pub fn save_password_book(
    path: &Path,
    session: &SessionKey,
    content: &str,
    expected_version: &FileVersion,
) -> Result<FileVersion> {
    validate_content_length(content.len())?;
    let ciphertext = session.encrypt(content.as_bytes())?;
    let replaced = storage::atomic_replace_if(
        path,
        &ciphertext,
        MAX_PASSWORD_BOOK_BYTES,
        |old_ciphertext| FileVersion::from_bytes(old_ciphertext) == *expected_version,
    )?;
    if !replaced {
        bail!("密码本已被其他程序或窗口修改。为避免覆盖，请重新解锁后再保存");
    }
    Ok(FileVersion::from_bytes(&ciphertext))
}

fn validate_content_length(content_length: usize) -> Result<()> {
    let ciphertext_length = (content_length as u64)
        .checked_add(crypto::CIPHERTEXT_OVERHEAD as u64)
        .ok_or_else(|| anyhow!("密码本内容长度溢出"))?;
    if ciphertext_length > MAX_PASSWORD_BOOK_BYTES {
        bail!("密码本内容过大，超过 64 MiB 上限");
    }
    Ok(())
}

pub fn remember_path(path: &Path) -> Result<()> {
    storage::save_config(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let unique = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cipherkeep-vault-test-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn creates_saves_and_reopens_password_book() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let password = b"graphical-password-2026";

        let (session, version) = create_password_book(&path, password).unwrap();
        let version = save_password_book(
            &path,
            &session,
            "邮箱 demo@example.com\n密码 测试🔐",
            &version,
        )
        .unwrap();
        let (content, reopened_session, reopened_version) =
            open_password_book(&path, password).unwrap();
        assert_eq!(content.as_str(), "邮箱 demo@example.com\n密码 测试🔐");
        assert_eq!(version, reopened_version);

        let next = reopened_session.encrypt(b"reopened session works").unwrap();
        fs::write(&path, next).unwrap();
        let (content, _, _) = open_password_book(&path, password).unwrap();
        assert_eq!(content.as_str(), "reopened session works");
        assert!(open_password_book(&path, b"wrong-password").is_err());
    }

    #[test]
    fn refuses_to_overwrite_external_changes() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let password = b"graphical-password-2026";

        let (session, version) = create_password_book(&path, password).unwrap();
        fs::write(&path, b"external change").unwrap();
        let error = save_password_book(&path, &session, "unsafe overwrite", &version).unwrap_err();

        assert!(error.to_string().contains("重新解锁"));
        assert_eq!(fs::read(&path).unwrap(), b"external change");
    }

    #[test]
    fn expands_home_and_rejects_empty_paths() {
        assert!(normalize_user_path("").is_err());
        let normalized = normalize_user_path("~/example.pmb").unwrap();
        assert!(normalized.is_absolute());
        assert!(normalized.ends_with("example.pmb"));
    }

    #[test]
    fn default_book_is_hidden_next_to_executable() {
        let default_path = default_book_path().unwrap();
        let executable = std::env::current_exe().unwrap();

        assert_eq!(default_path.parent(), executable.parent());
        assert_eq!(
            default_path.file_name().and_then(|name| name.to_str()),
            Some(DEFAULT_BOOK_FILE_NAME)
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(default_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }

    #[test]
    fn rejects_content_that_cannot_be_reopened() {
        let maximum = MAX_PASSWORD_BOOK_BYTES - crypto::CIPHERTEXT_OVERHEAD as u64;
        assert!(validate_content_length(maximum as usize).is_ok());
        assert!(validate_content_length(maximum as usize + 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_link_targets() {
        let directory = TestDirectory::new();
        let target = directory.0.join("target.pmb");
        let link = directory.0.join("link.pmb");
        fs::write(&target, b"encrypted").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(path_kind(&link).is_err());
        assert!(open_password_book(&link, b"password").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn saving_through_symbolic_link_is_refused() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let target = directory.0.join("target.pmb");
        let password = b"graphical-password-2026";
        let (session, version) = create_password_book(&path, password).unwrap();
        fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let target_before = fs::read(&target).unwrap();

        assert!(save_password_book(&path, &session, "changed", &version).is_err());
        assert_eq!(fs::read(&target).unwrap(), target_before);
    }
}
