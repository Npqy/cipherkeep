// SPDX-License-Identifier: MIT

use anyhow::{anyhow, bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::{ffi::CString, os::unix::ffi::OsStrExt};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

fn sync_directory(parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(parent)
            .with_context(|| format!("无法打开目录: {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("无法同步目录: {}", parent.display()))?;
    }
    Ok(())
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut suffix = [0_u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let suffix = suffix
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.{suffix}.tmp"))
}

fn parent_directory(path: &Path) -> Result<PathBuf> {
    if path.file_name().is_none() {
        bail!("密码本路径必须指向一个文件");
    }

    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    create_private_directories(parent)?;
    secure_directory(parent, false)
}

fn destination_in(parent: &Path, path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("密码本路径必须指向一个文件"))?;
    Ok(parent.join(name))
}

fn create_private_directories(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_private_directories(parent)?;
        }
    }
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {}
        Err(error) => {
            return Err(error).with_context(|| format!("无法创建目录: {}", path.display()))
        }
    }
    Ok(())
}

#[cfg(unix)]
fn secure_directory(path: &Path, allow_tighten: bool) -> Result<PathBuf> {
    let symlink_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("无法读取目录权限: {}", path.display()))?;
    if symlink_metadata.file_type().is_symlink() || !symlink_metadata.is_dir() {
        bail!("密码本父目录不能是符号链接: {}", path.display());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let directory = options
        .open(path)
        .with_context(|| format!("无法安全打开密码本目录: {}", path.display()))?;
    let mut metadata = directory
        .metadata()
        .with_context(|| format!("无法读取密码本目录信息: {}", path.display()))?;
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid {
        bail!("密码本目录不属于当前用户: {}", path.display());
    }
    if metadata.mode() & 0o077 != 0 {
        if allow_tighten {
            directory
                .set_permissions(fs::Permissions::from_mode(0o700))
                .with_context(|| format!("无法收紧密码本目录权限: {}", path.display()))?;
            metadata = directory.metadata()?;
        }
        if metadata.mode() & 0o077 != 0 {
            bail!(
                "密码本目录必须仅属主可访问（建议 chmod 700）: {}",
                path.display()
            );
        }
    }
    if metadata.mode() & 0o200 == 0 {
        bail!("密码本目录不可写: {}", path.display());
    }
    fs::canonicalize(path).with_context(|| format!("无法解析密码本目录: {}", path.display()))
}

#[cfg(not(unix))]
fn secure_directory(_path: &Path, _allow_tighten: bool) -> Result<PathBuf> {
    bail!("当前平台无法强制私密目录权限，已拒绝敏感文件操作")
}

/// Tightens an application-owned directory, then returns its canonical path.
pub fn secure_app_directory(path: &Path) -> Result<PathBuf> {
    create_private_directories(path)?;
    secure_directory(path, true)
}

fn verify_path_matches_file(path: &Path, file: &File) -> Result<()> {
    let path_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("无法校验临时文件: {}", path.display()))?;
    let file_metadata = file.metadata()?;
    if !path_metadata.is_file() {
        bail!("临时文件已被替换为非普通文件");
    }
    #[cfg(unix)]
    if path_metadata.dev() != file_metadata.dev() || path_metadata.ino() != file_metadata.ino() {
        bail!("临时文件已被其他程序替换");
    }
    Ok(())
}

fn open_regular_limited(path: &Path, maximum_bytes: u64) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY);
    let file = options
        .open(path)
        .with_context(|| format!("无法读取文件: {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("读取路径不是普通文件: {}", path.display());
    }
    if metadata.len() > maximum_bytes {
        bail!("读取文件超过大小限制: {}", path.display());
    }
    Ok(file)
}

fn read_open_regular(file: File, maximum_bytes: u64) -> Result<Vec<u8>> {
    let metadata = file.metadata()?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        bail!("读取文件超过大小限制");
    }
    Ok(bytes)
}

struct PreparedTemporary {
    path: PathBuf,
    file: File,
}

impl Drop for PreparedTemporary {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty()
            && verify_path_matches_file(&self.path, &self.file).is_ok()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl PreparedTemporary {
    fn keep(&mut self) -> PathBuf {
        std::mem::take(&mut self.path)
    }
}

fn write_private_temporary(path: &Path, bytes: &[u8]) -> Result<PreparedTemporary> {
    let (temporary, mut file) = (0..32)
        .find_map(|_| {
            let candidate = temporary_path(path);
            match create_private_file(&candidate) {
                Ok(file) => Some(Ok((candidate, file))),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(error) => Some(Err(error)),
            }
        })
        .transpose()
        .with_context(|| format!("无法创建临时文件: {}", path.display()))?
        .ok_or_else(|| anyhow!("无法生成唯一的临时文件名"))?;

    let write_result = (|| -> Result<()> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("无法收紧密码本临时文件权限: {}", temporary.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("无法写入临时文件: {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("无法同步临时文件: {}", temporary.display()))?;
        verify_path_matches_file(&temporary, &file)
    })();

    if let Err(error) = write_result {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(PreparedTemporary {
        path: temporary,
        file,
    })
}

/// Atomically replaces `path` with `bytes` and keeps the final file private.
///
/// The temporary file is in the same directory, is created with mode 0600,
/// and is synced before the rename. The parent directory is synced afterwards.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = parent_directory(path)?;
    let destination = destination_in(&parent, path)?;
    let temporary = write_private_temporary(&destination, bytes)?;
    verify_path_matches_file(&temporary.path, &temporary.file)?;
    let write_result = (|| -> Result<()> {
        fs::rename(&temporary.path, &destination)
            .with_context(|| format!("无法原子替换密码本: {}", destination.display()))?;
        sync_directory(&parent)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temporary.path);
    }
    write_result
}

#[cfg(target_os = "linux")]
fn rename_noreplace(source: &Path, destination: &Path) -> std::io::Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let destination = CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: both paths are valid NUL-terminated byte strings.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn rename_exchange(first: &Path, second: &Path) -> std::io::Result<()> {
    let first = CString::new(first.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let second = CString::new(second.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: both paths are valid NUL-terminated byte strings.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            first.as_ptr(),
            libc::AT_FDCWD,
            second.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn publish_new_file(temporary: &Path, path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    match rename_noreplace(temporary, path) {
        Ok(()) => return Ok(()),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(code)
                    if code == libc::ENOSYS
                        || code == libc::EINVAL
                        || code == libc::EOPNOTSUPP
            ) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("密码本文件已经存在，请直接解锁")
        }
        Err(error) => {
            return Err(error).with_context(|| format!("无法原子创建密码本: {}", path.display()))
        }
    }

    match fs::hard_link(temporary, path) {
        Ok(()) => {
            let _ = fs::remove_file(temporary);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("密码本文件已经存在，请直接解锁")
        }
        Err(error) => Err(error).with_context(|| format!("无法原子创建密码本: {}", path.display())),
    }
}

/// Atomically creates a new private file and fails if the destination exists.
///
/// On Linux this uses `renameat2(RENAME_NOREPLACE)`, with a hard-link fallback
/// for filesystems that do not support the flag.
pub fn atomic_create(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = parent_directory(path)?;
    let destination = destination_in(&parent, path)?;
    let temporary = write_private_temporary(&destination, bytes)?;
    verify_path_matches_file(&temporary.path, &temporary.file)?;
    publish_new_file(&temporary.path, &destination)?;
    sync_directory(&parent).with_context(|| {
        format!(
            "密码本已创建，但目录同步失败；请勿重复创建: {}",
            destination.display()
        )
    })
}

/// Replaces `path` only when the old ciphertext satisfies `matches_expected`.
///
/// Linux uses an atomic `RENAME_EXCHANGE` with rollback. Filesystems that do
/// not support exchange fail closed rather than using a racy compare-then-rename.
pub fn atomic_replace_if<F>(
    path: &Path,
    bytes: &[u8],
    maximum_old_bytes: u64,
    matches_expected: F,
) -> Result<bool>
where
    F: FnOnce(&[u8]) -> bool,
{
    let parent = parent_directory(path)?;
    let destination = destination_in(&parent, path)?;
    let mut temporary = write_private_temporary(&destination, bytes)?;
    verify_path_matches_file(&temporary.path, &temporary.file)?;
    let old_file = open_regular_limited(&destination, maximum_old_bytes)?;

    #[cfg(target_os = "linux")]
    match rename_exchange(&temporary.path, &destination) {
        Ok(()) => {
            if let Err(error) = verify_path_matches_file(&destination, &temporary.file) {
                let _ = rename_exchange(&temporary.path, &destination);
                return Err(error).context("新密码本文件未正确发布");
            }
            let old_reader = match old_file.try_clone() {
                Ok(file) => file,
                Err(error) => {
                    let _ = rename_exchange(&temporary.path, &destination);
                    return Err(error).context("无法复制旧密码本文件描述符");
                }
            };
            let old_ciphertext = match read_open_regular(old_reader, maximum_old_bytes) {
                Ok(old) => old,
                Err(error) => {
                    if let Err(rollback) = rename_exchange(&temporary.path, &destination) {
                        let recovery_path = temporary.keep();
                        return Err(anyhow!(
                            "无法核对旧密码本（{error}），且回滚失败（{rollback}）；旧文件保留在 {}",
                            recovery_path.display()
                        ));
                    }
                    let _ = sync_directory(&parent);
                    return Err(error).context("无法核对替换前的密码本版本");
                }
            };
            if matches_expected(&old_ciphertext) {
                if let Err(error) = sync_directory(&parent) {
                    let _ = rename_exchange(&temporary.path, &destination);
                    let _ = sync_directory(&parent);
                    return Err(error).context("无法持久化密码本替换，已尝试回滚");
                }
                if let Err(error) = verify_path_matches_file(&temporary.path, &old_file) {
                    let recovery_path = temporary.keep();
                    return Err(anyhow!(
                        "新版本已写入，但旧版本备份路径被替换（{error}）；备份保留在 {}",
                        recovery_path.display()
                    ));
                }
                if let Err(error) = fs::remove_file(&temporary.path) {
                    return Err(error).context("新版本已写入，但无法删除旧临时版本");
                }
                sync_directory(&parent).context("新版本已写入，但目录最终同步失败")?;
                return Ok(true);
            }
            rename_exchange(&temporary.path, &destination)
                .with_context(|| "检测到外部修改，且无法回滚原子替换")?;
            let _ = sync_directory(&parent);
            return Ok(false);
        }
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(code)
                    if code == libc::ENOSYS
                        || code == libc::EINVAL
                        || code == libc::EOPNOTSUPP
            ) => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("无法原子替换密码本: {}", destination.display()));
        }
    }

    bail!("当前文件系统不支持安全原子替换，已拒绝保存");
}

pub fn config_path() -> Result<PathBuf> {
    dirs::config_dir()
        .map(|directory| directory.join("cipherkeep").join("config.toml"))
        .ok_or_else(|| anyhow!("无法确定用户配置目录"))
}

fn decode_quoted_path(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("配置中的 cipherkeep_path 为空");
    }
    if !value.starts_with('"') {
        return Ok(value.to_owned());
    }
    if !value.ends_with('"') || value.len() < 2 {
        bail!("配置中的 cipherkeep_path 引号不完整");
    }

    let mut decoded = String::new();
    let mut escaped = false;
    for character in value[1..value.len() - 1].chars() {
        if escaped {
            match character {
                '\\' => decoded.push('\\'),
                '"' => decoded.push('"'),
                'n' => decoded.push('\n'),
                'r' => decoded.push('\r'),
                't' => decoded.push('\t'),
                _ => bail!("配置中的 cipherkeep_path 包含无效转义"),
            }
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else {
            decoded.push(character);
        }
    }
    if escaped {
        bail!("配置中的 cipherkeep_path 转义不完整");
    }
    Ok(decoded)
}

fn parse_config(contents: &str) -> Result<Option<PathBuf>> {
    let mut cipherkeep_path = None;
    for (line_number, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("配置文件第 {} 行格式错误", line_number + 1))?;
        if key.trim() != "cipherkeep_path" {
            continue;
        }
        let value = decode_quoted_path(value)?;
        if value.is_empty() || value.chars().any(char::is_control) {
            bail!("配置中的密码本路径无效");
        }
        cipherkeep_path = Some(PathBuf::from(value));
    }
    Ok(cipherkeep_path)
}

fn encode_config(cipherkeep_path: &Path) -> Result<String> {
    let path = cipherkeep_path
        .to_str()
        .ok_or_else(|| anyhow!("密码本路径不是有效的 UTF-8 文本"))?;
    if path.chars().any(char::is_control) {
        bail!("密码本路径不能包含控制字符");
    }
    let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("cipherkeep_path = \"{escaped}\"\n"))
}

fn load_config_from(config_file: &Path) -> Result<Option<PathBuf>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY);
    let file = match options.open(config_file) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("无法读取配置文件: {}", config_file.display()))
        }
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("配置路径不是文件: {}", config_file.display());
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        bail!("配置文件过大");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        bail!("配置文件过大");
    }
    let contents = String::from_utf8(bytes).context("配置文件不是有效的 UTF-8")?;
    parse_config(&contents)
}

fn save_config_to(config_file: &Path, cipherkeep_path: &Path) -> Result<()> {
    atomic_write(config_file, encode_config(cipherkeep_path)?.as_bytes())
}

pub fn load_config() -> Result<Option<PathBuf>> {
    load_config_from(&config_path()?)
}

pub fn save_config(cipherkeep_path: &Path) -> Result<()> {
    let config_file = config_path()?;
    if let Some(parent) = config_file.parent() {
        secure_app_directory(parent)?;
    }
    save_config_to(&config_file, cipherkeep_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let unique = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cipherkeep-test-{}-{unique}-{label}",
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
    fn atomic_write_replaces_file_and_sets_private_permissions() {
        let directory = TestDirectory::new("atomic");
        let file = directory.0.join("passwords.enc");

        atomic_write(&file, b"first").unwrap();
        atomic_write(&file, b"second").unwrap();

        assert_eq!(fs::read(&file).unwrap(), b"second");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn atomic_create_never_overwrites_an_existing_file() {
        let directory = TestDirectory::new("atomic-create");
        let file = directory.0.join("passwords.enc");

        atomic_create(&file, b"original").unwrap();
        let error = atomic_create(&file, b"replacement").unwrap_err();

        assert!(error.to_string().contains("已经存在"));
        assert_eq!(fs::read(&file).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn newly_created_parent_directories_are_private() {
        let directory = TestDirectory::new("private-dirs");
        let nested = directory.0.join("private").join("vault");
        let file = nested.join("passwords.enc");

        atomic_create(&file, b"ciphertext").unwrap();

        assert_eq!(
            fs::metadata(directory.0.join("private"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_parent_directory_accessible_by_other_users() {
        let directory = TestDirectory::new("insecure-parent");
        let insecure = directory.0.join("insecure");
        fs::create_dir(&insecure).unwrap();
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o755)).unwrap();
        let file = insecure.join("passwords.enc");

        let error = atomic_create(&file, b"ciphertext").unwrap_err();

        assert!(error.to_string().contains("chmod 700"));
        assert!(!file.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replacement_rejects_fifo_without_blocking() {
        let directory = TestDirectory::new("fifo");
        let file = directory.0.join("passwords.enc");
        atomic_create(&file, b"old").unwrap();
        fs::remove_file(&file).unwrap();
        let fifo_path = CString::new(file.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);

        let started = std::time::Instant::now();
        let error = atomic_replace_if(&file, b"new", 1024, |_| true).unwrap_err();

        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(format!("{error:#}").contains("普通文件"));
    }

    #[test]
    fn config_round_trip_handles_special_path_characters() {
        let directory = TestDirectory::new("config");
        let config_file = directory.0.join("config.toml");
        let cipherkeep_path = directory.0.join("my \"notes\"\\passwords.enc");

        save_config_to(&config_file, &cipherkeep_path).unwrap();
        let loaded = load_config_from(&config_file).unwrap().unwrap();

        assert_eq!(loaded, cipherkeep_path);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&config_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn missing_config_is_not_an_error() {
        let directory = TestDirectory::new("missing-config");
        assert_eq!(
            load_config_from(&directory.0.join("does-not-exist.toml")).unwrap(),
            None
        );
    }
}
