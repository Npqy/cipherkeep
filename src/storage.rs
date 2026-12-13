use anyhow::{anyhow, bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use std::{
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::{ffi::CString, os::unix::ffi::OsStrExt};

#[cfg(test)]
thread_local! {
    static DIRECTORY_SYNC_CALLS_BEFORE_FAILURE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

fn sync_directory(parent: &Path) -> Result<()> {
    #[cfg(test)]
    DIRECTORY_SYNC_CALLS_BEFORE_FAILURE.with(|remaining| {
        if let Some(calls) = remaining.get() {
            if calls == 0 {
                remaining.set(None);
                return Err(anyhow!("模拟目录同步失败"));
            }
            remaining.set(Some(calls - 1));
        }
        Ok(())
    })?;
    #[cfg(unix)]
    {
        File::open(parent)
            .with_context(|| format!("无法打开目录: {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("无法同步目录: {}", parent.display()))?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn fail_directory_sync_after(successful_calls: usize) {
    DIRECTORY_SYNC_CALLS_BEFORE_FAILURE.with(|remaining| {
        remaining.set(Some(successful_calls));
    });
}

fn temporary_path(path: &Path) -> Result<PathBuf> {
    let mut suffix = [0_u8; 8];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|_| anyhow!("操作系统安全随机数生成失败"))?;
    let suffix = suffix
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    Ok(path.with_file_name(format!(".{name}.{suffix}.tmp")))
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

struct DestinationLock {
    file: Option<File>,
}

impl Drop for DestinationLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(file) = &self.file {
            // SAFETY: the file descriptor remains owned by `file` until after this call.
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

fn lock_path(destination: &Path) -> Result<PathBuf> {
    let name = destination
        .file_name()
        .ok_or_else(|| anyhow!("密码本路径必须指向一个文件"))?;
    let mut lock_name = OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    Ok(destination.with_file_name(lock_name))
}

fn acquire_destination_lock(parent: &Path, destination: &Path) -> Result<DestinationLock> {
    let path = lock_path(destination)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(&path)
        .with_context(|| format!("无法打开保存锁文件: {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("无法读取保存锁文件信息: {}", path.display()))?;
    if !metadata.is_file() {
        bail!("保存锁路径必须是普通文件: {}", path.display());
    }
    #[cfg(unix)]
    {
        let effective_uid = unsafe { libc::geteuid() };
        if metadata.uid() != effective_uid {
            bail!("保存锁文件不属于当前用户: {}", path.display());
        }
        if metadata.mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| format!("无法收紧密码本锁文件权限: {}", path.display()))?;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // SAFETY: `file` owns a valid descriptor for the duration of the lock.
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if result == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if matches!(
                error.raw_os_error(),
                Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN
            ) {
                if Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                bail!("等待其他窗口完成保存超时，请稍后重试");
            }
            return Err(error)
                .with_context(|| format!("无法锁定密码本保存事务: {}", parent.display()));
        }
    }
    #[cfg(not(unix))]
    bail!("当前平台不支持安全的跨进程保存锁");
    #[cfg(unix)]
    Ok(DestinationLock { file: Some(file) })
}

fn destination_in(parent: &Path, path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("密码本路径必须指向一个文件"))?;
    Ok(parent.join(name))
}

fn create_private_directories(path: &Path) -> Result<()> {
    if path.is_dir() {
        verify_directory_without_symlinks(path)?;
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
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error).with_context(|| format!("无法创建目录: {}", path.display()))
        }
    }
    verify_directory_without_symlinks(path)
}

#[cfg(target_os = "linux")]
fn verify_directory_without_symlinks(path: &Path) -> Result<()> {
    open_no_symlinks(path, libc::O_RDONLY | libc::O_DIRECTORY)
        .with_context(|| format!("无法安全访问目录: {}", path.display()))?;
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn verify_directory_without_symlinks(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("目录路径不能包含符号链接: {}", current.display())
            }
            Ok(metadata) if !metadata.is_dir() => {
                bail!("路径组件不是目录: {}", current.display())
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("无法读取目录信息: {}", current.display()))
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_directory_without_symlinks(_path: &Path) -> Result<()> {
    bail!("当前平台无法强制私密目录权限，已拒绝敏感文件操作")
}

#[cfg(unix)]
fn secure_directory(path: &Path, allow_tighten: bool) -> Result<PathBuf> {
    let symlink_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("无法读取目录权限: {}", path.display()))?;
    if symlink_metadata.file_type().is_symlink() || !symlink_metadata.is_dir() {
        bail!("密码本父目录不能是符号链接: {}", path.display());
    }
    let directory = open_no_symlinks(path, libc::O_RDONLY | libc::O_DIRECTORY)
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

#[cfg(unix)]
pub fn validate_private_vault(path: &Path) -> Result<()> {
    open_private_vault_file(path, u64::MAX)?;
    Ok(())
}

#[cfg(unix)]
fn vault_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(target_os = "linux")]
fn open_no_symlinks(path: &Path, flags: libc::c_int) -> Result<File> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("路径包含无效的 NUL 字符"))?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.mode = 0;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: all pointers reference valid values for the duration of the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| "无法在不跟随符号链接的情况下打开密码本");
    }
    // SAFETY: openat2 returned a new owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_no_symlinks(path: &Path, flags: libc::c_int) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(flags | libc::O_NOFOLLOW);
    options
        .open(path)
        .with_context(|| format!("无法安全打开路径: {}", path.display()))
}

#[cfg(unix)]
pub fn open_private_vault_file(path: &Path, maximum_bytes: u64) -> Result<File> {
    let parent = vault_parent(path);
    let directory = open_no_symlinks(parent, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let directory_metadata = directory.metadata()?;
    let effective_uid = unsafe { libc::geteuid() };
    if directory_metadata.uid() != effective_uid || directory_metadata.mode() & 0o077 != 0 {
        bail!("密码本父目录必须属于当前用户且仅属主可访问（建议 0700）");
    }

    let file = open_no_symlinks(path, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("密码本路径必须是普通文件");
    }
    if metadata.uid() != effective_uid || metadata.mode() & 0o077 != 0 {
        bail!("密码本文件必须属于当前用户且仅属主可读写（0600）");
    }
    if metadata.len() > maximum_bytes {
        bail!("密码本文件过大");
    }
    Ok(file)
}

#[cfg(not(unix))]
pub fn open_private_vault_file(_path: &Path, _maximum_bytes: u64) -> Result<File> {
    bail!("当前平台无法强制私密文件权限")
}

#[cfg(not(unix))]
pub fn validate_private_vault(_path: &Path) -> Result<()> {
    bail!("当前平台无法强制私密文件权限")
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
    open_private_vault_file(path, maximum_bytes)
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
            let candidate = match temporary_path(path) {
                Ok(candidate) => candidate,
                Err(error) => return Some(Err(error)),
            };
            match create_private_file(&candidate) {
                Ok(file) => Some(Ok((candidate, file))),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(error) => Some(Err(error.into())),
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

#[cfg(target_os = "linux")]
enum RollbackOutcome {
    RolledBack { warning: Option<String> },
    ExternalChange(anyhow::Error),
    Failed(anyhow::Error),
}

#[cfg(target_os = "linux")]
fn rollback_exchange_if_ours(
    temporary: &PreparedTemporary,
    destination: &Path,
    parent: &Path,
) -> RollbackOutcome {
    if let Err(error) = verify_path_matches_file(destination, &temporary.file) {
        return RollbackOutcome::ExternalChange(error);
    }
    match rename_exchange(&temporary.path, destination) {
        Ok(()) => RollbackOutcome::RolledBack {
            warning: sync_directory(parent).err().map(|error| {
                format!("回滚已发生，但回滚后的目录同步失败，持久化状态不确定：{error:#}")
            }),
        },
        Err(error) => RollbackOutcome::Failed(error.into()),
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
#[derive(Debug)]
pub struct CreateOutcome {
    pub warning: Option<String>,
}

#[derive(Debug)]
pub struct ReplaceOutcome {
    pub replaced: bool,
    pub warning: Option<String>,
}

pub fn atomic_create(path: &Path, bytes: &[u8]) -> Result<CreateOutcome> {
    let parent = parent_directory(path)?;
    let destination = destination_in(&parent, path)?;
    let _lock = acquire_destination_lock(&parent, &destination)?;
    let temporary = write_private_temporary(&destination, bytes)?;
    verify_path_matches_file(&temporary.path, &temporary.file)?;
    publish_new_file(&temporary.path, &destination)?;
    match sync_directory(&parent) {
        Ok(()) => Ok(CreateOutcome { warning: None }),
        Err(error) => Ok(CreateOutcome {
            warning: Some(format!(
                "密码本文件已创建，但目录同步失败，持久化状态不确定：{error:#}"
            )),
        }),
    }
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
) -> Result<ReplaceOutcome>
where
    F: FnOnce(&[u8]) -> bool,
{
    let parent = parent_directory(path)?;
    let destination = destination_in(&parent, path)?;
    let _lock = acquire_destination_lock(&parent, &destination)?;
    let mut temporary = write_private_temporary(&destination, bytes)?;
    verify_path_matches_file(&temporary.path, &temporary.file)?;

    #[cfg(target_os = "linux")]
    match rename_exchange(&temporary.path, &destination) {
        Ok(()) => {
            if let Err(error) = verify_path_matches_file(&destination, &temporary.file) {
                let recovery_path = temporary.keep();
                return Err(anyhow!(
                    "新密码本文件未正确发布（{error}）；检测到目标可能被外部修改，未覆盖外部文件。旧版本保留在 {}",
                    recovery_path.display()
                ));
            }

            let old_reader = match open_regular_limited(&temporary.path, maximum_old_bytes) {
                Ok(file) => file,
                Err(error) => match rollback_exchange_if_ours(&temporary, &destination, &parent) {
                    RollbackOutcome::RolledBack { warning } => {
                        return Err(error).context(match warning {
                            Some(warning) => {
                                format!("无法打开替换前的密码本版本；{warning}")
                            }
                            None => "无法打开替换前的密码本版本".to_owned(),
                        });
                    }
                    RollbackOutcome::ExternalChange(change) => {
                        let recovery_path = temporary.keep();
                        return Err(anyhow!(
                                "无法打开交换后的旧密码本（{error}），且目标被外部修改（{change}）；旧版本保留在 {}",
                                recovery_path.display()
                            ));
                    }
                    RollbackOutcome::Failed(rollback) => {
                        let recovery_path = temporary.keep();
                        return Ok(ReplaceOutcome {
                                replaced: true,
                                warning: Some(format!(
                                    "无法打开交换后的旧密码本（{error}），且回滚失败（{rollback}）；旧文件保留在 {}",
                                    recovery_path.display()
                                )),
                            });
                    }
                },
            };
            if let Err(error) = verify_path_matches_file(&temporary.path, &old_reader) {
                match rollback_exchange_if_ours(&temporary, &destination, &parent) {
                    RollbackOutcome::RolledBack { warning } => {
                        return Err(error).context(match warning {
                            Some(warning) => {
                                format!("旧密码本在交换后发生了变化；{warning}")
                            }
                            None => "旧密码本在交换后发生了变化".to_owned(),
                        });
                    }
                    RollbackOutcome::ExternalChange(change) => {
                        let recovery_path = temporary.keep();
                        return Err(anyhow!(
                            "交换后的旧密码本路径被替换（{error}），且目标被外部修改（{change}）；备份保留在 {}",
                            recovery_path.display()
                        ));
                    }
                    RollbackOutcome::Failed(rollback) => {
                        let recovery_path = temporary.keep();
                        return Ok(ReplaceOutcome {
                            replaced: true,
                            warning: Some(format!(
                                "交换后的旧密码本路径被替换（{error}），且回滚失败（{rollback}）；备份保留在 {}",
                                recovery_path.display()
                            )),
                        });
                    }
                }
            }
            let old_ciphertext = match read_open_regular(old_reader, maximum_old_bytes) {
                Ok(old) => old,
                Err(error) => match rollback_exchange_if_ours(&temporary, &destination, &parent) {
                    RollbackOutcome::RolledBack { warning } => {
                        return Err(error).context(match warning {
                            Some(warning) => {
                                format!("无法核对替换前的密码本版本；{warning}")
                            }
                            None => "无法核对替换前的密码本版本".to_owned(),
                        });
                    }
                    RollbackOutcome::ExternalChange(change) => {
                        let recovery_path = temporary.keep();
                        return Err(anyhow!(
                                "无法核对旧密码本（{error}），且目标被外部修改（{change}）；旧版本保留在 {}",
                                recovery_path.display()
                            ));
                    }
                    RollbackOutcome::Failed(rollback) => {
                        let recovery_path = temporary.keep();
                        return Ok(ReplaceOutcome {
                                replaced: true,
                                warning: Some(format!(
                                    "无法核对旧密码本（{error}），且回滚失败（{rollback}）；旧文件保留在 {}",
                                    recovery_path.display()
                                )),
                            });
                    }
                },
            };
            if matches_expected(&old_ciphertext) {
                if let Err(error) = sync_directory(&parent) {
                    match rollback_exchange_if_ours(&temporary, &destination, &parent) {
                        RollbackOutcome::RolledBack { warning } => {
                            return Err(match warning {
                                Some(warning) => {
                                    anyhow!("无法持久化密码本替换（{error:#}），已回滚；{warning}")
                                }
                                None => error.context("无法持久化密码本替换，已回滚"),
                            });
                        }
                        RollbackOutcome::ExternalChange(change) => {
                            let recovery_path = temporary.keep();
                            return Err(anyhow!(
                                "无法持久化密码本替换（{error}），且目标被外部修改（{change}）；旧版本保留在 {}",
                                recovery_path.display()
                            ));
                        }
                        RollbackOutcome::Failed(rollback) => {
                            let recovery_path = temporary.keep();
                            return Ok(ReplaceOutcome {
                                replaced: true,
                                warning: Some(format!(
                                    "新版本已写入，但目录同步失败（{error}），自动回滚也失败（{rollback}）；旧版本保留在 {}",
                                    recovery_path.display()
                                )),
                            });
                        }
                    }
                }
                if let Err(error) = verify_path_matches_file(&destination, &temporary.file) {
                    let recovery_path = temporary.keep();
                    return Err(anyhow!(
                        "密码本在保存过程中被外部修改（{error}）；旧版本保留在 {}",
                        recovery_path.display()
                    ));
                }
                if let Err(error) = fs::remove_file(&temporary.path) {
                    let recovery_path = temporary.keep();
                    return Ok(ReplaceOutcome {
                        replaced: true,
                        warning: Some(format!(
                            "新版本已持久化，但无法删除旧临时版本（{error}）；旧版本保留在 {}",
                            recovery_path.display()
                        )),
                    });
                }
                return match sync_directory(&parent) {
                    Ok(()) => Ok(ReplaceOutcome {
                        replaced: true,
                        warning: None,
                    }),
                    Err(error) => Ok(ReplaceOutcome {
                        replaced: true,
                        warning: Some(format!(
                            "新版本已写入，但目录最终同步失败，持久化状态不确定：{error:#}"
                        )),
                    }),
                };
            }
            match rollback_exchange_if_ours(&temporary, &destination, &parent) {
                RollbackOutcome::RolledBack { warning } => {
                    return Ok(ReplaceOutcome {
                        replaced: false,
                        warning,
                    });
                }
                RollbackOutcome::ExternalChange(change) => {
                    let recovery_path = temporary.keep();
                    return Err(anyhow!(
                        "检测到外部修改（{change}），且目标已被再次替换；旧版本保留在 {}",
                        recovery_path.display()
                    ));
                }
                RollbackOutcome::Failed(rollback) => {
                    let recovery_path = temporary.keep();
                    return Ok(ReplaceOutcome {
                        replaced: true,
                        warning: Some(format!(
                            "检测到外部修改，但无法回滚原子替换（{rollback}）；外部版本保留在 {}",
                            recovery_path.display()
                        )),
                    });
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier,
    };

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

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_symlinks_above_a_missing_parent_directory() {
        let directory = TestDirectory::new("symlinked-ancestor");
        let real_directory = directory.0.join("real");
        let alias = directory.0.join("alias");
        fs::create_dir(&real_directory).unwrap();
        fs::set_permissions(&real_directory, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real_directory, &alias).unwrap();

        let nested = real_directory.join("new-parent");
        let file = alias.join("new-parent").join("passwords.enc");
        let error = atomic_create(&file, b"ciphertext").unwrap_err();

        assert!(format!("{error:#}").contains("符号链接"));
        assert!(!nested.exists());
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

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_replacements_are_serialized() {
        let directory = TestDirectory::new("concurrent-replace");
        let path = directory.0.join("passwords.enc");
        atomic_create(&path, b"old").unwrap();

        let barrier = Arc::new(Barrier::new(3));
        let handles = [b"new-a".as_slice(), b"new-b".as_slice()]
            .into_iter()
            .map(|replacement| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    atomic_replace_if(&path, replacement, 1024, |old| old == b"old")
                        .unwrap()
                        .replaced
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();

        let results = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|replaced| **replaced).count(), 1);

        let final_contents = fs::read(&path).unwrap();
        assert!(final_contents == b"new-a" || final_contents == b"new-b");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rollback_directory_sync_failure_is_reported() {
        let directory = TestDirectory::new("rollback-sync-warning");
        let path = directory.0.join("passwords.enc");
        atomic_create(&path, b"old").unwrap();

        fail_directory_sync_after(0);
        let outcome = atomic_replace_if(&path, b"new", 1024, |_| false).unwrap();

        assert!(!outcome.replaced);
        assert!(outcome
            .warning
            .as_deref()
            .is_some_and(|warning| warning.contains("回滚后的目录同步失败")));
        assert_eq!(fs::read(&path).unwrap(), b"old");
    }
}
