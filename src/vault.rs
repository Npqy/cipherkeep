use crate::{
    crypto::{self, SessionKey},
    storage,
};
use anyhow::{anyhow, bail, Context, Result};
use blake2::{Blake2s256, Digest};
use std::{
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

#[cfg(all(test, unix))]
use std::os::unix::fs::PermissionsExt;

pub const MAX_PASSWORD_BOOK_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_BOOK_DIRECTORY_NAME: &str = ".password";
pub const DEFAULT_BOOK_FILE_NAME: &str = ".cipherkeep.pmb";
pub const DEFAULT_ROLLBACK_RECORD_FILE_NAME: &str = ".cipherkeep.version";

const ROLLBACK_RECORD_MAGIC_V1: &[u8; 4] = b"CKV1";
const ROLLBACK_RECORD_MAGIC_V2: &[u8; 4] = b"CKV2";
const MAX_ROLLBACK_RECORD_BYTES: u64 = 128;
const ROLLBACK_RECORD_V1_BODY_LEN: usize = ROLLBACK_RECORD_MAGIC_V1.len() + 8 + 8 + 32;
const ROLLBACK_RECORD_V1_LEN: usize = ROLLBACK_RECORD_V1_BODY_LEN + 32;
const ROLLBACK_RECORD_V2_BODY_LEN: usize = ROLLBACK_RECORD_MAGIC_V2.len() + 8 + 1 + 8 + 32;
const ROLLBACK_RECORD_V2_LEN: usize = ROLLBACK_RECORD_V2_BODY_LEN + 32;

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
    format_version: u8,
}

impl FileVersion {
    fn from_bytes(bytes: &[u8]) -> Self {
        let digest = Blake2s256::digest(bytes);
        Self {
            length: bytes.len() as u64,
            digest: digest.into(),
            format_version: crypto::file_format_version(bytes).unwrap_or(0),
        }
    }

    fn same_content(&self, other: &Self) -> bool {
        self.length == other.length && self.digest == other.digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackStatus {
    FirstUse,
    Current { generation: u64 },
    Mismatch { generation: u64 },
    Downgrade { format_floor: u8 },
    Unverifiable(String),
}

impl RollbackStatus {
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::FirstUse | Self::Current { .. } => None,
            Self::Mismatch { generation } => Some(format!(
                "检测到密码本版本与上次记录不一致（记录代数 {generation}）。这可能来自主动恢复备份，也可能是旧版密文回滚。保存前请确认当前版本是否正确。"
            )),
            Self::Downgrade { format_floor } => Some(format!(
                "密码本格式低于本机记录的最低版本 {format_floor}，疑似格式降级。保存前请确认当前文件来源。"
            )),
            Self::Unverifiable(reason) => Some(format!(
                "无法验证密码本本地版本记录：{reason}。继续操作前请先确认当前密码本来源。"
            )),
        }
    }
}

struct RollbackRecord {
    generation: u64,
    format_floor: u8,
    version: FileVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRecordUpdate {
    pub generation: u64,
    pub warning: Option<String>,
}

pub fn default_book_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow!("无法确定用户主目录"))?;
    validate_book_path(
        home.join(DEFAULT_BOOK_DIRECTORY_NAME)
            .join(DEFAULT_BOOK_FILE_NAME),
    )
}

fn validate_book_path(path: PathBuf) -> Result<PathBuf> {
    let text = path
        .to_str()
        .ok_or_else(|| anyhow!("密码本路径必须是有效的 UTF-8 文本"))?;
    if text.chars().any(char::is_control) {
        bail!("密码本路径不能包含控制字符");
    }
    Ok(path)
}

pub fn path_kind(path: &Path) -> Result<PathKind> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("密码本路径不能是符号链接")
        }
        Ok(metadata) if metadata.is_file() => Ok(PathKind::File),
        Ok(metadata) if metadata.is_dir() => Ok(PathKind::Directory),
        Ok(_) => bail!("密码本路径不是普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(PathKind::Missing),
        Err(error) => Err(error).with_context(|| format!("无法访问文件: {}", path.display())),
    }
}

fn read_snapshot(path: &Path) -> Result<(Vec<u8>, FileVersion)> {
    let file = storage::open_private_vault_file(path, MAX_PASSWORD_BOOK_BYTES)?;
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

fn rollback_record_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("密码本路径必须包含父目录"))?;
    Ok(parent.join(DEFAULT_ROLLBACK_RECORD_FILE_NAME))
}

fn read_optional_private_file(path: &Path, maximum_bytes: u64) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("版本记录不能是符号链接: {}", path.display())
        }
        Ok(metadata) if !metadata.is_file() => {
            bail!("版本记录必须是普通文件: {}", path.display())
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("无法读取版本记录: {}", path.display()))
        }
    }

    let file = storage::open_private_vault_file(path, maximum_bytes)?;
    let metadata = file.metadata()?;
    if metadata.len() > maximum_bytes {
        bail!("版本记录文件过大");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum_bytes {
        bail!("版本记录文件过大");
    }
    Ok(Some(bytes))
}

fn encode_rollback_record(record: &RollbackRecord) -> Vec<u8> {
    let mut body = Vec::with_capacity(ROLLBACK_RECORD_V2_LEN);
    body.extend_from_slice(ROLLBACK_RECORD_MAGIC_V2);
    body.extend_from_slice(&record.generation.to_le_bytes());
    body.push(record.format_floor);
    body.extend_from_slice(&record.version.length.to_le_bytes());
    body.extend_from_slice(&record.version.digest);
    let checksum = Blake2s256::digest(&body);
    body.extend_from_slice(&checksum);
    body
}

fn decode_rollback_record(bytes: &[u8]) -> Result<RollbackRecord> {
    let (body_len, legacy) = if bytes.len() == ROLLBACK_RECORD_V1_LEN
        && bytes.get(..ROLLBACK_RECORD_MAGIC_V1.len()) == Some(ROLLBACK_RECORD_MAGIC_V1)
    {
        (ROLLBACK_RECORD_V1_BODY_LEN, true)
    } else if bytes.len() == ROLLBACK_RECORD_V2_LEN
        && bytes.get(..ROLLBACK_RECORD_MAGIC_V2.len()) == Some(ROLLBACK_RECORD_MAGIC_V2)
    {
        (ROLLBACK_RECORD_V2_BODY_LEN, false)
    } else {
        bail!("版本记录格式无效");
    };
    let body = &bytes[..body_len];
    let checksum = &bytes[body_len..];
    if Blake2s256::digest(body).as_slice() != checksum {
        bail!("版本记录校验失败");
    }

    let mut offset = ROLLBACK_RECORD_MAGIC_V2.len();
    let generation = read_u64(bytes, &mut offset)?;
    let format_floor = if legacy {
        1
    } else {
        let value = *bytes
            .get(offset)
            .ok_or_else(|| anyhow!("版本记录格式下限不完整"))?;
        offset += 1;
        value
    };
    let length = read_u64(bytes, &mut offset)?;
    let digest: [u8; 32] = bytes
        .get(offset..offset + 32)
        .ok_or_else(|| anyhow!("版本记录摘要不完整"))?
        .try_into()
        .expect("the checked slice has the required length");
    Ok(RollbackRecord {
        generation,
        format_floor,
        version: FileVersion {
            length,
            digest,
            format_version: format_floor,
        },
    })
}

fn read_u64(bytes: &[u8], offset: &mut usize) -> Result<u64> {
    let value = bytes
        .get(*offset..*offset + 8)
        .ok_or_else(|| anyhow!("版本记录整数不完整"))?;
    *offset += 8;
    Ok(u64::from_le_bytes(
        value.try_into().expect("the checked slice has eight bytes"),
    ))
}

pub fn record_current_version(path: &Path, version: &FileVersion) -> Result<VersionRecordUpdate> {
    write_current_version(path, version, false, false)
}

pub fn acknowledge_current_version(
    path: &Path,
    version: &FileVersion,
) -> Result<VersionRecordUpdate> {
    write_current_version(path, version, true, true)
}

fn write_current_version(
    path: &Path,
    version: &FileVersion,
    recover_corrupt_record: bool,
    accept_current_format: bool,
) -> Result<VersionRecordUpdate> {
    let record_path = rollback_record_path(path)?;
    let existing = read_optional_private_file(&record_path, MAX_ROLLBACK_RECORD_BYTES)?;
    let (generation, previous_format_floor) = match existing.as_deref() {
        Some(bytes) => match decode_rollback_record(bytes) {
            Ok(record) => (
                record
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("版本记录代数溢出"))?,
                record.format_floor,
            ),
            Err(error) if recover_corrupt_record => {
                let _ = error;
                (1, version.format_version)
            }
            Err(error) => return Err(error),
        },
        None => (1, version.format_version),
    };
    let record = RollbackRecord {
        generation,
        format_floor: if accept_current_format {
            version.format_version
        } else {
            previous_format_floor.max(version.format_version)
        },
        version: version.clone(),
    };
    let encoded = encode_rollback_record(&record);
    let warning = match existing {
        Some(expected) => {
            let outcome = storage::atomic_replace_if(
                &record_path,
                &encoded,
                MAX_ROLLBACK_RECORD_BYTES,
                |current| current == expected,
            )?;
            if !outcome.replaced {
                bail!("版本记录在保存期间被其他程序修改");
            }
            outcome.warning
        }
        None => storage::atomic_create(&record_path, &encoded)?.warning,
    };
    Ok(VersionRecordUpdate {
        generation,
        warning,
    })
}

pub fn rollback_status(path: &Path, current: &FileVersion) -> RollbackStatus {
    let result = (|| -> Result<RollbackStatus> {
        let record_path = rollback_record_path(path)?;
        let Some(bytes) = read_optional_private_file(&record_path, MAX_ROLLBACK_RECORD_BYTES)?
        else {
            let update = record_current_version(path, current)?;
            return Ok(match update.warning {
                Some(warning) => RollbackStatus::Unverifiable(format!(
                    "首次版本记录已创建，但持久化状态不确定：{warning}"
                )),
                None => RollbackStatus::FirstUse,
            });
        };
        let record = decode_rollback_record(&bytes)?;
        if record.format_floor > current.format_version {
            Ok(RollbackStatus::Downgrade {
                format_floor: record.format_floor,
            })
        } else if record.version.same_content(current) {
            Ok(RollbackStatus::Current {
                generation: record.generation,
            })
        } else {
            Ok(RollbackStatus::Mismatch {
                generation: record.generation,
            })
        }
    })();
    result.unwrap_or_else(|error| RollbackStatus::Unverifiable(format!("{error:#}")))
}

#[cfg(test)]
pub fn open_password_book(
    path: &Path,
    password: &[u8],
) -> Result<(zeroize::Zeroizing<String>, SessionKey, FileVersion)> {
    open_password_book_cancellable(path, password, || false)
}

pub fn open_password_book_cancellable(
    path: &Path,
    password: &[u8],
    is_cancelled: impl Fn() -> bool,
) -> Result<(zeroize::Zeroizing<String>, SessionKey, FileVersion)> {
    bail_if_cancelled(&is_cancelled)?;
    storage::validate_private_vault(path)?;
    bail_if_cancelled(&is_cancelled)?;
    let (ciphertext, version) = read_snapshot(path)?;
    bail_if_cancelled(&is_cancelled)?;
    let (plaintext, session) = crypto::decrypt_with_session(&ciphertext, password)?;
    bail_if_cancelled(&is_cancelled)?;
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| anyhow!("密码本内容不是有效的 UTF-8 文本"))?
        .to_owned();
    bail_if_cancelled(&is_cancelled)?;
    Ok((zeroize::Zeroizing::new(text), session, version))
}

#[cfg(test)]
pub fn create_password_book(path: &Path, password: &[u8]) -> Result<(SessionKey, FileVersion)> {
    create_password_book_cancellable(path, password, || false)
        .map(|(session, version, _warning)| (session, version))
}

pub fn create_password_book_cancellable(
    path: &Path,
    password: &[u8],
    is_cancelled: impl Fn() -> bool,
) -> Result<(SessionKey, FileVersion, Option<String>)> {
    bail_if_cancelled(&is_cancelled)?;
    let (ciphertext, session) = crypto::encrypt_new(b"", password)?;
    bail_if_cancelled(&is_cancelled)?;
    let outcome = storage::atomic_create(path, &ciphertext)?;
    Ok((
        session,
        FileVersion::from_bytes(&ciphertext),
        outcome.warning,
    ))
}

#[cfg(test)]
pub fn save_password_book(
    path: &Path,
    session: &SessionKey,
    content: &str,
    expected_version: &FileVersion,
) -> Result<FileVersion> {
    save_password_book_cancellable(path, session, content, expected_version, || false)
        .map(|(version, _warning)| version)
}

pub fn save_password_book_cancellable(
    path: &Path,
    session: &SessionKey,
    content: &str,
    expected_version: &FileVersion,
    is_cancelled: impl Fn() -> bool,
) -> Result<(FileVersion, Option<String>)> {
    bail_if_cancelled(&is_cancelled)?;
    storage::validate_private_vault(path)?;
    validate_content_length(content.len())?;
    bail_if_cancelled(&is_cancelled)?;
    let ciphertext = session.encrypt(content.as_bytes())?;
    bail_if_cancelled(&is_cancelled)?;
    let outcome = storage::atomic_replace_if(
        path,
        &ciphertext,
        MAX_PASSWORD_BOOK_BYTES,
        |old_ciphertext| FileVersion::from_bytes(old_ciphertext) == *expected_version,
    )?;
    if !outcome.replaced {
        bail!("密码本已被其他程序或窗口修改。为避免覆盖，请重新解锁后再保存");
    }
    Ok((FileVersion::from_bytes(&ciphertext), outcome.warning))
}

fn bail_if_cancelled(is_cancelled: &impl Fn() -> bool) -> Result<()> {
    if is_cancelled() {
        bail!("操作已取消");
    }
    Ok(())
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
    fn cancelled_create_does_not_publish_a_password_book() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");

        let error =
            match create_password_book_cancellable(&path, b"graphical-password-2026", || true) {
                Ok(_) => panic!("cancelled create unexpectedly succeeded"),
                Err(error) => error,
            };

        assert!(error.to_string().contains("取消"));
        assert!(!path.exists());
    }

    #[test]
    fn cancelled_open_drops_the_sensitive_result() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let (session, version) = create_password_book(&path, b"graphical-password-2026").unwrap();
        save_password_book(&path, &session, "secret content", &version).unwrap();

        let error = match open_password_book_cancellable(&path, b"graphical-password-2026", || true)
        {
            Ok(_) => panic!("cancelled open unexpectedly succeeded"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("取消"));
    }

    #[test]
    fn cancelled_save_leaves_the_previous_revision_in_place() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let (session, version) = create_password_book(&path, b"graphical-password-2026").unwrap();
        let before = fs::read(&path).unwrap();

        let error = save_password_book_cancellable(
            &path,
            &session,
            "must not be written",
            &version,
            || true,
        )
        .unwrap_err();

        assert!(error.to_string().contains("取消"));
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn detects_a_previously_recorded_rollback() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let password = b"graphical-password-2026";
        let (session, first_version) = create_password_book(&path, password).unwrap();
        let first_ciphertext = fs::read(&path).unwrap();

        assert_eq!(
            rollback_status(&path, &first_version),
            RollbackStatus::FirstUse
        );
        assert_eq!(
            rollback_status(&path, &first_version),
            RollbackStatus::Current { generation: 1 }
        );

        let second_version =
            save_password_book(&path, &session, "new revision", &first_version).unwrap();
        assert_eq!(
            record_current_version(&path, &second_version)
                .unwrap()
                .generation,
            2
        );
        fs::write(&path, first_ciphertext).unwrap();
        let (_, restored_version) = read_snapshot(&path).unwrap();

        assert_eq!(
            rollback_status(&path, &restored_version),
            RollbackStatus::Mismatch { generation: 2 }
        );
    }

    #[test]
    fn corrupt_version_record_requires_explicit_recovery() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let (_, version) = create_password_book(&path, b"graphical-password-2026").unwrap();
        record_current_version(&path, &version).unwrap();
        fs::write(rollback_record_path(&path).unwrap(), b"corrupt").unwrap();

        assert!(matches!(
            rollback_status(&path, &version),
            RollbackStatus::Unverifiable(_)
        ));
        acknowledge_current_version(&path, &version).unwrap();
        assert_eq!(
            rollback_status(&path, &version),
            RollbackStatus::Current { generation: 1 }
        );
    }

    #[test]
    fn version_record_create_and_replace_return_post_commit_warnings() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let (_, version) = create_password_book(&path, b"graphical-password-2026").unwrap();
        let initial = record_current_version(&path, &version).unwrap();
        assert_eq!(initial.generation, 1);
        assert_eq!(initial.warning, None);

        storage::fail_directory_sync_after(1);
        let replaced = record_current_version(&path, &version).unwrap();
        assert_eq!(replaced.generation, 2);
        assert!(replaced.warning.is_some());

        fs::remove_file(rollback_record_path(&path).unwrap()).unwrap();
        storage::fail_directory_sync_after(0);
        let created = record_current_version(&path, &version).unwrap();
        assert_eq!(created.generation, 1);
        assert!(created.warning.is_some());
    }

    #[test]
    fn accepts_authentic_v1_backup_after_explicit_confirmation() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        let password = b"graphical-password-2026";
        let (_, v2_version) = create_password_book(&path, password).unwrap();
        assert_eq!(v2_version.format_version, 2);
        record_current_version(&path, &v2_version).unwrap();

        let v1_ciphertext =
            crypto::encrypt_legacy_for_test(b"legacy recovery content", password).unwrap();
        fs::write(&path, v1_ciphertext).unwrap();

        let (content, session, v1_version) = open_password_book(&path, password).unwrap();
        assert_eq!(content.as_str(), "legacy recovery content");
        assert_eq!(v1_version.format_version, 1);
        assert_eq!(
            rollback_status(&path, &v1_version),
            RollbackStatus::Downgrade { format_floor: 2 }
        );

        acknowledge_current_version(&path, &v1_version).unwrap();
        assert_eq!(
            rollback_status(&path, &v1_version),
            RollbackStatus::Current { generation: 2 }
        );

        let upgraded = save_password_book(&path, &session, "upgraded", &v1_version).unwrap();
        assert_eq!(upgraded.format_version, 2);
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

    #[cfg(unix)]
    #[test]
    fn rejects_non_utf8_book_paths() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(OsString::from_vec(
            b"/tmp/cipherkeep-invalid-\xff.pmb".to_vec(),
        ));
        assert!(validate_book_path(path).is_err());
    }

    #[test]
    fn default_book_is_in_the_private_home_directory() {
        let default_path = default_book_path().unwrap();
        let home = dirs::home_dir().unwrap();
        let expected_parent = home.join(DEFAULT_BOOK_DIRECTORY_NAME);

        assert_eq!(default_path.parent(), Some(expected_parent.as_path()));
        assert_eq!(
            default_path.file_name().and_then(|name| name.to_str()),
            Some(DEFAULT_BOOK_FILE_NAME)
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

    #[cfg(unix)]
    #[test]
    fn opening_rejects_vault_file_readable_by_group_or_others() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        fs::write(&path, b"encrypted").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        let error = match open_password_book(&path, b"password") {
            Err(error) => error,
            Ok(_) => panic!("unsafe file permissions were accepted"),
        };

        assert!(format!("{error:#}").contains("0600"));
    }

    #[cfg(unix)]
    #[test]
    fn opening_rejects_vault_in_unsafe_parent_directory() {
        let directory = TestDirectory::new();
        let unsafe_parent = directory.0.join("shared");
        fs::create_dir(&unsafe_parent).unwrap();
        fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o755)).unwrap();
        let path = unsafe_parent.join("passwords.pmb");
        fs::write(&path, b"encrypted").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let error = match open_password_book(&path, b"password") {
            Err(error) => error,
            Ok(_) => panic!("unsafe parent directory was accepted"),
        };

        assert!(format!("{error:#}").contains("0700"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn opening_rejects_symlinked_parent_directory() {
        let directory = TestDirectory::new();
        let path = directory.0.join("passwords.pmb");
        fs::write(&path, b"encrypted").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = directory.0.join("alias");
        std::os::unix::fs::symlink(&directory.0, &alias).unwrap();

        let aliased_path = alias.join("passwords.pmb");
        let error = match open_password_book(&aliased_path, b"password") {
            Err(error) => error,
            Ok(_) => panic!("symlinked parent directory was accepted"),
        };

        assert!(format!("{error:#}").contains("符号链接"));
    }
}
