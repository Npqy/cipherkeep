use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"PMB1";
const VERSION: u8 = 2;
const LEGACY_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

const ARGON2_M_COST: u32 = 65_536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;

const FIXED_HEADER_LEN: usize = MAGIC.len() + 1 + 3 * size_of::<u32>();
const METADATA_LEN: usize = FIXED_HEADER_LEN + SALT_LEN + NONCE_LEN;
const MIN_CIPHERTEXT_LEN: usize = METADATA_LEN + TAG_LEN;
const AUTH_FAILURE: &str = "密码错误或文件损坏";
pub const CIPHERTEXT_OVERHEAD: usize = METADATA_LEN + TAG_LEN;

type DerivedKey = Zeroizing<[u8; KEY_LEN]>;

pub fn file_format_version(data: &[u8]) -> Option<u8> {
    if data.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
        return None;
    }
    data.get(MAGIC.len()).copied()
}

/// A fixed, authenticated Argon2id session key.
///
/// The key is boxed so its address remains stable for `mlock`, and is zeroized
/// and unlocked automatically when dropped.
pub struct SessionKey {
    key: Box<DerivedKey>,
    salt: [u8; SALT_LEN],
    key_memory_locked: bool,
    argon_memory_locked: bool,
}

impl SessionKey {
    fn new(key: DerivedKey, salt: [u8; SALT_LEN], argon_memory_locked: bool) -> Self {
        let key = Box::new(key);
        let mut session = Self {
            key,
            salt,
            key_memory_locked: false,
            argon_memory_locked,
        };
        session.lock_memory();
        session
    }

    fn lock_memory(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: the boxed key has a stable address and a fixed, valid length.
            let result = unsafe {
                libc::mlock(self.key.as_slice().as_ptr().cast::<libc::c_void>(), KEY_LEN)
            };
            self.key_memory_locked = result == 0;
        }
    }

    pub fn memory_locked(&self) -> bool {
        self.key_memory_locked && self.argon_memory_locked
    }

    /// Encrypts a new revision with a fresh nonce and the existing session key.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0_u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let metadata = build_metadata(VERSION, &self.salt, &nonce);
        let cipher = XChaCha20Poly1305::new_from_slice(self.key.as_slice())
            .map_err(|_| anyhow!("无法初始化加密器"))?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &metadata,
                },
            )
            .map_err(|_| anyhow!("加密失败"))?;

        let mut output = metadata;
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.key.zeroize();
        #[cfg(unix)]
        if self.key_memory_locked {
            // SAFETY: the key allocation is still valid and was locked above.
            unsafe {
                libc::munlock(self.key.as_slice().as_ptr().cast::<libc::c_void>(), KEY_LEN);
            }
        }
    }
}

fn fill_random(output: &mut [u8]) -> Result<()> {
    OsRng
        .try_fill_bytes(output)
        .map_err(|_| anyhow!("操作系统安全随机数生成失败"))
}

fn derive_key(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<(DerivedKey, bool)> {
    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(KEY_LEN))
        .map_err(|_| anyhow!(AUTH_FAILURE))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    let mut memory = Zeroizing::new(vec![Block::default(); argon2.params().block_count()]);
    // SAFETY: the vector allocation remains live and stable for the call.
    #[cfg(unix)]
    let memory_locked = unsafe {
        libc::mlock(
            memory.as_ptr().cast::<libc::c_void>(),
            memory.len().saturating_mul(size_of::<Block>()),
        ) == 0
    };
    let result = argon2
        .hash_password_into_with_memory(password, salt, &mut *key, memory.as_mut_slice())
        .map_err(|_| anyhow!(AUTH_FAILURE));
    memory.zeroize();
    #[cfg(unix)]
    if memory_locked {
        // SAFETY: the same live allocation is unlocked once after zeroization.
        unsafe {
            libc::munlock(
                memory.as_ptr().cast::<libc::c_void>(),
                memory.len().saturating_mul(size_of::<Block>()),
            );
        }
    }
    result?;
    #[cfg(not(unix))]
    let memory_locked = false;
    Ok((key, memory_locked))
}

fn build_metadata(version: u8, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut metadata = Vec::with_capacity(METADATA_LEN);
    metadata.extend_from_slice(MAGIC);
    metadata.push(version);
    metadata.extend_from_slice(&ARGON2_M_COST.to_le_bytes());
    metadata.extend_from_slice(&ARGON2_T_COST.to_le_bytes());
    metadata.extend_from_slice(&ARGON2_P_COST.to_le_bytes());
    metadata.extend_from_slice(salt);
    metadata.extend_from_slice(nonce);
    metadata
}

/// Derives a session key once and encrypts the initial password book revision.
pub fn encrypt_new(plaintext: &[u8], password: &[u8]) -> Result<(Vec<u8>, SessionKey)> {
    let mut salt = [0_u8; SALT_LEN];
    fill_random(&mut salt)?;
    let (key, memory_locked) = derive_key(password, &salt)?;
    let session = SessionKey::new(key, salt, memory_locked);
    let encrypted = session.encrypt(plaintext)?;
    Ok((encrypted, session))
}

#[cfg(test)]
pub(crate) fn encrypt_legacy_for_test(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    let (key, _memory_locked) = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(|_| anyhow!("legacy encryption failed"))?;
    let mut output = build_metadata(LEGACY_VERSION, &salt, &nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// One-shot encryption helper.
#[cfg(test)]
pub fn encrypt(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    encrypt_new(plaintext, password).map(|(encrypted, _session)| encrypted)
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    let bytes = data
        .get(offset..offset + size_of::<u32>())
        .ok_or_else(|| anyhow!(AUTH_FAILURE))?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("u32 slice has the expected length"),
    ))
}

fn validate_params(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<()> {
    if m_cost != ARGON2_M_COST || t_cost != ARGON2_T_COST || p_cost != ARGON2_P_COST {
        return Err(anyhow!(AUTH_FAILURE));
    }
    Ok(())
}

/// Decrypts a password book and returns the reusable session key.
///
/// Authentication failures deliberately share one error message.
pub fn decrypt_with_session(
    data: &[u8],
    password: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, SessionKey)> {
    if data.len() < MIN_CIPHERTEXT_LEN || data.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
        return Err(anyhow!(AUTH_FAILURE));
    }
    let version = *data.get(MAGIC.len()).ok_or_else(|| anyhow!(AUTH_FAILURE))?;
    if version != VERSION && version != LEGACY_VERSION {
        return Err(anyhow!(AUTH_FAILURE));
    }

    let m_offset = MAGIC.len() + 1;
    let m_cost = read_u32(data, m_offset)?;
    let t_cost = read_u32(data, m_offset + size_of::<u32>())?;
    let p_cost = read_u32(data, m_offset + 2 * size_of::<u32>())?;
    validate_params(m_cost, t_cost, p_cost)?;

    let salt_start = FIXED_HEADER_LEN;
    let nonce_start = salt_start + SALT_LEN;
    let ciphertext_start = nonce_start + NONCE_LEN;
    let salt: [u8; SALT_LEN] = data[salt_start..nonce_start]
        .try_into()
        .expect("validated salt length");
    let nonce: [u8; NONCE_LEN] = data[nonce_start..ciphertext_start]
        .try_into()
        .expect("validated nonce length");

    let (key, memory_locked) = derive_key(password, &salt)?;
    let session = SessionKey::new(key, salt, memory_locked);
    let cipher = XChaCha20Poly1305::new_from_slice(session.key.as_slice())
        .map_err(|_| anyhow!(AUTH_FAILURE))?;
    let ciphertext = &data[ciphertext_start..];
    let plaintext = if version == VERSION {
        cipher.decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &data[..ciphertext_start],
            },
        )
    } else {
        cipher.decrypt(XNonce::from_slice(&nonce), ciphertext)
    }
    .map_err(|_| anyhow!(AUTH_FAILURE))?;

    Ok((Zeroizing::new(plaintext), session))
}

/// One-shot decryption helper.
#[cfg(test)]
pub fn decrypt(data: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_with_session(data, password).map(|(plaintext, _session)| plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt_legacy(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>> {
        encrypt_legacy_for_test(plaintext, password)
    }

    #[test]
    fn round_trip_binary_unicode_and_session_updates() {
        let original = "邮箱: demo@example.com\n密码: 非常秘密🔐\n".as_bytes();
        let (encrypted, session) = encrypt_new(original, b"correct horse battery staple").unwrap();
        assert_eq!(&encrypted[..4], MAGIC);
        assert_eq!(encrypted[4], VERSION);

        let (decrypted, restored_session) =
            decrypt_with_session(&encrypted, b"correct horse battery staple").unwrap();
        assert_eq!(decrypted.as_slice(), original);

        let next = restored_session.encrypt(b"updated secret").unwrap();
        let (next_plaintext, _session) =
            decrypt_with_session(&next, b"correct horse battery staple").unwrap();
        assert_eq!(next_plaintext.as_slice(), b"updated secret");
        drop(session);
    }

    #[test]
    fn decrypts_legacy_v1_files() {
        let encrypted = encrypt_legacy(b"legacy", b"password-123").unwrap();
        assert_eq!(encrypted[4], LEGACY_VERSION);
        let decrypted = decrypt(&encrypted, b"password-123").unwrap();
        assert_eq!(decrypted.as_slice(), b"legacy");
    }

    #[test]
    fn rejects_wrong_password_corruption_and_header_tampering() {
        let encrypted = encrypt(b"hello", b"password-123").unwrap();
        let wrong_password = decrypt(&encrypted, b"password-124").unwrap_err();
        assert_eq!(wrong_password.to_string(), AUTH_FAILURE);

        let mut corrupted = encrypted.clone();
        let last = corrupted.last_mut().unwrap();
        *last ^= 0x01;
        assert_eq!(
            decrypt(&corrupted, b"password-123")
                .unwrap_err()
                .to_string(),
            AUTH_FAILURE
        );

        let mut changed_nonce = encrypted;
        changed_nonce[40] ^= 0x01;
        assert_eq!(
            decrypt(&changed_nonce, b"password-123")
                .unwrap_err()
                .to_string(),
            AUTH_FAILURE
        );
    }

    #[test]
    fn rejects_malformed_or_resource_exhausting_kdf_headers_without_running_kdf() {
        let encrypted = encrypt(b"hello", b"password-123").unwrap();

        let mut bad_magic = encrypted.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            decrypt(&bad_magic, b"password-123")
                .unwrap_err()
                .to_string(),
            AUTH_FAILURE
        );

        for (offset, value) in [(5, u32::MAX), (9, 64), (13, 16)] {
            let mut changed = encrypted.clone();
            changed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert_eq!(
                decrypt(&changed, b"password-123").unwrap_err().to_string(),
                AUTH_FAILURE
            );
        }
    }

    #[test]
    fn rejects_v2_ciphertext_relabelled_as_v1() {
        let encrypted = encrypt(b"authenticated header", b"password-123").unwrap();
        let mut downgraded = encrypted;
        downgraded[MAGIC.len()] = LEGACY_VERSION;

        assert_eq!(
            decrypt(&downgraded, b"password-123")
                .unwrap_err()
                .to_string(),
            AUTH_FAILURE
        );
    }
}
