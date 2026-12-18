use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngExt;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;

/// Argon2id parameters: ~64 MiB, 3 iterations, 4 lanes.
/// Intentionally slow to make offline brute-force of a stolen vault painful.
pub const KDF_M_COST: u32 = 64 * 1024;
pub const KDF_T_COST: u32 = 3;
pub const KDF_P_COST: u32 = 4;

pub fn argon2id(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let params = Params::new(KDF_M_COST, KDF_T_COST, KDF_P_COST, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

/// Derive a key from an arbitrary secret (e.g. a security-question answer).
pub fn derive_key(secret: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    argon2id(secret, salt)
}

/// SHA-256 of arbitrary data.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Normalize a security-question answer before key derivation.
pub fn normalize_answer(answer: &str) -> String {
    answer
        .trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::Cipher(e.to_string()))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce_bytes[..]);
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Cipher(e.to_string()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt(key: &[u8; KEY_LEN], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(CryptoError::Cipher("blob too short".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::Cipher(e.to_string()))?;
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let nonce =
        Nonce::try_from(nonce_bytes).map_err(|_| CryptoError::Cipher("bad nonce".into()))?;
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::Decrypt)
}

/// Encrypt a small blob (e.g. the wrapped master key) and return nonce||ct.
pub fn seal(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    encrypt(key, plaintext, b"byaku-seal")
}

pub fn open_seal(key: &[u8; KEY_LEN], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    decrypt(key, blob, b"byaku-seal")
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rng().fill(&mut buf[..]);
    buf
}

/// Generate a random password from an unambiguous charset.
pub fn generate_password(len: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+";
    let mut rng = rand::rng();
    (0..len)
        .map(|_| CHARSET[rng.random_range(0..CHARSET.len())] as char)
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("cipher error: {0}")]
    Cipher(String),
    #[error("decryption failed (wrong key or corrupted data)")]
    Decrypt,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_roundtrip_is_deterministic() {
        let salt = [7u8; SALT_LEN];
        let k1 = argon2id(b"correct horse battery staple", &salt).unwrap();
        let k2 = argon2id(b"correct horse battery staple", &salt).unwrap();
        let k3 = argon2id(b"wrong", &salt).unwrap();
        assert_eq!(*k1, *k2);
        assert_ne!(*k1, *k3);
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = [42u8; KEY_LEN];
        let blob = encrypt(&key, b"secret entry data", b"aad").unwrap();
        let pt = decrypt(&key, &blob, b"aad").unwrap();
        assert_eq!(pt, b"secret entry data");
        assert!(decrypt(&key, &blob, b"different-aad").is_err());
        assert!(decrypt(&[9u8; KEY_LEN], &blob, b"aad").is_err());
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = [1u8; KEY_LEN];
        let blob = seal(&key, b"wrapped master key").unwrap();
        assert_eq!(open_seal(&key, &blob).unwrap(), b"wrapped master key");
        assert!(open_seal(&[2u8; KEY_LEN], &blob).is_err());
    }

    #[test]
    fn answer_normalization() {
        assert_eq!(normalize_answer("  Fluffy   Cat  "), "fluffy cat");
        assert_eq!(normalize_answer("FIRST PET"), "first pet");
    }
}
