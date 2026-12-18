use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, KEY_LEN, NONCE_LEN, SALT_LEN};
use crate::model::{Entry, Op};

pub const MAGIC: &str = "BYAKU1";
pub const VERSION: u32 = 1;
const GENESIS_PREV: &[u8] = b"byaku-genesis";
const MAX_ATTEMPTS_DELAY_CAP_SECS: u64 = 300;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault is corrupted: {0}")]
    Corrupt(String),
    #[error("bad passcode")]
    BadPasscode,
    #[error("bad security answer")]
    BadAnswer,
    #[error("too many failed attempts, retry in {0}s")]
    RateLimited(u64),
}

/// Header contents are either public metadata or wrapped key material.
/// The master key itself is never stored in the clear.
#[derive(Debug, Serialize, Deserialize)]
struct Header {
    magic: String,
    version: u32,
    salt_passcode: [u8; SALT_LEN],
    salt_answer: [u8; SALT_LEN],
    /// SHA-256(domain || master_key) — verifies an unwrapped key quickly.
    master_verifier: [u8; 32],
    /// Security question shown on the lock screen (not secret).
    question: String,
    /// AES-256-GCM(master_key) under Argon2id(passcode, salt_passcode).
    pass_blob: Vec<u8>,
    /// AES-256-GCM(master_key) under Argon2id(normalized answer, salt_answer).
    answer_blob: Vec<u8>,
    attempts: u32,
    last_attempt: i64,
}

#[derive(Clone)]
struct Block {
    index: u64,
    prev_hash: [u8; 32],
    timestamp: i64,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl Block {
    /// Canonical serialization — this is what is hashed and appended to disk.
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + 8 + NONCE_LEN + 4 + self.ciphertext.len());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    fn hash(&self) -> [u8; 32] {
        crypto::sha256(&self.to_bytes())
    }

    /// AAD binds the ciphertext to this block's position in the chain.
    fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(40);
        aad.extend_from_slice(&self.index.to_le_bytes());
        aad.extend_from_slice(&self.prev_hash);
        aad
    }

    fn parse(buf: &[u8]) -> Result<(Self, usize), VaultError> {
        const FIXED: usize = 8 + 32 + 8 + NONCE_LEN + 4;
        if buf.len() < FIXED {
            return Err(VaultError::Corrupt("truncated block header".into()));
        }
        let index = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&buf[8..40]);
        let timestamp = i64::from_le_bytes(buf[40..48].try_into().unwrap());
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[48..48 + NONCE_LEN]);
        let ct_len =
            u32::from_le_bytes(buf[48 + NONCE_LEN..FIXED].try_into().unwrap()) as usize;
        if buf.len() < FIXED + ct_len {
            return Err(VaultError::Corrupt("truncated block ciphertext".into()));
        }
        Ok((
            Self {
                index,
                prev_hash,
                timestamp,
                nonce,
                ciphertext: buf[FIXED..FIXED + ct_len].to_vec(),
            },
            FIXED + ct_len,
        ))
    }
}

pub struct Vault {
    path: PathBuf,
    header: Header,
    /// Random 256-bit master key; wrapped inside pass_blob / answer_blob.
    master_key: Zeroizing<[u8; KEY_LEN]>,
    /// State built by replaying the chain: entry id -> entry.
    entries: BTreeMap<String, Entry>,
    /// Hash of the last block (tip of the chain).
    tip_hash: [u8; 32],
    block_count: u64,
}

fn vault_dir() -> Result<PathBuf, VaultError> {
    // Test hook: BYAKU_DIR redirects the vault directory.
    if let Ok(dir) = std::env::var("BYAKU_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    let base = dirs::data_dir()
        .ok_or_else(|| VaultError::Corrupt("cannot determine data directory".into()))?;
    Ok(base.join("byaku"))
}

pub fn vault_path() -> Result<PathBuf, VaultError> {
    Ok(vault_dir()?.join("vault.byaku"))
}

pub fn vault_exists() -> bool {
    vault_path().map(|p| p.exists()).unwrap_or(false)
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Exponential backoff for failed unlocks: 2s, 4s, 8s ... capped at 5 min.
fn attempt_delay_secs(attempts: u32) -> u64 {
    if attempts == 0 {
        return 0;
    }
    (1u64 << attempts.min(9)).min(MAX_ATTEMPTS_DELAY_CAP_SECS)
}

fn verifier_input(master_key: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + master_key.len());
    b.extend_from_slice(b"byaku-m");
    b.push(1);
    b.extend_from_slice(master_key);
    b
}

fn record_attempt(header: &mut Header) {
    header.attempts = header.attempts.saturating_add(1);
    header.last_attempt = now();
}

fn check_rate_limit(header: &Header) -> Result<(), VaultError> {
    let delay = attempt_delay_secs(header.attempts);
    if delay == 0 {
        return Ok(());
    }
    let elapsed = (now() - header.last_attempt).max(0) as u64;
    if elapsed < delay {
        return Err(VaultError::RateLimited(delay - elapsed));
    }
    Ok(())
}

fn write_header(file: &mut fs::File, header: &Header) -> Result<(), VaultError> {
    let json = serde_json::to_vec(header)?;
    file.write_all(&(json.len() as u32).to_le_bytes())?;
    file.write_all(&json)?;
    Ok(())
}

fn rewrite_header(path: &Path, header: &Header) -> Result<(), VaultError> {
    // Header length can change, so rewrite file = new header + existing blocks.
    // Vault files are small; simplicity beats cleverness here.
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;
    if all.len() < 4 {
        return Err(VaultError::Corrupt("file too small".into()));
    }
    let header_len = u32::from_le_bytes(all[0..4].try_into().unwrap()) as usize;
    if all.len() < 4 + header_len {
        return Err(VaultError::Corrupt("truncated header".into()));
    }
    let blocks = all[4 + header_len..].to_vec();

    let mut out = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    write_header(&mut out, header)?;
    out.write_all(&blocks)?;
    out.sync_all()?;
    Ok(())
}

fn read_vault_file(path: &Path) -> Result<(Header, Vec<Block>), VaultError> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut all = Vec::new();
    file.read_to_end(&mut all)?;
    if all.len() < 4 {
        return Err(VaultError::Corrupt("file too small".into()));
    }
    let header_len = u32::from_le_bytes(all[0..4].try_into().unwrap()) as usize;
    if all.len() < 4 + header_len {
        return Err(VaultError::Corrupt("truncated header".into()));
    }
    let header: Header = serde_json::from_slice(&all[4..4 + header_len])
        .map_err(|e| VaultError::Corrupt(format!("bad header: {}", e)))?;
    if header.magic != MAGIC || header.version != VERSION {
        return Err(VaultError::Corrupt("not a byaku vault".into()));
    }

    let mut blocks = Vec::new();
    let mut off = 4 + header_len;
    while off < all.len() {
        let (block, consumed) = Block::parse(&all[off..])?;
        blocks.push(block);
        off += consumed;
    }
    Ok((header, blocks))
}

impl Vault {
    /// First-run: create a new vault.
    pub fn create(
        passcode: &str,
        question: &str,
        answer: &str,
    ) -> Result<Self, VaultError> {
        let dir = vault_dir()?;
        fs::create_dir_all(&dir)?;
        let path = dir.join("vault.byaku");

        let master_key = Zeroizing::new(
            <[u8; KEY_LEN]>::try_from(crypto::random_bytes(KEY_LEN)).unwrap(),
        );
        let salt_passcode: [u8; SALT_LEN] =
            crypto::random_bytes(SALT_LEN).try_into().unwrap();
        let salt_answer: [u8; SALT_LEN] =
            crypto::random_bytes(SALT_LEN).try_into().unwrap();

        let pass_key = crypto::argon2id(passcode.as_bytes(), &salt_passcode)?;
        let answer_key = crypto::derive_key(
            crypto::normalize_answer(answer).as_bytes(),
            &salt_answer,
        )?;

        let header = Header {
            magic: MAGIC.to_string(),
            version: VERSION,
            salt_passcode,
            salt_answer,
            master_verifier: crypto::sha256(&verifier_input(master_key.as_slice())),
            question: question.to_string(),
            pass_blob: crypto::seal(&pass_key, master_key.as_slice())?,
            answer_blob: crypto::seal(&answer_key, master_key.as_slice())?,
            attempts: 0,
            last_attempt: 0,
        };

        // Genesis block: Op::Init, prev_hash = SHA-256("byaku-genesis").
        let genesis = Self::make_block(
            0,
            crypto::sha256(GENESIS_PREV),
            &master_key,
            &Op::Init,
        )?;

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)?;
        write_header(&mut file, &header)?;
        file.write_all(&genesis.to_bytes())?;
        file.sync_all()?;

        Ok(Self {
            path,
            header,
            master_key,
            entries: BTreeMap::new(),
            tip_hash: genesis.hash(),
            block_count: 1,
        })
    }

    /// Unlock with the passcode.
    pub fn open(passcode: &str) -> Result<Self, VaultError> {
        Self::unlock(VaultError::BadPasscode, |header| {
            let key = crypto::argon2id(passcode.as_bytes(), &header.salt_passcode)
                .map_err(|_| ())?;
            crypto::open_seal(&key, &header.pass_blob).map_err(|_| ())
        })
    }

    /// Unlock with the security-question answer (forgot-passcode path).
    pub fn open_with_answer(answer: &str) -> Result<Self, VaultError> {
        if answer.trim().is_empty() {
            return Err(VaultError::BadAnswer);
        }
        Self::unlock(VaultError::BadAnswer, |header| {
            let key = crypto::derive_key(
                crypto::normalize_answer(answer).as_bytes(),
                &header.salt_answer,
            )
            .map_err(|_| ())?;
            crypto::open_seal(&key, &header.answer_blob).map_err(|_| ())
        })
    }

    fn unlock(
        bad_credential: VaultError,
        unwrap: impl Fn(&Header) -> Result<Vec<u8>, ()>,
    ) -> Result<Self, VaultError> {
        let path = vault_path()?;
        let (header, blocks) = read_vault_file(&path)?;
        check_rate_limit(&header)?;

        let master_key = match unwrap(&header) {
            Ok(k) => Zeroizing::new(
                <[u8; KEY_LEN]>::try_from(k.as_slice())
                    .map_err(|_| VaultError::Corrupt("unwrapped key wrong length".into()))?,
            ),
            Err(()) => {
                let mut h = header;
                record_attempt(&mut h);
                rewrite_header(&path, &h)?;
                return Err(bad_credential);
            }
        };
        if crypto::sha256(&verifier_input(master_key.as_slice())) != header.master_verifier {
            let mut h = header;
            record_attempt(&mut h);
            rewrite_header(&path, &h)?;
            return Err(bad_credential);
        }

        // Successful unlock clears the attempt counter.
        let mut header = header;
        if header.attempts > 0 {
            header.attempts = 0;
            header.last_attempt = 0;
            rewrite_header(&path, &header)?;
        }

        let mut vault = Self {
            path,
            header,
            master_key,
            entries: BTreeMap::new(),
            tip_hash: [0u8; 32],
            block_count: 0,
        };
        vault.replay(&blocks)?;
        Ok(vault)
    }

    /// Change the passcode. Vault must be unlocked.
    pub fn set_passcode(&mut self, new_passcode: &str) -> Result<(), VaultError> {
        let pass_key = crypto::argon2id(new_passcode.as_bytes(), &self.header.salt_passcode)?;
        self.header.pass_blob = crypto::seal(&pass_key, self.master_key.as_slice())?;
        self.header.attempts = 0;
        self.header.last_attempt = 0;
        self.persist_header()?;
        Ok(())
    }

    /// Change the security question + answer. Vault must be unlocked.
    pub fn set_answer(&mut self, question: &str, answer: &str) -> Result<(), VaultError> {
        let answer_key = crypto::derive_key(
            crypto::normalize_answer(answer).as_bytes(),
            &self.header.salt_answer,
        )?;
        self.header.question = question.to_string();
        self.header.answer_blob = crypto::seal(&answer_key, self.master_key.as_slice())?;
        self.persist_header()?;
        Ok(())
    }

    pub fn security_question(&self) -> &str {
        &self.header.question
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entries.values().cloned().collect()
    }

    pub fn find(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }

    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    /// The security question stored on disk, readable before unlock.
    pub fn stored_question() -> Option<String> {
        let path = vault_path().ok()?;
        let (header, _) = read_vault_file(&path).ok()?;
        if header.question.is_empty() {
            None
        } else {
            Some(header.question.clone())
        }
    }

    /// Seconds the UI should still wait before the next unlock attempt.
    pub fn pending_retry_after_secs() -> u64 {
        let path = match vault_path() {
            Ok(p) => p,
            Err(_) => return 0,
        };
        let header = match read_vault_file(&path) {
            Ok((h, _)) => h,
            Err(_) => return 0,
        };
        let delay = attempt_delay_secs(header.attempts);
        if delay == 0 {
            return 0;
        }
        let elapsed = (now() - header.last_attempt).max(0) as u64;
        delay.saturating_sub(elapsed)
    }

    pub fn add_entry(&mut self, mut entry: Entry) -> Result<(), VaultError> {
        entry.updated_at = now();
        self.apply_op(Op::Add(entry))
    }

    pub fn update_entry(&mut self, mut entry: Entry) -> Result<(), VaultError> {
        entry.updated_at = now();
        self.apply_op(Op::Update(entry))
    }

    pub fn delete_entry(&mut self, id: &str) -> Result<(), VaultError> {
        self.apply_op(Op::Delete {
            id: id.to_string(),
        })
    }

    fn make_block(
        index: u64,
        prev_hash: [u8; 32],
        master_key: &[u8; KEY_LEN],
        op: &Op,
    ) -> Result<Block, VaultError> {
        let mut aad = Vec::with_capacity(40);
        aad.extend_from_slice(&index.to_le_bytes());
        aad.extend_from_slice(&prev_hash);
        let blob = crypto::encrypt(
            master_key,
            &serde_json::to_vec(op)?,
            &aad,
        )?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&blob[..NONCE_LEN]);
        Ok(Block {
            index,
            prev_hash,
            timestamp: now(),
            nonce,
            ciphertext: blob[NONCE_LEN..].to_vec(),
        })
    }

    /// Encrypt `op`, append it as a new block, apply it to in-memory state.
    fn apply_op(&mut self, op: Op) -> Result<(), VaultError> {
        let block = Self::make_block(
            self.block_count,
            self.tip_hash,
            &self.master_key,
            &op,
        )?;

        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(&block.to_bytes())?;
        file.sync_all()?;

        self.tip_hash = block.hash();
        self.block_count += 1;

        match op {
            Op::Init => {}
            Op::Add(e) | Op::Update(e) => {
                self.entries.insert(e.id.clone(), e);
            }
            Op::Delete { id } => {
                self.entries.remove(&id);
            }
        }
        Ok(())
    }

    /// Verify every block hash + prev-link, decrypt each op, replay state.
    fn replay(&mut self, blocks: &[Block]) -> Result<(), VaultError> {
        let mut expected_prev = crypto::sha256(GENESIS_PREV);
        for (i, block) in blocks.iter().enumerate() {
            if block.index != i as u64 {
                return Err(VaultError::Corrupt(format!(
                    "block {} has wrong index {}",
                    i, block.index
                )));
            }
            if block.prev_hash != expected_prev {
                return Err(VaultError::Corrupt(format!(
                    "block {} prev-hash mismatch — chain tampered",
                    i
                )));
            }
            let mut blob = Vec::with_capacity(NONCE_LEN + block.ciphertext.len());
            blob.extend_from_slice(&block.nonce);
            blob.extend_from_slice(&block.ciphertext);
            let plain = crypto::decrypt(&self.master_key, &blob, &block.aad())
                .map_err(|_| VaultError::Corrupt(format!("block {} failed to decrypt", i)))?;
            let op: Op = serde_json::from_slice(&plain)
                .map_err(|e| VaultError::Corrupt(format!("block {} bad op: {}", i, e)))?;
            match op {
                Op::Init => {}
                Op::Add(e) | Op::Update(e) => {
                    self.entries.insert(e.id.clone(), e);
                }
                Op::Delete { id } => {
                    self.entries.remove(&id);
                }
            }
            expected_prev = block.hash();
            self.tip_hash = expected_prev;
            self.block_count = i as u64 + 1;
        }
        Ok(())
    }

    fn persist_header(&self) -> Result<(), VaultError> {
        rewrite_header(&self.path, &self.header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_roundtrip_and_hash_stability() {
        let b = Block {
            index: 3,
            prev_hash: [9u8; 32],
            timestamp: 123,
            nonce: [4u8; NONCE_LEN],
            ciphertext: vec![1, 2, 3],
        };
        let bytes = b.to_bytes();
        let (parsed, consumed) = Block::parse(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(parsed.index, 3);
        assert_eq!(parsed.hash(), b.hash());
    }

    #[test]
    fn attempt_backoff_grows_and_caps() {
        assert_eq!(attempt_delay_secs(0), 0);
        assert_eq!(attempt_delay_secs(1), 2);
        assert_eq!(attempt_delay_secs(3), 8);
        assert_eq!(attempt_delay_secs(20), MAX_ATTEMPTS_DELAY_CAP_SECS);
    }

    #[test]
    fn full_lifecycle() {
        let dir = std::env::temp_dir().join(format!("byaku-it-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // SAFETY: test-only; no other thread reads BYAKU_DIR concurrently
        // except this test's own vault calls on the same thread.
        unsafe { std::env::set_var("BYAKU_DIR", &dir) };
        let path = dir.join("vault.byaku");

        // Create vault + add an entry.
        let mut v = Vault::create("test-passcode-123", "first pet?", "Fluffy Cat").unwrap();
        let mut e = Entry::new("gmail".into());
        e.username = "me@gmail.com".into();
        e.password = "hunter2".into();
        e.url = "https://gmail.com".into();
        v.add_entry(e).unwrap();
        assert_eq!(v.entries().len(), 1);
        assert_eq!(v.block_count(), 2); // genesis + add
        drop(v);

        // Reopen with passcode.
        let v = Vault::open("test-passcode-123").unwrap();
        let entries = v.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].password, "hunter2");
        assert_eq!(entries[0].username, "me@gmail.com");
        drop(v);

        // Update + delete ops replay correctly.
        let mut v = Vault::open("test-passcode-123").unwrap();
        let mut e2 = v.entries()[0].clone();
        e2.password = "new-password".into();
        v.update_entry(e2).unwrap();
        let id = v.entries()[0].id.clone();
        v.delete_entry(&id).unwrap();
        assert!(v.entries().is_empty());
        assert_eq!(v.block_count(), 4);
        drop(v);

        let v = Vault::open("test-passcode-123").unwrap();
        assert!(v.entries().is_empty());
        drop(v);

        // Security-question recovery path.
        let v = Vault::open_with_answer("fluffy   cat").unwrap(); // normalization: case/space
        assert!(v.entries().is_empty());
        drop(v);

        // Wrong passcode is rejected and counted.
        assert!(matches!(
            Vault::open("definitely-wrong"),
            Err(VaultError::BadPasscode)
        ));
        // Wait out the 2s backoff, then a wrong answer is likewise rejected.
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(matches!(
            Vault::open_with_answer("wrong answer"),
            Err(VaultError::BadAnswer)
        ));

        // Rate limit now active (attempts=2 -> 4s delay).
        assert!(matches!(
            Vault::open("test-passcode-123"),
            Err(VaultError::RateLimited(_))
        ));

        // Wait out the backoff, then verify chain tampering is detected.
        std::thread::sleep(std::time::Duration::from_secs(5));
        let mut bytes = fs::read(&path).unwrap();
        // Flip a byte inside the first block (past the 4-byte len + JSON header),
        // so the hash chain / GCM auth must catch it.
        let header_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let pos = 4 + header_len + 10;
        bytes[pos] ^= 0xFF;
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            Vault::open("test-passcode-123"),
            Err(VaultError::Corrupt(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        // SAFETY: see above.
        unsafe { std::env::remove_var("BYAKU_DIR") };
    }
}
