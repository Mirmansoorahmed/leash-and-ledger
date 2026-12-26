//! Per-event AES-256-GCM encryption with zeroized keys, verified AAD, keyed HMAC commitments,
//! atomic 0o600 KeyStore persistence, and Ed25519-signed GDPR Art. 17 ErasureRecords.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::lease::{canonical_json, sign_with_domain, verify_with_domain, DOMAIN_ERASURE};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("AEAD encryption/decryption failed: {0}")]
    Aead(String),
    #[error("AAD mismatch: expected '{expected}', found '{found}'")]
    AadMismatch { expected: String, found: String },
    #[error("payload commitment mismatch")]
    CommitmentMismatch,
    #[error("hex error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("signature error: {0}")]
    Signature(String),
    #[error("key not found: {0}")]
    KeyNotFound(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub key_id: String,
    pub nonce_hex: String,
    pub salt_hex: String,
    pub ciphertext_hex: String,
    pub aad_hex: String,
    pub payload_commitment: String,
}

/// Cryptographically signed proof of authorized GDPR Art. 17 key erasure (H-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureRecord {
    pub lease_id: String,
    pub key_id: String,
    pub receipt_seq: u64,
    pub erased_at_ms: u64,
    pub reason: String,
    pub issuer_pubkey: String,
    pub signature: String,
}

impl ErasureRecord {
    pub fn canonical_body(&self) -> Result<String, CryptoError> {
        let mut val = serde_json::to_value(self)?;
        if let Value::Object(ref mut map) = val {
            map.remove("signature");
        }
        canonical_json(&val).map_err(|e| CryptoError::Signature(e.to_string()))
    }

    pub fn sign_new(
        lease_id: String,
        key_id: String,
        receipt_seq: u64,
        erased_at_ms: u64,
        reason: String,
        sk: &SigningKey,
    ) -> Result<Self, CryptoError> {
        let mut rec = Self {
            lease_id,
            key_id,
            receipt_seq,
            erased_at_ms,
            reason,
            issuer_pubkey: hex::encode(sk.verifying_key().to_bytes()),
            signature: String::new(),
        };
        let body = rec.canonical_body()?;
        rec.signature = sign_with_domain(sk, DOMAIN_ERASURE, body.as_bytes());
        Ok(rec)
    }

    pub fn verify(&self, trusted_pubkeys: &[String]) -> Result<(), CryptoError> {
        if !trusted_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&self.issuer_pubkey))
        {
            return Err(CryptoError::Signature(
                "erasure record signed by untrusted key".into(),
            ));
        }
        let body = self.canonical_body()?;
        verify_with_domain(
            &self.issuer_pubkey,
            DOMAIN_ERASURE,
            body.as_bytes(),
            &self.signature,
        )
        .map_err(|e| CryptoError::Signature(e.to_string()))
    }
}

pub fn compute_commitment(key: &[u8; 32], salt: &[u8; 16], plaintext: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(salt);
    mac.update(plaintext);
    hex::encode(mac.finalize().into_bytes())
}

pub fn encrypt_payload(
    key_id: &str,
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &str,
) -> Result<EncryptedPayload, CryptoError> {
    let mut nonce_bytes = [0u8; 12];
    let mut salt_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::Aead(format!("invalid key: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| CryptoError::Aead(format!("encrypt failed: {e}")))?;

    let commitment = compute_commitment(key, &salt_bytes, plaintext);
    Ok(EncryptedPayload {
        key_id: key_id.to_string(),
        nonce_hex: hex::encode(nonce_bytes),
        salt_hex: hex::encode(salt_bytes),
        ciphertext_hex: hex::encode(ciphertext),
        aad_hex: hex::encode(aad.as_bytes()),
        payload_commitment: commitment,
    })
}

/// Decrypt payload while enforcing exact expected AAD and verifying HMAC commitment (H-04).
pub fn decrypt_payload(
    enc: &EncryptedPayload,
    key: &[u8; 32],
    expected_aad: &str,
) -> Result<Vec<u8>, CryptoError> {
    let expected_aad_hex = hex::encode(expected_aad.as_bytes());
    if enc.aad_hex != expected_aad_hex {
        return Err(CryptoError::AadMismatch {
            expected: expected_aad_hex,
            found: enc.aad_hex.clone(),
        });
    }

    let nonce_bytes = hex::decode(&enc.nonce_hex)?;
    if nonce_bytes.len() != 12 {
        return Err(CryptoError::Aead("nonce must be 12 bytes".into()));
    }
    let salt_bytes: [u8; 16] = hex::decode(&enc.salt_hex)?
        .try_into()
        .map_err(|_| CryptoError::Aead("salt must be 16 bytes".into()))?;
    let ciphertext = hex::decode(&enc.ciphertext_hex)?;

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::Aead(format!("invalid key: {e}")))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: expected_aad.as_bytes(),
            },
        )
        .map_err(|e| CryptoError::Aead(format!("decrypt failed: {e}")))?;

    let recomputed = compute_commitment(key, &salt_bytes, &plaintext);
    if recomputed != enc.payload_commitment {
        return Err(CryptoError::CommitmentMismatch);
    }
    Ok(plaintext)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KeyStoreDisk {
    keys: BTreeMap<String, String>,
    #[serde(default)]
    erasures: Vec<ErasureRecord>,
}

/// Per-event KeyStore with Zeroizing memory, atomic 0o600 persistence, and signed erasures (M-04, H-04).
pub struct KeyStore {
    path: Option<PathBuf>,
    keys: BTreeMap<String, Zeroizing<[u8; 32]>>,
    erasures: Vec<ErasureRecord>,
}

impl KeyStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            keys: BTreeMap::new(),
            erasures: Vec::new(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let p = path.as_ref().to_path_buf();
        if !p.exists() {
            return Ok(Self {
                path: Some(p),
                keys: BTreeMap::new(),
                erasures: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&p)?;
        let disk: KeyStoreDisk = serde_json::from_str(&raw)?;
        let mut keys = BTreeMap::new();
        for (k, v_hex) in disk.keys {
            let bytes: [u8; 32] = hex::decode(&v_hex)?
                .try_into()
                .map_err(|_| CryptoError::Aead("stored key must be 32 bytes".into()))?;
            keys.insert(k, Zeroizing::new(bytes));
        }
        Ok(Self {
            path: Some(p),
            keys,
            erasures: disk.erasures,
        })
    }

    pub fn generate_key(&mut self, key_id: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *key);
        self.keys.insert(key_id.to_string(), key.clone());
        self.persist()?;
        Ok(key)
    }

    pub fn get_key(&self, key_id: &str) -> Option<&[u8; 32]> {
        self.keys.get(key_id).map(|z| &**z)
    }

    pub fn erasures(&self) -> &[ErasureRecord] {
        &self.erasures
    }

    /// Cryptographically erase a key and record an Ed25519-signed ErasureRecord (H-04, M-04).
    pub fn erase_key_signed(
        &mut self,
        lease_id: &str,
        key_id: &str,
        receipt_seq: u64,
        erased_at_ms: u64,
        reason: &str,
        signing_key: &SigningKey,
    ) -> Result<ErasureRecord, CryptoError> {
        if self.keys.remove(key_id).is_none() {
            return Err(CryptoError::KeyNotFound(key_id.to_string()));
        }
        let rec = ErasureRecord::sign_new(
            lease_id.to_string(),
            key_id.to_string(),
            receipt_seq,
            erased_at_ms,
            reason.to_string(),
            signing_key,
        )?;
        self.erasures.push(rec.clone());
        self.persist()?;
        Ok(rec)
    }

    /// Persist atomically with 0o600 permissions + fsync (M-04).
    fn persist(&self) -> Result<(), CryptoError> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut disk = KeyStoreDisk {
            keys: BTreeMap::new(),
            erasures: self.erasures.clone(),
        };
        for (k, v) in &self.keys {
            disk.keys.insert(k.clone(), hex::encode(&**v));
        }
        let serialized = serde_json::to_vec_pretty(&disk)?;
        let tmp_path = path.with_extension("json.tmp");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(&serialized)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}
