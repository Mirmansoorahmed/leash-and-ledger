//! Pluggable AnchorBackend trait and B0-B3 implementations:
//! - B0: LocalJsonlBackend (unhardened baseline)
//! - B1: LocalWormBackend (append-only local WORM)
//! - B2: TransparencyLogBackend (Ed25519-signed STH with DOMAIN_STH & mandatory consistency proofs)
//! - B3: EvmLeaseRegistryBackend (zero-bloat HTTP/1.1 JSON-RPC client for patched LeaseRegistry.sol)

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use thiserror::Error;

use crate::lease::{
    canonical_json, sign_with_domain, verify_with_domain, TaskLease, DOMAIN_STH,
};
use crate::ledger::{
    verify_consistency_proof, MerkleConsistencyProof, GENESIS_HASH,
};

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("lease not found: {0}")]
    LeaseNotFound(String),
    #[error("lease already exists: {0}")]
    LeaseAlreadyExists(String),
    #[error("lease is not active: {0}")]
    LeaseNotActive(String),
    #[error("policy or monotonicity error: {0}")]
    Protocol(String),
    #[error("rpc error: {0}")]
    Rpc(String),
    #[error("hex error: {0}")]
    Hex(#[from] hex::FromHexError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub lease_hash: String,
    pub issuer_pubkey: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub grace_period_ms: u64,
    pub registered_at_ms: u64,
    pub last_heartbeat_at_ms: u64,
    pub last_heartbeat_seq: u64,
    pub revoked: bool,
    pub revocation_reason: String,
    pub revoked_at_ms: Option<u64>,
    pub closed: bool,
    pub closed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    pub lease_id: String,
    pub epoch_index: u64,
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp_ms: u64,
    pub log_pubkey: String,
    pub signature: String,
}

impl SignedTreeHead {
    pub fn canonical_body(&self) -> Result<String, BackendError> {
        let mut val = serde_json::to_value(self)?;
        if let Value::Object(ref mut map) = val {
            map.remove("signature");
        }
        canonical_json(&val).map_err(|e| BackendError::Protocol(e.to_string()))
    }

    pub fn sign_new(
        lease_id: String,
        epoch_index: u64,
        tree_size: u64,
        root_hash: String,
        timestamp_ms: u64,
        sk: &SigningKey,
    ) -> Result<Self, BackendError> {
        let mut sth = Self {
            lease_id,
            epoch_index,
            tree_size,
            root_hash,
            timestamp_ms,
            log_pubkey: hex::encode(sk.verifying_key().to_bytes()),
            signature: String::new(),
        };
        let body = sth.canonical_body()?;
        sth.signature = sign_with_domain(sk, DOMAIN_STH, body.as_bytes());
        Ok(sth)
    }

    /// Strictly verify STH against pinned trusted_log_pubkeys (closes C-03).
    pub fn verify_pinned(&self, trusted_log_pubkeys: &[String]) -> Result<(), BackendError> {
        if !trusted_log_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&self.log_pubkey))
        {
            return Err(BackendError::Protocol(
                "STH log_pubkey not in pinned trusted_log_pubkeys".into(),
            ));
        }
        let body = self.canonical_body()?;
        verify_with_domain(
            &self.log_pubkey,
            DOMAIN_STH,
            body.as_bytes(),
            &self.signature,
        )
        .map_err(|e| BackendError::Protocol(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochAnchor {
    pub lease_id: String,
    pub epoch_index: u64,
    pub merkle_root: String,
    pub prev_root: String,
    pub receipt_count: u64,
    pub heartbeat_seq: u64,
    pub timestamp_ms: u64,
    pub consistency_proof: Option<MerkleConsistencyProof>,
    pub sth: Option<SignedTreeHead>,
}

#[derive(Debug, Clone)]
pub struct AnchorEpochRequest {
    pub lease_id: String,
    pub epoch_index: u64,
    pub merkle_root: String,
    pub prev_root: String,
    pub receipt_count: u64,
    pub heartbeat_seq: u64,
    pub timestamp_ms: u64,
    pub consistency_proof: Option<MerkleConsistencyProof>,
}

pub trait AnchorBackend: Send + Sync {
    fn name(&self) -> &str;
    fn register_lease(&self, lease: &TaskLease, now_ms: u64) -> Result<LeaseRecord, BackendError>;
    fn record_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError>;
    fn ping_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError>;
    fn anchor_epoch(&self, req: AnchorEpochRequest) -> Result<EpochAnchor, BackendError>;
    fn revoke_lease(
        &self,
        lease_id: &str,
        reason: &str,
        timestamp_ms: u64,
    ) -> Result<(), BackendError>;
    fn close_lease(
        &self,
        lease_id: &str,
        final_merkle_root: &str,
        final_receipt_count: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError>;
    fn is_active(&self, lease_id: &str, now_ms: u64) -> Result<bool, BackendError>;
    fn get_epochs(&self, lease_id: &str) -> Result<Vec<EpochAnchor>, BackendError>;
    fn get_lease_record(&self, lease_id: &str) -> Result<Option<LeaseRecord>, BackendError>;
}

fn check_record_active(rec: &LeaseRecord, now_ms: u64) -> bool {
    if rec.revoked || rec.closed {
        return false;
    }
    if now_ms > rec.expires_at_ms {
        return false;
    }
    let deadline = rec
        .last_heartbeat_at_ms
        .saturating_add(rec.heartbeat_interval_ms)
        .saturating_add(rec.grace_period_ms);
    now_ms <= deadline
}

fn append_jsonl(path: &Path, val: &Value) -> Result<(), BackendError> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{}", serde_json::to_string(val)?)?;
    f.sync_all()?;
    Ok(())
}

// ============================================================================
// Shared in-memory/file state for B0, B1, B2
// ============================================================================

#[derive(Default)]
struct LocalState {
    leases: BTreeMap<String, LeaseRecord>,
    epochs: BTreeMap<String, Vec<EpochAnchor>>,
}

/// B0: Local JSONL baseline (stores anchors locally; enforces active state on anchor).
pub struct LocalJsonlBackend {
    dir: PathBuf,
    state: Mutex<LocalState>,
}

impl LocalJsonlBackend {
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, BackendError> {
        fs::create_dir_all(dir.as_ref())?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
            state: Mutex::new(LocalState::default()),
        })
    }

}

impl AnchorBackend for LocalJsonlBackend {
    fn name(&self) -> &str {
        "local_jsonl"
    }

    fn register_lease(&self, lease: &TaskLease, now_ms: u64) -> Result<LeaseRecord, BackendError> {
        let mut st = self.state.lock().unwrap();
        if st.leases.contains_key(&lease.lease_id) {
            return Err(BackendError::LeaseAlreadyExists(lease.lease_id.clone()));
        }
        let rec = LeaseRecord {
            lease_id: lease.lease_id.clone(),
            lease_hash: lease
                .lease_hash()
                .map_err(|e| BackendError::Protocol(e.to_string()))?,
            issuer_pubkey: lease.issuer_pubkey.clone(),
            issued_at_ms: lease.issued_at_ms,
            expires_at_ms: lease.expires_at_ms,
            heartbeat_interval_ms: lease.heartbeat_interval_ms,
            grace_period_ms: lease.grace_period_ms,
            registered_at_ms: now_ms,
            last_heartbeat_at_ms: now_ms,
            last_heartbeat_seq: 0,
            revoked: false,
            revocation_reason: String::new(),
            revoked_at_ms: None,
            closed: false,
            closed_at_ms: None,
        };
        st.leases.insert(lease.lease_id.clone(), rec.clone());
        st.epochs.insert(lease.lease_id.clone(), Vec::new());
        append_jsonl(&self.dir.join("anchors.jsonl"), &json!({"op": "register", "record": rec}))?;
        Ok(rec)
    }

    fn record_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !check_record_active(rec, timestamp_ms) {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        if heartbeat_seq > rec.last_heartbeat_seq {
            rec.last_heartbeat_seq = heartbeat_seq;
            rec.last_heartbeat_at_ms = timestamp_ms;
        }
        Ok(())
    }

    fn ping_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        self.record_heartbeat(lease_id, heartbeat_seq, timestamp_ms)
    }

    fn anchor_epoch(&self, req: AnchorEpochRequest) -> Result<EpochAnchor, BackendError> {
        let mut st = self.state.lock().unwrap();
        let last_ep_hb = st.epochs.get(&req.lease_id).and_then(|v| v.last()).map(|e| e.heartbeat_seq).unwrap_or(0);
        let rec = st
            .leases
            .get_mut(&req.lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(req.lease_id.clone()))?;
        if !check_record_active(rec, req.timestamp_ms) {
            return Err(BackendError::LeaseNotActive(req.lease_id.clone()));
        }
        if req.heartbeat_seq <= last_ep_hb {
            return Err(BackendError::Protocol("non-monotonic heartbeat_seq".into()));
        }
        rec.last_heartbeat_seq = req.heartbeat_seq;
        rec.last_heartbeat_at_ms = req.timestamp_ms;

        let anchor = EpochAnchor {
            lease_id: req.lease_id.clone(),
            epoch_index: req.epoch_index,
            merkle_root: req.merkle_root,
            prev_root: req.prev_root,
            receipt_count: req.receipt_count,
            heartbeat_seq: req.heartbeat_seq,
            timestamp_ms: req.timestamp_ms,
            consistency_proof: req.consistency_proof,
            sth: None,
        };
        st.epochs
            .entry(req.lease_id)
            .or_default()
            .push(anchor.clone());
        append_jsonl(&self.dir.join("anchors.jsonl"), &json!({"op": "anchor", "epoch": anchor}))?;
        Ok(anchor)
    }

    fn revoke_lease(
        &self,
        lease_id: &str,
        reason: &str,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if rec.revoked || rec.closed {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        rec.revoked = true;
        rec.revocation_reason = reason.to_string();
        rec.revoked_at_ms = Some(timestamp_ms);
        Ok(())
    }

    fn close_lease(
        &self,
        lease_id: &str,
        final_merkle_root: &str,
        final_receipt_count: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let last_epoch = st.epochs.get(lease_id).and_then(|v| v.last()).cloned();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !check_record_active(rec, timestamp_ms) {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        if let Some(last) = last_epoch {
            if last.merkle_root != final_merkle_root || last.receipt_count != final_receipt_count {
                return Err(BackendError::Protocol(
                    "final_merkle_root/count must match latest anchored epoch".into(),
                ));
            }
        }
        rec.closed = true;
        rec.closed_at_ms = Some(timestamp_ms);
        Ok(())
    }

    fn is_active(&self, lease_id: &str, now_ms: u64) -> Result<bool, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .leases
            .get(lease_id)
            .map(|r| check_record_active(r, now_ms))
            .unwrap_or(false))
    }

    fn get_epochs(&self, lease_id: &str) -> Result<Vec<EpochAnchor>, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st.epochs.get(lease_id).cloned().unwrap_or_default())
    }

    fn get_lease_record(&self, lease_id: &str) -> Result<Option<LeaseRecord>, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st.leases.get(lease_id).cloned())
    }
}

/// B1: Local WORM backend (enforces strict monotonicity & active lease on every anchor, H-09).
pub struct LocalWormBackend {
    dir: PathBuf,
    state: Mutex<LocalState>,
}

impl LocalWormBackend {
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, BackendError> {
        fs::create_dir_all(dir.as_ref())?;
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
            state: Mutex::new(LocalState::default()),
        })
    }
}

impl LocalWormBackend {
    /// Seal the final tail of receipts for a revoked lease (at most once).
    pub fn close_revoked_epoch(
        &self,
        lease_id: &str,
        merkle_root: &str,
        receipt_count: u32,
        last_receipt_hash: &str,
        timestamp_ms: u64,
    ) -> Result<EpochAnchor, BackendError> {
        let mut st = self.state.lock().unwrap();
        let (prev_epoch_count, prev_root, prev_receipt_count) = {
            let eps = st.epochs.get(lease_id);
            let count = eps.map(|v| v.len() as u64).unwrap_or(0);
            let last_root = eps
                .and_then(|v| v.last())
                .map(|e| e.merkle_root.clone())
                .unwrap_or_else(|| GENESIS_HASH.to_string());
            let last_rc = eps
                .and_then(|v| v.last())
                .map(|e| e.receipt_count)
                .unwrap_or(0);
            (count, last_root, last_rc)
        };
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !rec.revoked {
            return Err(BackendError::Protocol("lease is not revoked".into()));
        }
        if rec.closed {
            return Err(BackendError::Protocol("revoked epoch already anchored".into()));
        }
        if merkle_root.is_empty() || last_receipt_hash.is_empty() {
            return Err(BackendError::Protocol(
                "empty merkle_root or last_receipt_hash".into(),
            ));
        }
        if (receipt_count as u64) < prev_receipt_count {
            return Err(BackendError::Protocol("receipt_count regression".into()));
        }
        let hb_seq = rec.last_heartbeat_seq.max(1);
        rec.last_heartbeat_seq = hb_seq;
        rec.closed = true;
        rec.closed_at_ms = Some(timestamp_ms);

        let anchor = EpochAnchor {
            lease_id: lease_id.to_string(),
            epoch_index: prev_epoch_count,
            merkle_root: merkle_root.to_string(),
            prev_root,
            receipt_count: receipt_count as u64,
            heartbeat_seq: hb_seq,
            timestamp_ms,
            consistency_proof: None,
            sth: None,
        };
        st.epochs
            .entry(lease_id.to_string())
            .or_default()
            .push(anchor.clone());
        append_jsonl(
            &self.dir.join("anchors.jsonl"),
            &json!({"op": "close_revoked_epoch", "last_receipt_hash": last_receipt_hash, "epoch": anchor}),
        )?;
        Ok(anchor)
    }
}

impl AnchorBackend for LocalWormBackend {
    fn name(&self) -> &str {
        "local_worm"
    }

    fn register_lease(&self, lease: &TaskLease, now_ms: u64) -> Result<LeaseRecord, BackendError> {
        let mut st = self.state.lock().unwrap();
        if st.leases.contains_key(&lease.lease_id) {
            return Err(BackendError::LeaseAlreadyExists(lease.lease_id.clone()));
        }
        let rec = LeaseRecord {
            lease_id: lease.lease_id.clone(),
            lease_hash: lease
                .lease_hash()
                .map_err(|e| BackendError::Protocol(e.to_string()))?,
            issuer_pubkey: lease.issuer_pubkey.clone(),
            issued_at_ms: lease.issued_at_ms,
            expires_at_ms: lease.expires_at_ms,
            heartbeat_interval_ms: lease.heartbeat_interval_ms,
            grace_period_ms: lease.grace_period_ms,
            registered_at_ms: now_ms,
            last_heartbeat_at_ms: now_ms,
            last_heartbeat_seq: 0,
            revoked: false,
            revocation_reason: String::new(),
            revoked_at_ms: None,
            closed: false,
            closed_at_ms: None,
        };
        st.leases.insert(lease.lease_id.clone(), rec.clone());
        st.epochs.insert(lease.lease_id.clone(), Vec::new());
        append_jsonl(&self.dir.join("worm.jsonl"), &json!({"op": "register", "record": rec}))?;
        Ok(rec)
    }

    fn record_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !check_record_active(rec, timestamp_ms) {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        if heartbeat_seq <= rec.last_heartbeat_seq {
            return Err(BackendError::Protocol("heartbeat_seq must be strictly monotonic".into()));
        }
        rec.last_heartbeat_seq = heartbeat_seq;
        rec.last_heartbeat_at_ms = timestamp_ms;
        Ok(())
    }

    fn ping_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        self.record_heartbeat(lease_id, heartbeat_seq, timestamp_ms)
    }

    fn anchor_epoch(&self, req: AnchorEpochRequest) -> Result<EpochAnchor, BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get(&req.lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(req.lease_id.clone()))?;
        if !check_record_active(rec, req.timestamp_ms) {
            return Err(BackendError::LeaseNotActive(req.lease_id.clone()));
        }
        let existing = st.epochs.get(&req.lease_id).cloned().unwrap_or_default();
        let last_ep_hb = existing.last().map(|e| e.heartbeat_seq).unwrap_or(0);
        if req.heartbeat_seq <= last_ep_hb {
            return Err(BackendError::Protocol("heartbeat_seq must be strictly monotonic".into()));
        }
        if req.epoch_index != existing.len() as u64 {
            return Err(BackendError::Protocol("non-monotonic epoch_index".into()));
        }
        let expected_prev = existing
            .last()
            .map(|e| e.merkle_root.as_str())
            .unwrap_or(GENESIS_HASH);
        if req.prev_root != expected_prev {
            return Err(BackendError::Protocol("prev_root mismatch".into()));
        }
        if let Some(last) = existing.last() {
            if req.receipt_count < last.receipt_count {
                return Err(BackendError::Protocol("receipt_count regression".into()));
            }
        }
        let rec_mut = st.leases.get_mut(&req.lease_id).unwrap();
        rec_mut.last_heartbeat_seq = req.heartbeat_seq;
        rec_mut.last_heartbeat_at_ms = req.timestamp_ms;

        let anchor = EpochAnchor {
            lease_id: req.lease_id.clone(),
            epoch_index: req.epoch_index,
            merkle_root: req.merkle_root,
            prev_root: req.prev_root,
            receipt_count: req.receipt_count,
            heartbeat_seq: req.heartbeat_seq,
            timestamp_ms: req.timestamp_ms,
            consistency_proof: req.consistency_proof,
            sth: None,
        };
        st.epochs
            .entry(req.lease_id)
            .or_default()
            .push(anchor.clone());
        append_jsonl(&self.dir.join("worm.jsonl"), &json!({"op": "anchor", "epoch": anchor}))?;
        Ok(anchor)
    }

    fn revoke_lease(
        &self,
        lease_id: &str,
        reason: &str,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if rec.revoked || rec.closed {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        rec.revoked = true;
        rec.revocation_reason = reason.to_string();
        rec.revoked_at_ms = Some(timestamp_ms);
        Ok(())
    }

    fn close_lease(
        &self,
        lease_id: &str,
        final_merkle_root: &str,
        final_receipt_count: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let last_epoch = st.epochs.get(lease_id).and_then(|v| v.last()).cloned();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !check_record_active(rec, timestamp_ms) {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        if let Some(last) = last_epoch {
            if last.merkle_root != final_merkle_root || last.receipt_count != final_receipt_count {
                return Err(BackendError::Protocol(
                    "final_merkle_root/count must match latest anchored epoch".into(),
                ));
            }
        }
        rec.closed = true;
        rec.closed_at_ms = Some(timestamp_ms);
        Ok(())
    }

    fn is_active(&self, lease_id: &str, now_ms: u64) -> Result<bool, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .leases
            .get(lease_id)
            .map(|r| check_record_active(r, now_ms))
            .unwrap_or(false))
    }

    fn get_epochs(&self, lease_id: &str) -> Result<Vec<EpochAnchor>, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st.epochs.get(lease_id).cloned().unwrap_or_default())
    }

    fn get_lease_record(&self, lease_id: &str) -> Result<Option<LeaseRecord>, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st.leases.get(lease_id).cloned())
    }
}

/// B2: Merkle Transparency Log backend (mandatory consistency proofs for epoch > 0, DOMAIN_STH).
pub struct TransparencyLogBackend {
    dir: PathBuf,
    log_signing_key: SigningKey,
    log_pubkey_hex: String,
    state: Mutex<LocalState>,
}

impl TransparencyLogBackend {
    pub fn new(dir: impl AsRef<Path>, log_signing_key: SigningKey) -> Result<Self, BackendError> {
        fs::create_dir_all(dir.as_ref())?;
        let log_pubkey_hex = hex::encode(log_signing_key.verifying_key().to_bytes());
        Ok(Self {
            dir: dir.as_ref().to_path_buf(),
            log_signing_key,
            log_pubkey_hex,
            state: Mutex::new(LocalState::default()),
        })
    }

    pub fn log_pubkey(&self) -> &str {
        &self.log_pubkey_hex
    }
}

impl AnchorBackend for TransparencyLogBackend {
    fn name(&self) -> &str {
        "transparency_log"
    }

    fn register_lease(&self, lease: &TaskLease, now_ms: u64) -> Result<LeaseRecord, BackendError> {
        let mut st = self.state.lock().unwrap();
        if st.leases.contains_key(&lease.lease_id) {
            return Err(BackendError::LeaseAlreadyExists(lease.lease_id.clone()));
        }
        let rec = LeaseRecord {
            lease_id: lease.lease_id.clone(),
            lease_hash: lease
                .lease_hash()
                .map_err(|e| BackendError::Protocol(e.to_string()))?,
            issuer_pubkey: lease.issuer_pubkey.clone(),
            issued_at_ms: lease.issued_at_ms,
            expires_at_ms: lease.expires_at_ms,
            heartbeat_interval_ms: lease.heartbeat_interval_ms,
            grace_period_ms: lease.grace_period_ms,
            registered_at_ms: now_ms,
            last_heartbeat_at_ms: now_ms,
            last_heartbeat_seq: 0,
            revoked: false,
            revocation_reason: String::new(),
            revoked_at_ms: None,
            closed: false,
            closed_at_ms: None,
        };
        st.leases.insert(lease.lease_id.clone(), rec.clone());
        st.epochs.insert(lease.lease_id.clone(), Vec::new());
        append_jsonl(&self.dir.join("ct_log.jsonl"), &json!({"op": "register", "record": rec}))?;
        Ok(rec)
    }

    fn record_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !check_record_active(rec, timestamp_ms) {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        if heartbeat_seq <= rec.last_heartbeat_seq {
            return Err(BackendError::Protocol("heartbeat_seq must be strictly monotonic".into()));
        }
        rec.last_heartbeat_seq = heartbeat_seq;
        rec.last_heartbeat_at_ms = timestamp_ms;
        Ok(())
    }

    fn ping_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        self.record_heartbeat(lease_id, heartbeat_seq, timestamp_ms)
    }

    fn anchor_epoch(&self, req: AnchorEpochRequest) -> Result<EpochAnchor, BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get(&req.lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(req.lease_id.clone()))?;
        if !check_record_active(rec, req.timestamp_ms) {
            return Err(BackendError::LeaseNotActive(req.lease_id.clone()));
        }
        let existing = st.epochs.get(&req.lease_id).cloned().unwrap_or_default();
        let last_ep_hb = existing.last().map(|e| e.heartbeat_seq).unwrap_or(0);
        if req.heartbeat_seq <= last_ep_hb {
            return Err(BackendError::Protocol("heartbeat_seq must be strictly monotonic".into()));
        }
        if req.epoch_index != existing.len() as u64 {
            return Err(BackendError::Protocol("non-monotonic epoch_index".into()));
        }
        let expected_prev = existing
            .last()
            .map(|e| e.merkle_root.as_str())
            .unwrap_or(GENESIS_HASH);
        if req.prev_root != expected_prev {
            return Err(BackendError::Protocol("prev_root mismatch".into()));
        }
        // H-09: Consistency proof is MANDATORY for every epoch > 0 on B2
        if let Some(last) = existing.last() {
            if req.receipt_count < last.receipt_count {
                return Err(BackendError::Protocol("receipt_count regression".into()));
            }
            let Some(ref cp) = req.consistency_proof else {
                return Err(BackendError::Protocol(
                    "B2 requires consistency_proof for epoch > 0".into(),
                ));
            };
            if cp.first_size != last.receipt_count as usize
                || cp.second_size != req.receipt_count as usize
                || cp.first_root != last.merkle_root
                || cp.second_root != req.merkle_root
                || !verify_consistency_proof(cp)
            {
                return Err(BackendError::Protocol(
                    "invalid Merkle consistency proof".into(),
                ));
            }
        }

        let sth = SignedTreeHead::sign_new(
            req.lease_id.clone(),
            req.epoch_index,
            req.receipt_count,
            req.merkle_root.clone(),
            req.timestamp_ms,
            &self.log_signing_key,
        )?;

        let rec_mut = st.leases.get_mut(&req.lease_id).unwrap();
        rec_mut.last_heartbeat_seq = req.heartbeat_seq;
        rec_mut.last_heartbeat_at_ms = req.timestamp_ms;

        let anchor = EpochAnchor {
            lease_id: req.lease_id.clone(),
            epoch_index: req.epoch_index,
            merkle_root: req.merkle_root,
            prev_root: req.prev_root,
            receipt_count: req.receipt_count,
            heartbeat_seq: req.heartbeat_seq,
            timestamp_ms: req.timestamp_ms,
            consistency_proof: req.consistency_proof,
            sth: Some(sth),
        };
        st.epochs
            .entry(req.lease_id)
            .or_default()
            .push(anchor.clone());
        append_jsonl(&self.dir.join("ct_log.jsonl"), &json!({"op": "anchor", "epoch": anchor}))?;
        Ok(anchor)
    }

    fn revoke_lease(
        &self,
        lease_id: &str,
        reason: &str,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if rec.revoked || rec.closed {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        rec.revoked = true;
        rec.revocation_reason = reason.to_string();
        rec.revoked_at_ms = Some(timestamp_ms);
        Ok(())
    }

    fn close_lease(
        &self,
        lease_id: &str,
        final_merkle_root: &str,
        final_receipt_count: u64,
        timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        let last_epoch = st.epochs.get(lease_id).and_then(|v| v.last()).cloned();
        let rec = st
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| BackendError::LeaseNotFound(lease_id.to_string()))?;
        if !check_record_active(rec, timestamp_ms) {
            return Err(BackendError::LeaseNotActive(lease_id.to_string()));
        }
        if let Some(last) = last_epoch {
            if last.merkle_root != final_merkle_root || last.receipt_count != final_receipt_count {
                return Err(BackendError::Protocol(
                    "final_merkle_root/count must match latest anchored epoch".into(),
                ));
            }
        }
        rec.closed = true;
        rec.closed_at_ms = Some(timestamp_ms);
        Ok(())
    }

    fn is_active(&self, lease_id: &str, now_ms: u64) -> Result<bool, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .leases
            .get(lease_id)
            .map(|r| check_record_active(r, now_ms))
            .unwrap_or(false))
    }

    fn get_epochs(&self, lease_id: &str) -> Result<Vec<EpochAnchor>, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st.epochs.get(lease_id).cloned().unwrap_or_default())
    }

    fn get_lease_record(&self, lease_id: &str) -> Result<Option<LeaseRecord>, BackendError> {
        let st = self.state.lock().unwrap();
        Ok(st.leases.get(lease_id).cloned())
    }
}

// ============================================================================
// B3: EVM LeaseRegistry Backend (Minimal HTTP/1.1 JSON-RPC + ABI Codec)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasRecord {
    pub function: String,
    pub tx_hash: String,
    pub gas_used: u64,
    pub block_number: u64,
    pub lease_id: String,
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

fn fn_selector(sig: &str) -> [u8; 4] {
    let hash = keccak256(sig.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn pad_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn pad_usize(v: usize) -> [u8; 32] {
    pad_u64(v as u64)
}

fn decode_u64_word(word: &[u8]) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&word[24..32]);
    u64::from_be_bytes(arr)
}

pub fn lease_id_to_bytes32(lease_id: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(lease_id.as_bytes());
    h.finalize().into()
}

pub fn hex_or_hash_to_bytes32(value: &str) -> [u8; 32] {
    let cleaned = value.trim().strip_prefix("0x").unwrap_or(value.trim());
    if cleaned.is_empty() {
        return [0u8; 32];
    }
    if cleaned.len() == 64 {
        if let Ok(bytes) = hex::decode(cleaned) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                return arr;
            }
        }
    }
    let mut h = Sha256::new();
    h.update(value.as_bytes());
    h.finalize().into()
}

fn parse_http_host_port(url: &str) -> Result<(String, String), BackendError> {
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| BackendError::Rpc(format!("only http:// RPC supported: {url}")))?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    Ok((host_port.to_string(), path.to_string()))
}

fn json_rpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, BackendError> {
    let (host_port, path) = parse_http_host_port(rpc_url)?;
    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }))?;

    let mut stream = TcpStream::connect(&host_port)
        .map_err(|e| BackendError::Rpc(format!("connect {host_port} failed: {e}")))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    if !status_line.contains("200") {
        return Err(BackendError::Rpc(format!("HTTP error: {}", status_line.trim())));
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let mut resp_bytes = Vec::new();
    if chunked {
        loop {
            let mut sz_line = String::new();
            reader.read_line(&mut sz_line)?;
            let sz = usize::from_str_radix(sz_line.trim(), 16).unwrap_or(0);
            if sz == 0 {
                break;
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk)?;
            resp_bytes.extend_from_slice(&chunk);
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf);
        }
    } else if let Some(len) = content_length {
        resp_bytes.resize(len, 0);
        reader.read_exact(&mut resp_bytes)?;
    } else {
        reader.read_to_end(&mut resp_bytes)?;
    }

    let parsed: Value = serde_json::from_slice(&resp_bytes)?;
    if let Some(err) = parsed.get("error") {
        return Err(BackendError::Rpc(format!("JSON-RPC error: {err}")));
    }
    parsed
        .get("result")
        .cloned()
        .ok_or_else(|| BackendError::Rpc("missing JSON-RPC result".into()))
}

fn wait_for_receipt(rpc_url: &str, tx_hash: &str) -> Result<Value, BackendError> {
    for _ in 0..40 {
        let receipt = json_rpc_call(rpc_url, "eth_getTransactionReceipt", json!([tx_hash]))?;
        if receipt.is_object() {
            return Ok(receipt);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Err(BackendError::Rpc(format!("timed out waiting for receipt: {tx_hash}")))
}

fn parse_hex_u64(v: &Value) -> Result<u64, BackendError> {
    let s = v
        .as_str()
        .ok_or_else(|| BackendError::Rpc(format!("expected hex string, got {v}")))?;
    let clean = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(clean, 16)
        .map_err(|e| BackendError::Rpc(format!("invalid hex u64 '{s}': {e}")))
}

pub struct EvmLeaseRegistryBackend {
    rpc_url: String,
    contract_address: String,
    sender_address: String,
    tx_lock: Mutex<()>,
    gas_log: Mutex<Vec<GasRecord>>,
    issuer_pubkeys: Mutex<BTreeMap<String, String>>,
}

impl EvmLeaseRegistryBackend {
    pub fn deploy(
        rpc_url: &str,
        sender_address: &str,
        artifact_path: &Path,
    ) -> Result<(Self, GasRecord), BackendError> {
        let raw = fs::read_to_string(artifact_path)?;
        let art: Value = serde_json::from_str(&raw)?;
        let bytecode = art
            .get("bytecode")
            .and_then(|b| b.get("object").or(Some(b)))
            .and_then(Value::as_str)
            .ok_or_else(|| BackendError::Protocol("artifact missing bytecode".into()))?;
        let data = if bytecode.starts_with("0x") {
            bytecode.to_string()
        } else {
            format!("0x{bytecode}")
        };

        let tx_hash_val = json_rpc_call(
            rpc_url,
            "eth_sendTransaction",
            json!([{ "from": sender_address, "data": data, "gas": "0x4c4b40" }]),
        )?;
        let tx_hash = tx_hash_val
            .as_str()
            .ok_or_else(|| BackendError::Rpc("missing deploy tx_hash".into()))?
            .to_string();
        let receipt = wait_for_receipt(rpc_url, &tx_hash)?;
        let status = parse_hex_u64(
            receipt
                .get("status")
                .ok_or_else(|| BackendError::Rpc(format!("missing deploy status in receipt: {receipt}")))?,
        )?;
        if status != 1 {
            return Err(BackendError::Rpc("LeaseRegistry deploy reverted".into()));
        }
        let contract_address = receipt
            .get("contractAddress")
            .and_then(Value::as_str)
            .ok_or_else(|| BackendError::Rpc("missing contractAddress".into()))?
            .to_string();
        let gas_rec = GasRecord {
            function: "deploy".into(),
            tx_hash,
            gas_used: parse_hex_u64(&receipt["gasUsed"])?,
            block_number: parse_hex_u64(&receipt["blockNumber"])?,
            lease_id: String::new(),
        };

        let backend = Self {
            rpc_url: rpc_url.to_string(),
            contract_address,
            sender_address: sender_address.to_string(),
            tx_lock: Mutex::new(()),
            gas_log: Mutex::new(vec![gas_rec.clone()]),
            issuer_pubkeys: Mutex::new(BTreeMap::new()),
        };
        Ok((backend, gas_rec))
    }

    pub fn attach(rpc_url: &str, contract_address: &str, sender_address: &str) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            contract_address: contract_address.to_string(),
            sender_address: sender_address.to_string(),
            tx_lock: Mutex::new(()),
            gas_log: Mutex::new(Vec::new()),
            issuer_pubkeys: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn contract_address(&self) -> &str {
        &self.contract_address
    }

    pub fn gas_log(&self) -> Vec<GasRecord> {
        self.gas_log.lock().unwrap().clone()
    }

    pub fn chain_timestamp_s(&self) -> Result<u64, BackendError> {
        let block = json_rpc_call(&self.rpc_url, "eth_getBlockByNumber", json!(["latest", false]))?;
        parse_hex_u64(&block["timestamp"])
    }

    pub fn evm_increase_time_and_mine(&self, seconds: u64) -> Result<(), BackendError> {
        let _ = json_rpc_call(&self.rpc_url, "evm_increaseTime", json!([seconds]))?;
        let _ = json_rpc_call(&self.rpc_url, "evm_mine", json!([]))?;
        Ok(())
    }

    fn send_tx(
        &self,
        fn_name: &str,
        calldata: &[u8],
        lease_id: &str,
        from_override: Option<&str>,
    ) -> Result<GasRecord, BackendError> {
        let _guard = self.tx_lock.lock().unwrap();
        let from = from_override.unwrap_or(&self.sender_address);
        let nonce = json_rpc_call(
            &self.rpc_url,
            "eth_getTransactionCount",
            json!([from, "pending"]),
        )?;
        let tx_hash_val = json_rpc_call(
            &self.rpc_url,
            "eth_sendTransaction",
            json!([{
                "from": from,
                "to": self.contract_address,
                "nonce": nonce,
                "data": format!("0x{}", hex::encode(calldata)),
                "gas": "0x1e8480"
            }]),
        )?;
        let tx_hash = tx_hash_val
            .as_str()
            .ok_or_else(|| BackendError::Rpc("missing tx_hash".into()))?
            .to_string();
        let receipt = wait_for_receipt(&self.rpc_url, &tx_hash)?;
        let status = parse_hex_u64(&receipt["status"])?;
        if status != 1 {
            return Err(BackendError::Rpc(format!(
                "EVM tx reverted in {fn_name}: {tx_hash}"
            )));
        }
        let rec = GasRecord {
            function: fn_name.to_string(),
            tx_hash,
            gas_used: parse_hex_u64(&receipt["gasUsed"])?,
            block_number: parse_hex_u64(&receipt["blockNumber"])?,
            lease_id: lease_id.to_string(),
        };
        self.gas_log.lock().unwrap().push(rec.clone());
        Ok(rec)
    }

    fn eth_call(&self, calldata: &[u8]) -> Result<Vec<u8>, BackendError> {
        let res = json_rpc_call(
            &self.rpc_url,
            "eth_call",
            json!([{
                "to": self.contract_address,
                "data": format!("0x{}", hex::encode(calldata))
            }, "latest"]),
        )?;
        let s = res
            .as_str()
            .ok_or_else(|| BackendError::Rpc("eth_call returned non-string".into()))?;
        let clean = s.strip_prefix("0x").unwrap_or(s);
        Ok(hex::decode(clean)?)
    }

    pub fn close_revoked_epoch(
        &self,
        lease_id: &str,
        merkle_root: &str,
        receipt_count: u32,
        last_receipt_hash: &str,
    ) -> Result<GasRecord, BackendError> {
        let mut data = Vec::with_capacity(4 + 4 * 32);
        data.extend_from_slice(&fn_selector(
            "closeRevokedEpoch(bytes32,bytes32,uint32,bytes32)",
        ));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        data.extend_from_slice(&hex_or_hash_to_bytes32(merkle_root));
        data.extend_from_slice(&pad_u64(receipt_count as u64));
        data.extend_from_slice(&hex_or_hash_to_bytes32(last_receipt_hash));
        self.send_tx("closeRevokedEpoch", &data, lease_id, None)
    }

    pub fn permissionless_revoke(
        &self,
        lease_id: &str,
        reason: &str,
        outsider_address: &str,
    ) -> Result<GasRecord, BackendError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&fn_selector("revokeLease(bytes32,bytes32)"));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        data.extend_from_slice(&keccak256(reason.as_bytes()));
        self.send_tx("revokeLease", &data, lease_id, Some(outsider_address))
    }
}

impl AnchorBackend for EvmLeaseRegistryBackend {
    fn name(&self) -> &str {
        "evm_lease_registry"
    }

    fn register_lease(&self, lease: &TaskLease, _now_ms: u64) -> Result<LeaseRecord, BackendError> {
        let mut data = Vec::with_capacity(4 + 6 * 32);
        data.extend_from_slice(&fn_selector(
            "registerLease(bytes32,bytes32,bytes32,uint64,uint64,uint64)",
        ));
        data.extend_from_slice(&lease_id_to_bytes32(&lease.lease_id));
        let lh = lease
            .lease_hash()
            .map_err(|e| BackendError::Protocol(e.to_string()))?;
        data.extend_from_slice(&hex_or_hash_to_bytes32(&lh));
        data.extend_from_slice(&hex_or_hash_to_bytes32(&lease.workspace_template_hash));
        data.extend_from_slice(&pad_u64(lease.expires_at_ms / 1000));
        data.extend_from_slice(&pad_u64((lease.heartbeat_interval_ms / 1000).max(1)));
        data.extend_from_slice(&pad_u64(lease.grace_period_ms / 1000));

        self.send_tx("registerLease", &data, &lease.lease_id, None)?;
        self.issuer_pubkeys
            .lock()
            .unwrap()
            .insert(lease.lease_id.clone(), lease.issuer_pubkey.clone());
        self.get_lease_record(&lease.lease_id)?
            .ok_or_else(|| BackendError::LeaseNotFound(lease.lease_id.clone()))
    }

    fn record_heartbeat(
        &self,
        _lease_id: &str,
        _heartbeat_seq: u64,
        _timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        // Batched into anchorEpoch or pingHeartbeat on-chain.
        Ok(())
    }

    fn ping_heartbeat(
        &self,
        lease_id: &str,
        heartbeat_seq: u64,
        _timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&fn_selector("pingHeartbeat(bytes32,uint64)"));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        data.extend_from_slice(&pad_u64(heartbeat_seq));
        self.send_tx("pingHeartbeat", &data, lease_id, None)?;
        Ok(())
    }

    fn anchor_epoch(&self, req: AnchorEpochRequest) -> Result<EpochAnchor, BackendError> {
        let mut data = Vec::with_capacity(4 + 6 * 32);
        data.extend_from_slice(&fn_selector(
            "anchorEpoch(bytes32,uint64,bytes32,bytes32,uint64,uint64)",
        ));
        data.extend_from_slice(&lease_id_to_bytes32(&req.lease_id));
        data.extend_from_slice(&pad_u64(req.epoch_index));
        data.extend_from_slice(&hex_or_hash_to_bytes32(&req.merkle_root));
        let prev = if req.prev_root == GENESIS_HASH {
            [0u8; 32]
        } else {
            hex_or_hash_to_bytes32(&req.prev_root)
        };
        data.extend_from_slice(&prev);
        data.extend_from_slice(&pad_u64(req.receipt_count));
        data.extend_from_slice(&pad_u64(req.heartbeat_seq));

        self.send_tx("anchorEpoch", &data, &req.lease_id, None)?;

        let chain_ts_ms = self.chain_timestamp_s()? * 1000;
        Ok(EpochAnchor {
            lease_id: req.lease_id,
            epoch_index: req.epoch_index,
            merkle_root: req.merkle_root,
            prev_root: req.prev_root,
            receipt_count: req.receipt_count,
            heartbeat_seq: req.heartbeat_seq,
            timestamp_ms: if chain_ts_ms > 0 {
                chain_ts_ms
            } else {
                req.timestamp_ms
            },
            consistency_proof: req.consistency_proof,
            sth: None,
        })
    }

    fn revoke_lease(
        &self,
        lease_id: &str,
        reason: &str,
        _timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&fn_selector("revokeLease(bytes32,bytes32)"));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        data.extend_from_slice(&keccak256(reason.as_bytes()));
        self.send_tx("revokeLease", &data, lease_id, None)?;
        Ok(())
    }

    fn close_lease(
        &self,
        lease_id: &str,
        final_merkle_root: &str,
        final_receipt_count: u64,
        _timestamp_ms: u64,
    ) -> Result<(), BackendError> {
        let mut data = Vec::with_capacity(4 + 3 * 32);
        data.extend_from_slice(&fn_selector("closeLease(bytes32,bytes32,uint64)"));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        data.extend_from_slice(&hex_or_hash_to_bytes32(final_merkle_root));
        data.extend_from_slice(&pad_u64(final_receipt_count));
        self.send_tx("closeLease", &data, lease_id, None)?;
        Ok(())
    }

    fn is_active(&self, lease_id: &str, _now_ms: u64) -> Result<bool, BackendError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&fn_selector("isActive(bytes32)"));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        let out = self.eth_call(&data)?;
        if out.len() < 32 {
            return Err(BackendError::Rpc("short isActive response".into()));
        }
        Ok(out[31] != 0)
    }

    fn get_epochs(&self, lease_id: &str) -> Result<Vec<EpochAnchor>, BackendError> {
        let mut count_call = Vec::with_capacity(4 + 32);
        count_call.extend_from_slice(&fn_selector("getEpochCount(bytes32)"));
        count_call.extend_from_slice(&lease_id_to_bytes32(lease_id));
        let count_raw = self.eth_call(&count_call)?;
        if count_raw.len() < 32 {
            return Ok(Vec::new());
        }
        let total = decode_u64_word(&count_raw[..32]) as usize;
        let mut result = Vec::with_capacity(total);
        let page_size = 128usize;
        let mut offset = 0usize;
        while offset < total {
            let mut page_call = Vec::with_capacity(4 + 96);
            page_call.extend_from_slice(&fn_selector("getEpochs(bytes32,uint256,uint256)"));
            page_call.extend_from_slice(&lease_id_to_bytes32(lease_id));
            page_call.extend_from_slice(&pad_usize(offset));
            page_call.extend_from_slice(&pad_usize(page_size));
            let raw = self.eth_call(&page_call)?;
            if raw.len() < 64 {
                break;
            }
            let array_offset = decode_u64_word(&raw[0..32]) as usize;
            let len = decode_u64_word(&raw[array_offset..array_offset + 32]) as usize;
            if len == 0 {
                break;
            }
            let mut pos = array_offset + 32;
            for _ in 0..len {
                if pos + 6 * 32 > raw.len() {
                    break;
                }
                let epoch_index = decode_u64_word(&raw[pos..pos + 32]);
                let merkle_root = hex::encode(&raw[pos + 32..pos + 64]);
                let prev_root = hex::encode(&raw[pos + 64..pos + 96]);
                let receipt_count = decode_u64_word(&raw[pos + 96..pos + 128]);
                let heartbeat_seq = decode_u64_word(&raw[pos + 128..pos + 160]);
                let anchored_at_s = decode_u64_word(&raw[pos + 160..pos + 192]);
                result.push(EpochAnchor {
                    lease_id: lease_id.to_string(),
                    epoch_index,
                    merkle_root,
                    prev_root,
                    receipt_count,
                    heartbeat_seq,
                    timestamp_ms: anchored_at_s * 1000,
                    consistency_proof: None,
                    sth: None,
                });
                pos += 6 * 32;
            }
            offset += len;
        }
        Ok(result)
    }

    fn get_lease_record(&self, lease_id: &str) -> Result<Option<LeaseRecord>, BackendError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&fn_selector("getLease(bytes32)"));
        data.extend_from_slice(&lease_id_to_bytes32(lease_id));
        let raw = self.eth_call(&data)?;
        if raw.len() < 17 * 32 {
            return Err(BackendError::Rpc("short getLease response".into()));
        }
        let exists = raw[11 * 32 + 31] != 0;
        if !exists {
            return Ok(None);
        }
        let lease_hash = hex::encode(&raw[0..32]);
        let registered_at_s = decode_u64_word(&raw[3 * 32..4 * 32]);
        let expires_at_s = decode_u64_word(&raw[4 * 32..5 * 32]);
        let hb_interval_s = decode_u64_word(&raw[5 * 32..6 * 32]);
        let grace_s = decode_u64_word(&raw[6 * 32..7 * 32]);
        let last_hb_at_s = decode_u64_word(&raw[7 * 32..8 * 32]);
        let last_hb_seq = decode_u64_word(&raw[8 * 32..9 * 32]);
        let revoked = raw[12 * 32 + 31] != 0;
        let closed = raw[13 * 32 + 31] != 0;
        let reason_hash = hex::encode(&raw[14 * 32..15 * 32]);
        let revoked_at_s = decode_u64_word(&raw[15 * 32..16 * 32]);
        let closed_at_s = decode_u64_word(&raw[16 * 32..17 * 32]);

        let issuer_pubkey = self
            .issuer_pubkeys
            .lock()
            .unwrap()
            .get(lease_id)
            .cloned()
            .unwrap_or_default();

        Ok(Some(LeaseRecord {
            lease_id: lease_id.to_string(),
            lease_hash,
            issuer_pubkey,
            issued_at_ms: registered_at_s * 1000,
            expires_at_ms: expires_at_s * 1000,
            heartbeat_interval_ms: hb_interval_s * 1000,
            grace_period_ms: grace_s * 1000,
            registered_at_ms: registered_at_s * 1000,
            last_heartbeat_at_ms: last_hb_at_s * 1000,
            last_heartbeat_seq: last_hb_seq,
            revoked,
            revocation_reason: if revoked { reason_hash } else { String::new() },
            revoked_at_ms: if revoked_at_s > 0 {
                Some(revoked_at_s * 1000)
            } else {
                None
            },
            closed,
            closed_at_ms: if closed_at_s > 0 {
                Some(closed_at_s * 1000)
            } else {
                None
            },
        }))
    }
}
