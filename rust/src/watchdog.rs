//! Hardened Out-of-Band Watchdog & Anchor Daemon:
//! - Verifies lease.json signature against trusted_issuer_pubkeys before trusting intervals (H-05)
//! - Detects mid-run receipt truncation (receipts.len() < last_anchored_count) -> immediate revoke (H-05)
//! - Calls backend.ping_heartbeat() on idle leases when liveness margin < 0.5 * interval (M-03)
//! - Calls backend.close_lease() ONLY on verified EventKind::LifecycleClose (C-04)

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use serde::de::DeserializeOwned;
use thiserror::Error;

use crate::backends::{AnchorBackend, AnchorEpochRequest, EpochAnchor};
use crate::lease::{now_ms, TaskLease};
use crate::ledger::{EventKind, Heartbeat, MerkleTree, Receipt, GENESIS_HASH};

#[derive(Debug, Error)]
pub enum WatchdogError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("untrusted or tampered lease.json (H-05): {0}")]
    InvalidLease(String),
    #[error("backend error: {0}")]
    Backend(String),
}

#[derive(Debug, Clone)]
pub struct WatchdogTickResult {
    pub epoch_anchored: Option<EpochAnchor>,
    pub new_receipts_anchored: u64,
    pub pinged_heartbeat: bool,
    pub revoked: bool,
    pub revocation_reason: Option<String>,
    pub closed: bool,
}

pub struct WatchdogDaemon {
    ledger_dir: PathBuf,
    backend: Arc<dyn AnchorBackend>,
    trusted_issuer_pubkeys: Vec<String>,
    gateway_pubkey: String,
    auto_close: bool,
    last_anchored_count: u64,
    last_anchored_root: String,
    last_onchain_hb_seq: u64,
    last_onchain_hb_at_ms: u64,
    next_epoch_index: u64,
}

impl WatchdogDaemon {
    pub fn new(
        ledger_dir: PathBuf,
        backend: Arc<dyn AnchorBackend>,
        trusted_issuer_pubkeys: Vec<String>,
        gateway_pubkey: String,
        auto_close: bool,
    ) -> Self {
        Self {
            ledger_dir,
            backend,
            trusted_issuer_pubkeys,
            gateway_pubkey,
            auto_close,
            last_anchored_count: 0,
            last_anchored_root: GENESIS_HASH.to_string(),
            last_onchain_hb_seq: 0,
            last_onchain_hb_at_ms: 0,
            next_epoch_index: 0,
        }
    }

    pub fn tick(&mut self, now_override_ms: Option<u64>) -> Result<WatchdogTickResult, WatchdogError> {
        let now = now_override_ms.unwrap_or_else(now_ms);

        // H-05: Always load AND cryptographically verify lease.json against trusted_issuer_pubkeys
        let lease_raw = fs::read_to_string(self.ledger_dir.join("lease.json"))?;
        let lease: TaskLease = serde_json::from_str(&lease_raw)?;
        lease
            .verify(&self.trusted_issuer_pubkeys, None)
            .map_err(|e| WatchdogError::InvalidLease(e.to_string()))?;

        let receipts: Vec<Receipt> = load_jsonl(&self.ledger_dir.join("receipts.jsonl"))?;
        let heartbeats: Vec<Heartbeat> = load_jsonl(&self.ledger_dir.join("heartbeats.jsonl"))?;

        // H-05: Detect mid-run receipt truncation immediately -> revoke lease!
        if (receipts.len() as u64) < self.last_anchored_count {
            let reason = "RECEIPT_TRUNCATION_DETECTED";
            let _ = self.backend.revoke_lease(&lease.lease_id, reason, now);
            return Ok(WatchdogTickResult {
                epoch_anchored: None,
                new_receipts_anchored: 0,
                pinged_heartbeat: false,
                revoked: true,
                revocation_reason: Some(reason.into()),
                closed: false,
            });
        }

        // Verify all new receipts and heartbeats
        for r in &receipts {
            if r.verify(&self.gateway_pubkey).is_err() {
                let reason = "INVALID_RECEIPT_SIGNATURE";
                let _ = self.backend.revoke_lease(&lease.lease_id, reason, now);
                return Ok(WatchdogTickResult {
                    epoch_anchored: None,
                    new_receipts_anchored: 0,
                    pinged_heartbeat: false,
                    revoked: true,
                    revocation_reason: Some(reason.into()),
                    closed: false,
                });
            }
        }
        for hb in &heartbeats {
            if hb.verify(&self.gateway_pubkey).is_err() {
                let reason = "INVALID_HEARTBEAT_SIGNATURE";
                let _ = self.backend.revoke_lease(&lease.lease_id, reason, now);
                return Ok(WatchdogTickResult {
                    epoch_anchored: None,
                    new_receipts_anchored: 0,
                    pinged_heartbeat: false,
                    revoked: true,
                    revocation_reason: Some(reason.into()),
                    closed: false,
                });
            }
        }

        // Liveness check on verified heartbeats
        let liveness_window = lease.liveness_window_ms();
        let last_hb = heartbeats.last();
        let last_hb_ts = last_hb.map(|h| h.timestamp_ms).unwrap_or(lease.issued_at_ms);
        let last_hb_seq = last_hb.map(|h| h.seq).unwrap_or(0);

        if now > lease.expires_at_ms {
            let reason = "LEASE_EXPIRED";
            let _ = self.backend.revoke_lease(&lease.lease_id, reason, now);
            return Ok(WatchdogTickResult {
                epoch_anchored: None,
                new_receipts_anchored: 0,
                pinged_heartbeat: false,
                revoked: true,
                revocation_reason: Some(reason.into()),
                closed: false,
            });
        }
        if now.saturating_sub(last_hb_ts) > liveness_window {
            let reason = "HEARTBEAT_TIMEOUT";
            let _ = self.backend.revoke_lease(&lease.lease_id, reason, now);
            return Ok(WatchdogTickResult {
                epoch_anchored: None,
                new_receipts_anchored: 0,
                pinged_heartbeat: false,
                revoked: true,
                revocation_reason: Some(reason.into()),
                closed: false,
            });
        }

        let current_count = receipts.len() as u64;
        let new_count = current_count.saturating_sub(self.last_anchored_count);

        let mut anchored: Option<EpochAnchor> = None;
        let mut pinged = false;

        if new_count > 0 && last_hb_seq > self.last_onchain_hb_seq {
            let hashes: Vec<String> = receipts.iter().map(|r| r.receipt_hash.clone()).collect();
            let tree = MerkleTree::from_receipt_hashes(&hashes);
            let root = tree.root_hex();
            let cp = if self.next_epoch_index > 0 {
                Some(
                    tree.consistency_proof(self.last_anchored_count as usize)
                        .map_err(|e| WatchdogError::Backend(e.to_string()))?,
                )
            } else {
                None
            };

            let ep = self
                .backend
                .anchor_epoch(AnchorEpochRequest {
                    lease_id: lease.lease_id.clone(),
                    epoch_index: self.next_epoch_index,
                    merkle_root: root.clone(),
                    prev_root: self.last_anchored_root.clone(),
                    receipt_count: current_count,
                    heartbeat_seq: last_hb_seq,
                    timestamp_ms: now,
                    consistency_proof: cp,
                })
                .map_err(|e| WatchdogError::Backend(e.to_string()))?;

            self.last_anchored_count = current_count;
            self.last_anchored_root = root;
            self.last_onchain_hb_seq = last_hb_seq;
            self.last_onchain_hb_at_ms = now;
            self.next_epoch_index += 1;
            anchored = Some(ep);
        } else if new_count == 0 && last_hb_seq > self.last_onchain_hb_seq {
            // M-03: Refresh liveness for idle/thinking agent when margin < 0.5 * heartbeat_interval
            let base_ts = if self.last_onchain_hb_at_ms == 0 {
                lease.issued_at_ms
            } else {
                self.last_onchain_hb_at_ms
            };
            if now.saturating_sub(base_ts) >= lease.heartbeat_interval_ms / 2 {
                self.backend
                    .ping_heartbeat(&lease.lease_id, last_hb_seq, now)
                    .map_err(|e| WatchdogError::Backend(e.to_string()))?;
                self.last_onchain_hb_seq = last_hb_seq;
                self.last_onchain_hb_at_ms = now;
                pinged = true;
            }
        }

        // C-04: ONLY close on a verified EventKind::LifecycleClose receipt!
        let mut closed = false;
        if self.auto_close {
            if let Some(last_r) = receipts.last() {
                if matches!(last_r.event, EventKind::LifecycleClose { .. })
                    && self.last_anchored_count == current_count
                    && current_count > 0
                {
                    self.backend
                        .close_lease(
                            &lease.lease_id,
                            &self.last_anchored_root,
                            self.last_anchored_count,
                            now,
                        )
                        .map_err(|e| WatchdogError::Backend(e.to_string()))?;
                    closed = true;
                }
            }
        }

        Ok(WatchdogTickResult {
            epoch_anchored: anchored,
            new_receipts_anchored: if pinged { 0 } else { new_count },
            pinged_heartbeat: pinged,
            revoked: false,
            revocation_reason: None,
            closed,
        })
    }
}

pub fn load_jsonl<T: DeserializeOwned>(path: &PathBuf) -> Result<Vec<T>, WatchdogError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(serde_json::from_str(trimmed)?);
    }
    Ok(out)
}
