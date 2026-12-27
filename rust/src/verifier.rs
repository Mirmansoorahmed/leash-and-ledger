//! Hardened Independent Verifier (closes C-03, C-04, H-03, H-04, H-09):
//! - Requires valid backend registration & matching lease_hash (C-03)
//! - Verifies B2 STHs strictly against pinned trusted_log_pubkeys & mandatory consistency proofs (C-03, H-09)
//! - Checks every ALLOW receipt against lease.allowed_tools, max_calls, and [issued_at_ms, expires_at_ms] (H-09)
//! - Checks 1-indexed heartbeats, start/inter/tail liveness boundaries, and last_hb.seq >= last_epoch.heartbeat_seq (H-03)
//! - Enforces mandatory expected AAD on AEAD decryption and requires signed ErasureRecord for any missing key (H-04)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::backends::AnchorBackend;
use crate::crypto::{decrypt_payload, ErasureRecord, KeyStore};
use crate::lease::TaskLease;
use crate::ledger::{
    verify_consistency_proof, Decision, EventKind, Heartbeat, MerkleTree, Receipt, GENESIS_HASH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Tampered,
    Gap,
    InvalidLease,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub verdict: Verdict,
    pub lease_id: String,
    pub receipts_verified: usize,
    pub heartbeats_verified: usize,
    pub epochs_verified: usize,
    pub erased_events: usize,
    pub details: Vec<String>,
}

pub struct VerifyParams<'a> {
    pub lease: &'a TaskLease,
    pub trusted_issuer_pubkeys: &'a [String],
    pub gateway_pubkey: &'a str,
    pub trusted_log_pubkeys: &'a [String],
    pub receipts: &'a [Receipt],
    pub heartbeats: &'a [Heartbeat],
    pub backend: &'a dyn AnchorBackend,
    pub keystore: Option<&'a KeyStore>,
    pub erasure_records: &'a [ErasureRecord],
    pub require_close_receipt: bool,
    pub evaluation_time_ms: Option<u64>,
}

pub fn verify_run(p: VerifyParams<'_>) -> VerificationReport {
    let mut details: Vec<String> = Vec::new();
    let lease_id = p.lease.lease_id.clone();

    let make = |verdict: Verdict,
                receipts_verified: usize,
                heartbeats_verified: usize,
                epochs_verified: usize,
                erased_events: usize,
                details: Vec<String>| VerificationReport {
        verdict,
        lease_id: lease_id.clone(),
        receipts_verified,
        heartbeats_verified,
        epochs_verified,
        erased_events,
        details,
    };

    // 1. Verify lease signature and parameters
    if let Err(e) = p.lease.verify(p.trusted_issuer_pubkeys, None) {
        details.push(format!("invalid lease: {e}"));
        return make(Verdict::InvalidLease, 0, 0, 0, 0, details);
    }
    let expected_lease_hash = match p.lease.lease_hash() {
        Ok(h) => h,
        Err(e) => {
            details.push(format!("lease hash error: {e}"));
            return make(Verdict::InvalidLease, 0, 0, 0, 0, details);
        }
    };

    // 2. C-03: Require lease to be registered on backend with matching lease_hash
    let record = match p.backend.get_lease_record(&lease_id) {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            details.push("lease is NOT registered on anchor backend (C-03)".into());
            return make(Verdict::Tampered, 0, 0, 0, 0, details);
        }
        Err(e) => {
            details.push(format!("backend get_lease_record failed: {e}"));
            return make(Verdict::Tampered, 0, 0, 0, 0, details);
        }
    };
    if !record.lease_hash.eq_ignore_ascii_case(&expected_lease_hash) {
        details.push(format!(
            "backend lease_hash mismatch: expected {expected_lease_hash}, got {}",
            record.lease_hash
        ));
        return make(Verdict::Tampered, 0, 0, 0, 0, details);
    }

    // 3. Verify receipt chain, signatures, and policy compliance (H-09)
    let mut prev_hash = GENESIS_HASH.to_string();
    let mut allowed_calls: u64 = 0;
    let mut has_lifecycle_close = false;
    for (idx, r) in p.receipts.iter().enumerate() {
        if r.lease_id != lease_id {
            details.push(format!("receipt {idx} lease_id mismatch"));
            return make(Verdict::Tampered, idx, 0, 0, 0, details);
        }
        if r.seq != idx as u64 {
            details.push(format!("receipt seq discontinuity at {idx}: got {}", r.seq));
            return make(Verdict::Tampered, idx, 0, 0, 0, details);
        }
        if r.prev_hash != prev_hash {
            details.push(format!("receipt {idx} prev_hash broken"));
            return make(Verdict::Tampered, idx, 0, 0, 0, details);
        }
        if let Err(e) = r.verify(p.gateway_pubkey) {
            details.push(format!("receipt {idx} signature/hash invalid: {e}"));
            return make(Verdict::Tampered, idx, 0, 0, 0, details);
        }
        // H-09: Enforce policy & timestamp bounds on ALLOW ToolCalls
        match &r.event {
            EventKind::ToolCall {
                tool_name,
                decision: Decision::Allow,
                reason,
            } => {
                if reason == "ok_approved" {
                    match &r.taint {
                        Some(tm)
                            if tm.session_tainted
                                && !tm.taint_root_hash.is_empty()
                                && tm.approval_token_hash.as_deref().is_some_and(|h| !h.is_empty())
                                && tm.approval_nonce.as_deref().is_some_and(|n| !n.is_empty()) => {}
                        _ => {
                            details.push(format!(
                                "receipt {idx} ok_approved missing cryptographic taint/approval metadata"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                    }
                }
                if !p.lease.is_tool_allowed(tool_name) {
                    details.push(format!(
                        "receipt {idx} ALLOW for disallowed tool '{tool_name}' (H-09)"
                    ));
                    return make(Verdict::Tampered, idx, 0, 0, 0, details);
                }
                if r.timestamp_ms < p.lease.issued_at_ms || r.timestamp_ms > p.lease.expires_at_ms {
                    details.push(format!(
                        "receipt {idx} ALLOW outside lease validity window (H-09)"
                    ));
                    return make(Verdict::Tampered, idx, 0, 0, 0, details);
                }
                allowed_calls += 1;
                if allowed_calls > p.lease.max_calls {
                    details.push(format!(
                        "receipt {idx} ALLOW exceeds lease.max_calls ({} > {}) (H-09)",
                        allowed_calls, p.lease.max_calls
                    ));
                    return make(Verdict::Tampered, idx, 0, 0, 0, details);
                }
            }
            EventKind::ToolCall {
                decision: Decision::Deny,
                ..
            } => {}
            EventKind::LifecycleClose { .. } => {
                if idx + 1 != p.receipts.len() {
                    details.push("LifecycleClose receipt is not the final receipt".into());
                    return make(Verdict::Tampered, idx, 0, 0, 0, details);
                }
                has_lifecycle_close = true;
            }
        }
        prev_hash = r.receipt_hash.clone();
    }

    // 4. Verify backend epoch anchors, Merkle roots, STHs (C-03), and consistency proofs (H-09)
    let epochs = match p.backend.get_epochs(&lease_id) {
        Ok(e) => e,
        Err(e) => {
            details.push(format!("backend get_epochs failed: {e}"));
            return make(Verdict::Tampered, p.receipts.len(), 0, 0, 0, details);
        }
    };
    let all_hashes: Vec<String> = p.receipts.iter().map(|r| r.receipt_hash.clone()).collect();
    let mut prev_root = GENESIS_HASH.to_string();
    let mut prev_count: u64 = 0;

    for (i, ep) in epochs.iter().enumerate() {
        if ep.epoch_index != i as u64 {
            details.push(format!("epoch index discontinuity at {i}"));
            return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
        }
        let expected_prev = if i == 0 && ep.prev_root == GENESIS_HASH {
            GENESIS_HASH.to_string()
        } else {
            prev_root.clone()
        };
        if ep.prev_root != expected_prev {
            details.push(format!("epoch {i} prev_root mismatch"));
            return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
        }
        if ep.receipt_count > p.receipts.len() as u64 {
            details.push(format!(
                "local receipts truncated: anchored {} > local {} (GAP)",
                ep.receipt_count,
                p.receipts.len()
            ));
            return make(Verdict::Gap, p.receipts.len(), 0, i, 0, details);
        }
        let sub_tree = MerkleTree::from_receipt_hashes(&all_hashes[..ep.receipt_count as usize]);
        if sub_tree.root_hex() != ep.merkle_root {
            details.push(format!("epoch {i} merkle_root mismatch against local receipts"));
            return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
        }

        // C-03: If STH present (or B2), strictly verify against pinned trusted_log_pubkeys!
        if let Some(ref sth) = ep.sth {
            if let Err(e) = sth.verify_pinned(p.trusted_log_pubkeys) {
                details.push(format!("epoch {i} STH verification failed (C-03): {e}"));
                return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
            }
            if sth.root_hash != ep.merkle_root || sth.tree_size != ep.receipt_count {
                details.push(format!("epoch {i} STH root/size mismatch"));
                return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
            }
        } else if p.backend.name() == "transparency_log" {
            details.push(format!("epoch {i} missing SignedTreeHead on B2"));
            return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
        }

        // H-09: Consistency proof mandatory on B2 for i > 0, and verified whenever present
        if i > 0 {
            if let Some(ref cp) = ep.consistency_proof {
                if cp.first_size != prev_count as usize
                    || cp.second_size != ep.receipt_count as usize
                    || cp.first_root != prev_root
                    || cp.second_root != ep.merkle_root
                    || !verify_consistency_proof(cp)
                {
                    details.push(format!("epoch {i} consistency proof invalid"));
                    return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
                }
            } else if p.backend.name() == "transparency_log" {
                details.push(format!("epoch {i} missing mandatory consistency proof (H-09)"));
                return make(Verdict::Tampered, p.receipts.len(), 0, i, 0, details);
            }
        }

        prev_root = ep.merkle_root.clone();
        prev_count = ep.receipt_count;
    }

    if let Some(last_ep) = epochs.last() {
        if last_ep.receipt_count < p.receipts.len() as u64 {
            details.push(format!(
                "unanchored trailing receipts: local {} > anchored {}",
                p.receipts.len(),
                last_ep.receipt_count
            ));
            return make(Verdict::Gap, p.receipts.len(), 0, epochs.len(), 0, details);
        }
    } else if !p.receipts.is_empty() {
        details.push("receipts exist locally but zero epochs anchored".into());
        return make(Verdict::Gap, p.receipts.len(), 0, 0, 0, details);
    }

    // 5. H-03: Verify 1-indexed heartbeats, start/inter/tail boundaries, and epoch heartbeat_seq
    let window = p.lease.liveness_window_ms();
    if p.heartbeats.is_empty() {
        details.push("no heartbeats present (GAP)".into());
        return make(Verdict::Gap, p.receipts.len(), 0, epochs.len(), 0, details);
    }
    let mut prev_hb_seq: u64 = 0;
    let mut prev_hb_ts: u64 = p.lease.issued_at_ms;
    for (idx, hb) in p.heartbeats.iter().enumerate() {
        if hb.lease_id != lease_id {
            details.push(format!("heartbeat {idx} lease_id mismatch"));
            return make(Verdict::Tampered, p.receipts.len(), idx, epochs.len(), 0, details);
        }
        if let Err(e) = hb.verify(p.gateway_pubkey) {
            details.push(format!("heartbeat {idx} invalid: {e}"));
            return make(Verdict::Tampered, p.receipts.len(), idx, epochs.len(), 0, details);
        }
        if hb.seq != prev_hb_seq + 1 {
            details.push(format!(
                "heartbeat seq gap at {idx}: expected {}, got {}",
                prev_hb_seq + 1,
                hb.seq
            ));
            return make(Verdict::Gap, p.receipts.len(), idx, epochs.len(), 0, details);
        }
        if hb.timestamp_ms.saturating_sub(prev_hb_ts) > window {
            details.push(format!(
                "heartbeat liveness gap at seq {}: delta {}ms > window {}ms (H-03)",
                hb.seq,
                hb.timestamp_ms.saturating_sub(prev_hb_ts),
                window
            ));
            return make(Verdict::Gap, p.receipts.len(), idx, epochs.len(), 0, details);
        }
        prev_hb_seq = hb.seq;
        prev_hb_ts = hb.timestamp_ms;
    }

    // Check heartbeat tail against last anchored epoch's heartbeat_seq (H-03)
    if let Some(last_ep) = epochs.last() {
        if prev_hb_seq < last_ep.heartbeat_seq {
            details.push(format!(
                "heartbeat tail truncated: local last_hb_seq {} < anchored {} (H-03)",
                prev_hb_seq, last_ep.heartbeat_seq
            ));
            return make(
                Verdict::Gap,
                p.receipts.len(),
                p.heartbeats.len(),
                epochs.len(),
                0,
                details,
            );
        }
    }

    // Check tail boundary against end_ts (close receipt, revocation, or evaluation_time_ms) (H-03)
    let end_ts = p
        .evaluation_time_ms
        .or_else(|| p.receipts.last().map(|r| r.timestamp_ms))
        .unwrap_or(prev_hb_ts);
    if end_ts.saturating_sub(prev_hb_ts) > window {
        details.push(format!(
            "heartbeat tail gap: end_ts - last_hb_ts = {}ms > window {}ms (H-03)",
            end_ts.saturating_sub(prev_hb_ts),
            window
        ));
        return make(
            Verdict::Gap,
            p.receipts.len(),
            p.heartbeats.len(),
            epochs.len(),
            0,
            details,
        );
    }

    // 6. C-04: Require EventKind::LifecycleClose when require_close_receipt is set
    if p.require_close_receipt && !has_lifecycle_close {
        details.push("missing signed LifecycleClose receipt (C-04)".into());
        return make(
            Verdict::Gap,
            p.receipts.len(),
            p.heartbeats.len(),
            epochs.len(),
            0,
            details,
        );
    }

    // 7. H-04: Verify encrypted payloads with mandatory AAD, and require signed ErasureRecord for missing keys
    let mut verified_erasures: BTreeMap<(String, u64), &ErasureRecord> = BTreeMap::new();
    for er in p.erasure_records {
        if er.lease_id == lease_id && er.verify(p.trusted_issuer_pubkeys).is_ok() {
            verified_erasures.insert((er.key_id.clone(), er.receipt_seq), er);
        }
    }
    if let Some(ks) = p.keystore {
        for er in ks.erasures() {
            if er.lease_id == lease_id && er.verify(p.trusted_issuer_pubkeys).is_ok() {
                verified_erasures.insert((er.key_id.clone(), er.receipt_seq), er);
            }
        }
    }

    let mut erased_events = 0usize;
    for r in p.receipts {
        let expected_aad = format!("{}:{}", lease_id, r.seq);
        let key_opt = p.keystore.and_then(|ks| ks.get_key(&r.encrypted_payload.key_id));
        match key_opt {
            Some(key) => {
                if let Err(e) = decrypt_payload(&r.encrypted_payload, key, &expected_aad) {
                    details.push(format!(
                        "receipt {} payload AEAD/commitment/AAD verification failed: {e}",
                        r.seq
                    ));
                    return make(
                        Verdict::Tampered,
                        p.receipts.len(),
                        p.heartbeats.len(),
                        epochs.len(),
                        erased_events,
                        details,
                    );
                }
            }
            None => {
                // H-04: Missing key is ONLY valid if backed by a verified signed ErasureRecord!
                if verified_erasures.contains_key(&(r.encrypted_payload.key_id.clone(), r.seq)) {
                    erased_events += 1;
                } else {
                    details.push(format!(
                        "receipt {} key '{}' missing without signed ErasureRecord (H-04)",
                        r.seq, r.encrypted_payload.key_id
                    ));
                    return make(
                        Verdict::Tampered,
                        p.receipts.len(),
                        p.heartbeats.len(),
                        epochs.len(),
                        erased_events,
                        details,
                    );
                }
            }
        }
    }

    make(
        Verdict::Pass,
        p.receipts.len(),
        p.heartbeats.len(),
        epochs.len(),
        erased_events,
        details,
    )
}
