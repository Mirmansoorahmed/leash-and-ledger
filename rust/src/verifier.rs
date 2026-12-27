//! Hardened Independent Verifier (closes C-03, C-04, H-03, H-04, H-09):
//! - Requires valid backend registration & matching lease_hash (C-03)
//! - Verifies B2 STHs strictly against pinned trusted_log_pubkeys & mandatory consistency proofs (C-03, H-09)
//! - Checks every ALLOW receipt against lease.allowed_tools, max_calls, and [issued_at_ms, expires_at_ms] (H-09)
//! - Checks 1-indexed heartbeats, start/inter/tail liveness boundaries, and last_hb.seq >= last_epoch.heartbeat_seq (H-03)
//! - Enforces mandatory expected AAD on AEAD decryption and requires signed ErasureRecord for any missing key (H-04)

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backends::AnchorBackend;
use crate::crypto::{decrypt_payload, ErasureRecord, KeyStore};
use crate::lease::{canonical_json, normalize_scope_path, sha256_hex, TaskLease};
use crate::ledger::{
    fold_taint_root, verify_consistency_proof, Decision, EventKind, Heartbeat, MerkleTree,
    Receipt, GENESIS_HASH,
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

    // 3. Verify receipt chain, signatures, policy compliance (H-09), rolling taint root,
    //    and full Ed25519 ApprovalToken cryptographic verification + single-use nonce uniqueness.
    let mut prev_hash = GENESIS_HASH.to_string();
    let mut allowed_calls: u64 = 0;
    let mut has_lifecycle_close = false;
    let mut expected_tainted = false;
    let mut expected_taint_root = GENESIS_HASH.to_string();
    let mut seen_approval_nonces: HashSet<String> = HashSet::new();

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

        // Best-effort payload decryption for cryptographic taint & approval binding checks
        // (Step 6 independently enforces mandatory AEAD/AAD & ErasureRecord checks).
        let decrypted_payload: Option<Value> = p
            .keystore
            .and_then(|ks| ks.get_key(&r.encrypted_payload.key_id))
            .and_then(|key| {
                let expected_aad = format!("{}:{}", lease_id, r.seq);
                decrypt_payload(&r.encrypted_payload, key, &expected_aad).ok()
            })
            .and_then(|pt| serde_json::from_slice(&pt).ok());

        // H-09: Enforce policy, timestamp bounds, rolling taint root, and ApprovalToken signatures
        match &r.event {
            EventKind::ToolCall {
                tool_name,
                decision: Decision::Allow,
                reason,
            } => {
                // 3a. Recompute rolling taint_root_hash across allowed read/list/hash receipts
                if matches!(tool_name.as_str(), "read_file" | "list_dir" | "compute_hash") {
                    let mut folded_this_receipt = false;
                    if let Some(ref payload) = decrypted_payload {
                        let args = payload.get("args").unwrap_or(&Value::Null);
                        let res = payload.get("result").unwrap_or(&Value::Null);
                        let raw_path = args.get("path").and_then(Value::as_str).unwrap_or("");
                        let effective_path = if tool_name == "list_dir" && raw_path.is_empty() {
                            "."
                        } else {
                            raw_path
                        };
                        if p.lease.is_untrusted_read_path(effective_path).unwrap_or(false) {
                            let norm_path = normalize_scope_path(effective_path)
                                .map(|v| v.join("/"))
                                .unwrap_or_else(|_| effective_path.to_string());
                            let expected_src_sha = match tool_name.as_str() {
                                "read_file" => sha256_hex(
                                    res.get("content")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .as_bytes(),
                                ),
                                "list_dir" => {
                                    let entries_val = res.get("entries").unwrap_or(&Value::Null);
                                    let canon = canonical_json(entries_val).unwrap_or_default();
                                    sha256_hex(canon.as_bytes())
                                }
                                "compute_hash" => res
                                    .get("sha256")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                                _ => String::new(),
                            };
                            expected_taint_root = fold_taint_root(
                                &expected_taint_root,
                                &norm_path,
                                &expected_src_sha,
                            );
                            expected_tainted = true;
                            folded_this_receipt = true;

                            match &r.taint {
                                Some(tm)
                                    if tm.session_tainted
                                        && tm.taint_root_hash == expected_taint_root
                                        && tm.taint_source_path.as_deref()
                                            == Some(norm_path.as_str())
                                        && tm.taint_source_sha256.as_deref()
                                            == Some(expected_src_sha.as_str()) => {}
                                _ => {
                                    details.push(format!(
                                        "receipt {idx} untrusted {tool_name} taint metadata or rolling taint_root_hash mismatch"
                                    ));
                                    return make(Verdict::Tampered, idx, 0, 0, 0, details);
                                }
                            }
                        }
                    } else if let Some(ref tm) = r.taint {
                        if let (Some(ref src_path), Some(ref src_sha)) =
                            (&tm.taint_source_path, &tm.taint_source_sha256)
                        {
                            expected_taint_root =
                                fold_taint_root(&expected_taint_root, src_path, src_sha);
                            expected_tainted = true;
                            folded_this_receipt = true;
                            if !tm.session_tainted || tm.taint_root_hash != expected_taint_root {
                                details.push(format!(
                                    "receipt {idx} rolling taint_root_hash mismatch (erased payload)"
                                ));
                                return make(Verdict::Tampered, idx, 0, 0, 0, details);
                            }
                        }
                    }

                    if !folded_this_receipt {
                        match &r.taint {
                            Some(tm) => {
                                if tm.session_tainted != expected_tainted
                                    || tm.taint_root_hash != expected_taint_root
                                {
                                    details.push(format!(
                                        "receipt {idx} taint state/root mismatch: expected ({expected_tainted}, {expected_taint_root})"
                                    ));
                                    return make(Verdict::Tampered, idx, 0, 0, 0, details);
                                }
                            }
                            None if expected_tainted => {
                                details.push(format!(
                                    "receipt {idx} missing taint metadata while session is tainted"
                                ));
                                return make(Verdict::Tampered, idx, 0, 0, 0, details);
                            }
                            None => {}
                        }
                    }
                } else {
                    // For write_file or other allowed tools, verify taint continuity first
                    match &r.taint {
                        Some(tm) => {
                            if tm.session_tainted != expected_tainted
                                || tm.taint_root_hash != expected_taint_root
                            {
                                details.push(format!(
                                    "receipt {idx} taint state/root mismatch: expected ({expected_tainted}, {expected_taint_root})"
                                ));
                                return make(Verdict::Tampered, idx, 0, 0, 0, details);
                            }
                        }
                        None if expected_tainted => {
                            details.push(format!(
                                "receipt {idx} missing taint metadata while session is tainted"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                        None => {}
                    }
                }

                // 3b. Cryptographic ApprovalToken verification for tainted guarded writes
                let write_args = decrypted_payload
                    .as_ref()
                    .and_then(|v| v.get("args"));
                let write_path_opt = write_args
                    .and_then(|a| a.get("path"))
                    .and_then(Value::as_str);
                let is_guarded_write = tool_name == "write_file"
                    && write_path_opt
                        .map(|wp| p.lease.is_guarded_write_path(wp).unwrap_or(false))
                        .unwrap_or(false);
                let requires_approval =
                    (expected_tainted && is_guarded_write) || reason == "ok_approved";

                if requires_approval {
                    let approver_pk = match p.lease.approver_pubkey_hex.as_deref() {
                        Some(pk) => pk,
                        None => {
                            details.push(format!(
                                "receipt {idx} requires ApprovalToken but lease has no approver_pubkey_hex"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                    };
                    let tm = match &r.taint {
                        Some(t) if t.session_tainted => t,
                        _ => {
                            details.push(format!(
                                "receipt {idx} tainted/approved write missing tainted TaintMetadata"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                    };
                    let token = match &tm.approval_token {
                        Some(tok) => tok,
                        None => {
                            details.push(format!(
                                "receipt {idx} missing full ApprovalToken in TaintMetadata"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                    };
                    let expected_tok_hash = match token.token_hash() {
                        Ok(h) => h,
                        Err(e) => {
                            details.push(format!(
                                "receipt {idx} ApprovalToken canonical hash error: {e}"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                    };
                    if tm.approval_token_hash.as_deref() != Some(expected_tok_hash.as_str()) {
                        details.push(format!(
                            "receipt {idx} approval_token_hash does not match embedded ApprovalToken"
                        ));
                        return make(Verdict::Tampered, idx, 0, 0, 0, details);
                    }
                    if tm.approval_nonce.as_deref() != Some(token.nonce.as_str()) {
                        details.push(format!(
                            "receipt {idx} approval_nonce does not match embedded ApprovalToken"
                        ));
                        return make(Verdict::Tampered, idx, 0, 0, 0, details);
                    }
                    if !seen_approval_nonces.insert(token.nonce.clone()) {
                        details.push(format!(
                            "receipt {idx} replayed ApprovalToken nonce '{}'",
                            token.nonce
                        ));
                        return make(Verdict::Tampered, idx, 0, 0, 0, details);
                    }
                    let (exp_path, exp_content_sha) = if let Some(args) = write_args {
                        let p_str = args.get("path").and_then(Value::as_str).unwrap_or("");
                        let c_str = args.get("content").and_then(Value::as_str).unwrap_or("");
                        (p_str.to_string(), sha256_hex(c_str.as_bytes()))
                    } else {
                        (token.path.clone(), token.content_sha256.clone())
                    };
                    if let Err(e) = token.verify(
                        approver_pk,
                        &lease_id,
                        tool_name,
                        &exp_path,
                        &exp_content_sha,
                        &expected_taint_root,
                        r.timestamp_ms,
                    ) {
                        details.push(format!(
                            "receipt {idx} ApprovalToken cryptographic verification failed: {e}"
                        ));
                        return make(Verdict::Tampered, idx, 0, 0, 0, details);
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
            } => {
                match &r.taint {
                    Some(tm) => {
                        if tm.session_tainted != expected_tainted
                            || tm.taint_root_hash != expected_taint_root
                        {
                            details.push(format!(
                                "receipt {idx} DENY taint state/root mismatch: expected ({expected_tainted}, {expected_taint_root})"
                            ));
                            return make(Verdict::Tampered, idx, 0, 0, 0, details);
                        }
                    }
                    None if expected_tainted => {
                        details.push(format!(
                            "receipt {idx} DENY missing taint metadata while session is tainted"
                        ));
                        return make(Verdict::Tampered, idx, 0, 0, 0, details);
                    }
                    None => {}
                }
            }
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
