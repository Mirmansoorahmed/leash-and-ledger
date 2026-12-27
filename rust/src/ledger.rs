//! Hash-chained Receipts (with algebraic EventKind closing C-04), 1-indexed Heartbeats (L-02),
//! and RFC 6962 binary MerkleTree with sound consistency proofs (M-07).

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto::EncryptedPayload;
use crate::lease::{
    canonical_json, sha256_hex, sign_with_domain, verify_with_domain, ApprovalToken,
    DOMAIN_HEARTBEAT, DOMAIN_RECEIPT,
};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("canonical JSON error: {0}")]
    Json(String),
    #[error("signature error: {0}")]
    Signature(String),
    #[error("hash mismatch: {0}")]
    HashMismatch(String),
    #[error("merkle proof error: {0}")]
    Merkle(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Decision {
    Allow,
    Deny,
}

/// Algebraic event kind: an agent calling tool="run_closed" can ONLY produce ToolCall,
/// NEVER LifecycleClose (closes C-04 at the type level).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum EventKind {
    ToolCall {
        tool_name: String,
        decision: Decision,
        reason: String,
    },
    LifecycleClose {
        final_seq: u64,
    },
}

/// Deterministic rolling taint root update shared by Witness Gateway and Independent Verifier.
pub fn fold_taint_root(prev_root: &str, norm_path: &str, source_sha256: &str) -> String {
    let chain_input = format!("{prev_root}\0{norm_path}\0{source_sha256}");
    sha256_hex(chain_input.as_bytes())
}

/// Information-flow taint & human-approval audit metadata recorded inside signed receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintMetadata {
    pub session_tainted: bool,
    pub taint_root_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<ApprovalToken>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub seq: u64,
    pub lease_id: String,
    pub timestamp_ms: u64,
    pub event: EventKind,
    pub prev_hash: String,
    pub args_hash: String,
    pub result_hash: String,
    pub encrypted_payload: EncryptedPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<TaintMetadata>,
    pub receipt_hash: String,
    pub gateway_pubkey: String,
    pub signature: String,
}

impl Receipt {
    pub fn canonical_body(&self) -> Result<String, LedgerError> {
        let mut val =
            serde_json::to_value(self).map_err(|e| LedgerError::Json(e.to_string()))?;
        if let Value::Object(ref mut map) = val {
            map.remove("receipt_hash");
            map.remove("signature");
        }
        canonical_json(&val).map_err(|e| LedgerError::Json(e.to_string()))
    }

    pub fn finalize(mut self, sk: &SigningKey) -> Result<Self, LedgerError> {
        self.gateway_pubkey = hex::encode(sk.verifying_key().to_bytes());
        let body = self.canonical_body()?;
        self.receipt_hash = sha256_hex(body.as_bytes());
        self.signature = sign_with_domain(sk, DOMAIN_RECEIPT, self.receipt_hash.as_bytes());
        Ok(self)
    }

    pub fn verify(&self, expected_gateway_pubkey: &str) -> Result<(), LedgerError> {
        if !self
            .gateway_pubkey
            .eq_ignore_ascii_case(expected_gateway_pubkey)
        {
            return Err(LedgerError::Signature("gateway_pubkey mismatch".into()));
        }
        let body = self.canonical_body()?;
        let computed = sha256_hex(body.as_bytes());
        if computed != self.receipt_hash {
            return Err(LedgerError::HashMismatch(format!(
                "receipt seq {} hash mismatch",
                self.seq
            )));
        }
        verify_with_domain(
            expected_gateway_pubkey,
            DOMAIN_RECEIPT,
            self.receipt_hash.as_bytes(),
            &self.signature,
        )
        .map_err(|e| LedgerError::Signature(e.to_string()))
    }
}

/// 1-indexed signed heartbeat (L-02: seq starts at 1, never 0 or -1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub seq: u64,
    pub lease_id: String,
    pub timestamp_ms: u64,
    pub receipt_count: u64,
    pub latest_receipt_hash: String,
    pub gateway_pubkey: String,
    pub signature: String,
}

impl Heartbeat {
    pub fn canonical_body(&self) -> Result<String, LedgerError> {
        let mut val =
            serde_json::to_value(self).map_err(|e| LedgerError::Json(e.to_string()))?;
        if let Value::Object(ref mut map) = val {
            map.remove("signature");
        }
        canonical_json(&val).map_err(|e| LedgerError::Json(e.to_string()))
    }

    pub fn finalize(mut self, sk: &SigningKey) -> Result<Self, LedgerError> {
        self.gateway_pubkey = hex::encode(sk.verifying_key().to_bytes());
        let body = self.canonical_body()?;
        self.signature = sign_with_domain(sk, DOMAIN_HEARTBEAT, body.as_bytes());
        Ok(self)
    }

    pub fn verify(&self, expected_gateway_pubkey: &str) -> Result<(), LedgerError> {
        if self.seq == 0 {
            return Err(LedgerError::Signature(
                "heartbeat seq must be 1-indexed (>= 1)".into(),
            ));
        }
        if !self
            .gateway_pubkey
            .eq_ignore_ascii_case(expected_gateway_pubkey)
        {
            return Err(LedgerError::Signature(
                "heartbeat gateway_pubkey mismatch".into(),
            ));
        }
        let body = self.canonical_body()?;
        verify_with_domain(
            expected_gateway_pubkey,
            DOMAIN_HEARTBEAT,
            body.as_bytes(),
            &self.signature,
        )
        .map_err(|e| LedgerError::Signature(e.to_string()))
    }
}

pub fn empty_tree_root_hex() -> String {
    sha256_hex(b"")
}

pub fn merkle_leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => {
            let mut h = Sha256::new();
            h.update(b"");
            h.finalize().into()
        }
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let l = mth(&leaves[..k]);
            let r = mth(&leaves[k..]);
            merkle_node_hash(&l, &r)
        }
    }
}

fn subproof(m: usize, leaves: &[[u8; 32]], b: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        if b {
            Vec::new()
        } else {
            vec![mth(leaves)]
        }
    } else {
        let k = largest_power_of_two_less_than(n);
        if m <= k {
            let mut p = subproof(m, &leaves[..k], b);
            p.push(mth(&leaves[k..]));
            p
        } else {
            let mut p = subproof(m - k, &leaves[k..], false);
            p.push(mth(&leaves[..k]));
            p
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash: String,
    pub root: String,
    pub audit_path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleConsistencyProof {
    pub first_size: usize,
    pub second_size: usize,
    pub first_root: String,
    pub second_root: String,
    pub proof_nodes: Vec<String>,
}

pub struct MerkleTree {
    leaves: Vec<[u8; 32]>,
}

impl MerkleTree {
    pub fn from_receipt_hashes(hashes: &[String]) -> Self {
        let leaves = hashes
            .iter()
            .map(|h| merkle_leaf_hash(h.as_bytes()))
            .collect();
        Self { leaves }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn root_hex(&self) -> String {
        hex::encode(mth(&self.leaves))
    }

    pub fn inclusion_proof(&self, index: usize) -> Result<MerkleInclusionProof, LedgerError> {
        let n = self.leaves.len();
        if index >= n {
            return Err(LedgerError::Merkle("leaf index out of bounds".into()));
        }
        fn path_rec(idx: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
            let n = leaves.len();
            if n <= 1 {
                return Vec::new();
            }
            let k = largest_power_of_two_less_than(n);
            if idx < k {
                let mut p = path_rec(idx, &leaves[..k]);
                p.push(mth(&leaves[k..]));
                p
            } else {
                let mut p = path_rec(idx - k, &leaves[k..]);
                p.push(mth(&leaves[..k]));
                p
            }
        }
        let audit = path_rec(index, &self.leaves);
        Ok(MerkleInclusionProof {
            leaf_index: index,
            tree_size: n,
            leaf_hash: hex::encode(self.leaves[index]),
            root: self.root_hex(),
            audit_path: audit.into_iter().map(hex::encode).collect(),
        })
    }

    pub fn consistency_proof(&self, first_size: usize) -> Result<MerkleConsistencyProof, LedgerError> {
        let second_size = self.leaves.len();
        if first_size > second_size {
            return Err(LedgerError::Merkle("first_size > second_size".into()));
        }
        let first_root = hex::encode(mth(&self.leaves[..first_size]));
        let second_root = self.root_hex();
        let nodes = if first_size == 0 || first_size == second_size {
            Vec::new()
        } else {
            subproof(first_size, &self.leaves, true)
        };
        Ok(MerkleConsistencyProof {
            first_size,
            second_size,
            first_root,
            second_root,
            proof_nodes: nodes.into_iter().map(hex::encode).collect(),
        })
    }
}

pub fn verify_inclusion_proof(proof: &MerkleInclusionProof) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let Ok(leaf_vec) = hex::decode(&proof.leaf_hash) else {
        return false;
    };
    let Ok(mut hash): Result<[u8; 32], _> = leaf_vec.try_into() else {
        return false;
    };
    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    for sib_hex in &proof.audit_path {
        if sn == 0 {
            return false;
        }
        let Ok(sib_vec) = hex::decode(sib_hex) else {
            return false;
        };
        let Ok(sib): Result<[u8; 32], _> = sib_vec.try_into() else {
            return false;
        };
        if (fn_idx & 1) == 1 || fn_idx == sn {
            hash = merkle_node_hash(&sib, &hash);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            hash = merkle_node_hash(&hash, &sib);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    sn == 0 && hex::encode(hash) == proof.root
}

/// Sound RFC 6962 consistency proof verification (M-07: handles (0, 0) and equal sizes soundly).
pub fn verify_consistency_proof(proof: &MerkleConsistencyProof) -> bool {
    let first = proof.first_size;
    let second = proof.second_size;
    if first > second {
        return false;
    }
    let empty_root = empty_tree_root_hex();
    if first == second {
        if first == 0 && proof.second_root != empty_root {
            return false;
        }
        return proof.first_root == proof.second_root && proof.proof_nodes.is_empty();
    }
    if first == 0 {
        return proof.first_root == empty_root && proof.proof_nodes.is_empty();
    }
    if proof.proof_nodes.is_empty() {
        return false;
    }

    let mut nodes: Vec<[u8; 32]> = Vec::with_capacity(proof.proof_nodes.len());
    for h in &proof.proof_nodes {
        let Ok(v) = hex::decode(h) else {
            return false;
        };
        let Ok(arr): Result<[u8; 32], _> = v.try_into() else {
            return false;
        };
        nodes.push(arr);
    }

    let Ok(first_root_vec) = hex::decode(&proof.first_root) else {
        return false;
    };
    let Ok(first_root_arr): Result<[u8; 32], _> = first_root_vec.try_into() else {
        return false;
    };

    let mut idx = 0usize;
    let mut fn_idx = first - 1;
    let mut sn = second - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    let (mut fr, mut sr) = if first.is_power_of_two() {
        (first_root_arr, first_root_arr)
    } else {
        let n0 = nodes[0];
        idx = 1;
        (n0, n0)
    };

    for c in &nodes[idx..] {
        if sn == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = merkle_node_hash(c, &fr);
            sr = merkle_node_hash(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = merkle_node_hash(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    sn == 0 && hex::encode(fr) == proof.first_root && hex::encode(sr) == proof.second_root
}
