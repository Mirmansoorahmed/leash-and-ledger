//! Signed Task Lease with integer millisecond timestamps, domain-separated Ed25519 signatures,
//! and strict monotonic narrowing validation.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain separation prefixes (M-01) -- every Ed25519 signature binds its object type.
pub const DOMAIN_LEASE: &[u8] = b"WL-LEASE-V1\0";
pub const DOMAIN_RECEIPT: &[u8] = b"WL-RECEIPT-V1\0";
pub const DOMAIN_HEARTBEAT: &[u8] = b"WL-HEARTBEAT-V1\0";
pub const DOMAIN_STH: &[u8] = b"WL-STH-V1\0";
pub const DOMAIN_ERASURE: &[u8] = b"WL-ERASURE-V1\0";

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("invalid hex encoding: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid Ed25519 key or signature: {0}")]
    Crypto(String),
    #[error("canonical JSON error: {0}")]
    CanonicalJson(String),
    #[error("invalid lease parameter: {0}")]
    InvalidParam(String),
    #[error("lease narrowing violation: {0}")]
    NarrowingViolation(String),
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn generate_ed25519_keypair() -> (SigningKey, String) {
    let sk = SigningKey::generate(&mut OsRng);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    (sk, pk_hex)
}

pub fn sign_with_domain(sk: &SigningKey, domain: &[u8], payload: &[u8]) -> String {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    let sig: Signature = sk.sign(&msg);
    hex::encode(sig.to_bytes())
}

pub fn verify_with_domain(
    pubkey_hex: &str,
    domain: &[u8],
    payload: &[u8],
    sig_hex: &str,
) -> Result<(), LeaseError> {
    let pk_bytes = hex::decode(pubkey_hex)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| LeaseError::Crypto("pubkey must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| LeaseError::Crypto(format!("invalid verifying key: {e}")))?;

    let sig_bytes = hex::decode(sig_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LeaseError::Crypto("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);

    vk.verify(&msg, &sig)
        .map_err(|e| LeaseError::Crypto(format!("signature verification failed: {e}")))
}

/// Deterministic canonical JSON (sorted object keys, compact separators, rejects non-finite numbers).
pub fn canonical_json(value: &Value) -> Result<String, LeaseError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), LeaseError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(LeaseError::CanonicalJson("non-finite number".into()));
                }
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => {
            let encoded =
                serde_json::to_string(s).map_err(|e| LeaseError::CanonicalJson(e.to_string()))?;
            out.push_str(&encoded);
        }
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let encoded_k = serde_json::to_string(*k)
                    .map_err(|e| LeaseError::CanonicalJson(e.to_string()))?;
                out.push_str(&encoded_k);
                out.push(':');
                write_canonical(&map[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Normalize a lease path scope (must be relative or start with /workspace; rejects '..').
pub fn normalize_scope_path(raw: &str) -> Result<Vec<String>, LeaseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LeaseError::InvalidParam("empty path scope".into()));
    }
    if trimmed.contains('\0') {
        return Err(LeaseError::InvalidParam("null byte in path scope".into()));
    }
    let mut parts: Vec<String> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(LeaseError::InvalidParam(format!(
                "path traversal '..' forbidden in scope: {raw}"
            )));
        }
        parts.push(seg.to_string());
    }
    Ok(parts)
}

/// Returns true iff child path segments are equal to or strictly beneath parent path segments.
/// Prevents prefix-confusion bugs like /workspace/app matching /workspace/app_secret.
pub fn path_is_within_scope(parent: &[String], child: &[String]) -> bool {
    if parent.is_empty() {
        return true;
    }
    if child.len() < parent.len() {
        return false;
    }
    child[..parent.len()] == parent[..]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLease {
    pub lease_id: String,
    pub parent_lease_id: Option<String>,
    pub issuer_pubkey: String,
    pub agent_id: String,
    pub purpose: String,
    pub allowed_tools: Vec<String>,
    pub allowed_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_paths: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub max_calls: u64,
    #[serde(default = "default_max_denied_calls")]
    pub max_denied_calls: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub grace_period_ms: u64,
    pub workspace_template_hash: String,
    pub signature: String,
}

fn default_max_denied_calls() -> u64 {
    64
}

impl TaskLease {
    pub fn canonical_body(&self) -> Result<String, LeaseError> {
        let mut val =
            serde_json::to_value(self).map_err(|e| LeaseError::CanonicalJson(e.to_string()))?;
        if let Value::Object(ref mut map) = val {
            map.remove("signature");
        }
        canonical_json(&val)
    }

    pub fn lease_hash(&self) -> Result<String, LeaseError> {
        Ok(sha256_hex(self.canonical_body()?.as_bytes()))
    }

    pub fn sign(mut self, sk: &SigningKey) -> Result<Self, LeaseError> {
        self.issuer_pubkey = hex::encode(sk.verifying_key().to_bytes());
        let body = self.canonical_body()?;
        self.signature = sign_with_domain(sk, DOMAIN_LEASE, body.as_bytes());
        Ok(self)
    }

    /// Structural & cryptographic validation (H-06: integer u64 ms eliminates NaN/Inf).
    pub fn verify(
        &self,
        trusted_issuer_pubkeys: &[String],
        now_ms_opt: Option<u64>,
    ) -> Result<(), LeaseError> {
        if self.lease_id.trim().is_empty() {
            return Err(LeaseError::InvalidParam("lease_id is empty".into()));
        }
        if self.max_calls == 0 {
            return Err(LeaseError::InvalidParam("max_calls must be > 0".into()));
        }
        if self.max_denied_calls == 0 {
            return Err(LeaseError::InvalidParam(
                "max_denied_calls must be > 0".into(),
            ));
        }
        if self.heartbeat_interval_ms == 0 {
            return Err(LeaseError::InvalidParam(
                "heartbeat_interval_ms must be > 0".into(),
            ));
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(LeaseError::InvalidParam(
                "expires_at_ms must be > issued_at_ms".into(),
            ));
        }
        for p in &self.allowed_paths {
            normalize_scope_path(p)?;
        }
        for p in &self.read_paths {
            normalize_scope_path(p)?;
        }
        for p in &self.write_paths {
            normalize_scope_path(p)?;
        }
        if !trusted_issuer_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&self.issuer_pubkey))
        {
            return Err(LeaseError::Crypto("untrusted issuer_pubkey".into()));
        }
        let body = self.canonical_body()?;
        verify_with_domain(
            &self.issuer_pubkey,
            DOMAIN_LEASE,
            body.as_bytes(),
            &self.signature,
        )?;

        if let Some(now) = now_ms_opt {
            if now < self.issued_at_ms || now > self.expires_at_ms {
                return Err(LeaseError::InvalidParam(
                    "lease is outside [issued_at_ms, expires_at_ms]".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn effective_read_paths(&self) -> &[String] {
        if self.read_paths.is_empty() {
            &self.allowed_paths
        } else {
            &self.read_paths
        }
    }

    pub fn effective_write_paths(&self) -> &[String] {
        if self.write_paths.is_empty() {
            &self.allowed_paths
        } else {
            &self.write_paths
        }
    }

    fn check_path_against(scopes: &[String], rel_path: &str) -> Result<bool, LeaseError> {
        let target = normalize_scope_path(rel_path)?;
        if scopes.is_empty() {
            return Ok(false);
        }
        for scope in scopes {
            let parent = normalize_scope_path(scope)?;
            if path_is_within_scope(&parent, &target) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn is_path_allowed(&self, rel_path: &str) -> Result<bool, LeaseError> {
        Self::check_path_against(&self.allowed_paths, rel_path)
    }

    pub fn is_read_path_allowed(&self, rel_path: &str) -> Result<bool, LeaseError> {
        Self::check_path_against(self.effective_read_paths(), rel_path)
    }

    pub fn is_write_path_allowed(&self, rel_path: &str) -> Result<bool, LeaseError> {
        Self::check_path_against(self.effective_write_paths(), rel_path)
    }

    pub fn is_tool_allowed(&self, tool: &str) -> bool {
        self.allowed_tools.iter().any(|t| t == tool)
    }

    pub fn liveness_window_ms(&self) -> u64 {
        self.heartbeat_interval_ms.saturating_add(self.grace_period_ms)
    }
}

/// Strictly enforce monotonic narrowing from parent to child lease.
pub fn validate_narrowing(parent: &TaskLease, child: &TaskLease) -> Result<(), LeaseError> {
    if child.parent_lease_id.as_deref() != Some(parent.lease_id.as_str()) {
        return Err(LeaseError::NarrowingViolation(
            "child.parent_lease_id must equal parent.lease_id".into(),
        ));
    }

    let parent_tools: BTreeSet<&str> = parent.allowed_tools.iter().map(String::as_str).collect();
    for tool in &child.allowed_tools {
        if !parent_tools.contains(tool.as_str()) {
            return Err(LeaseError::NarrowingViolation(format!(
                "tool '{tool}' not permitted by parent lease"
            )));
        }
    }

    let parent_domains: BTreeSet<&str> = parent.allowed_domains.iter().map(String::as_str).collect();
    for dom in &child.allowed_domains {
        if !parent_domains.contains(dom.as_str()) {
            return Err(LeaseError::NarrowingViolation(format!(
                "domain '{dom}' not permitted by parent lease"
            )));
        }
    }

    let parent_scopes: Vec<Vec<String>> = parent
        .allowed_paths
        .iter()
        .map(|p| normalize_scope_path(p))
        .collect::<Result<_, _>>()?;
    for cp in &child.allowed_paths {
        let child_segs = normalize_scope_path(cp)?;
        let covered = parent_scopes
            .iter()
            .any(|ps| path_is_within_scope(ps, &child_segs));
        if !covered {
            return Err(LeaseError::NarrowingViolation(format!(
                "path '{cp}' widens parent allowed_paths"
            )));
        }
    }

    let parent_r_scopes: Vec<Vec<String>> = parent
        .effective_read_paths()
        .iter()
        .map(|p| normalize_scope_path(p))
        .collect::<Result<_, _>>()?;
    for cp in child.effective_read_paths() {
        let child_segs = normalize_scope_path(cp)?;
        if !parent_r_scopes.iter().any(|ps| path_is_within_scope(ps, &child_segs)) {
            return Err(LeaseError::NarrowingViolation(format!(
                "read_path '{cp}' widens parent read scope"
            )));
        }
    }
    let parent_w_scopes: Vec<Vec<String>> = parent
        .effective_write_paths()
        .iter()
        .map(|p| normalize_scope_path(p))
        .collect::<Result<_, _>>()?;
    for cp in child.effective_write_paths() {
        let child_segs = normalize_scope_path(cp)?;
        if !parent_w_scopes.iter().any(|ps| path_is_within_scope(ps, &child_segs)) {
            return Err(LeaseError::NarrowingViolation(format!(
                "write_path '{cp}' widens parent write scope"
            )));
        }
    }

    if child.max_calls == 0 || child.max_calls > parent.max_calls {
        return Err(LeaseError::NarrowingViolation(
            "child.max_calls must be in 1..=parent.max_calls".into(),
        ));
    }
    if child.max_denied_calls == 0 || child.max_denied_calls > parent.max_denied_calls {
        return Err(LeaseError::NarrowingViolation(
            "child.max_denied_calls must be in 1..=parent.max_denied_calls".into(),
        ));
    }
    if child.issued_at_ms < parent.issued_at_ms {
        return Err(LeaseError::NarrowingViolation(
            "child.issued_at_ms precedes parent.issued_at_ms".into(),
        ));
    }
    if child.expires_at_ms > parent.expires_at_ms || child.expires_at_ms <= child.issued_at_ms {
        return Err(LeaseError::NarrowingViolation(
            "child.expires_at_ms exceeds parent.expires_at_ms or <= issued_at_ms".into(),
        ));
    }
    if child.heartbeat_interval_ms == 0
        || child.heartbeat_interval_ms > parent.heartbeat_interval_ms
    {
        return Err(LeaseError::NarrowingViolation(
            "child.heartbeat_interval_ms widens parent".into(),
        ));
    }
    if child.grace_period_ms > parent.grace_period_ms {
        return Err(LeaseError::NarrowingViolation(
            "child.grace_period_ms widens parent".into(),
        ));
    }
    if !parent.workspace_template_hash.is_empty()
        && child.workspace_template_hash != parent.workspace_template_hash
    {
        return Err(LeaseError::NarrowingViolation(
            "child.workspace_template_hash mismatches parent".into(),
        ));
    }
    Ok(())
}
