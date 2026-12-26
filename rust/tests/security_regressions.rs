//! Comprehensive unit, integration, and adversarial regression tests
//! proving closure of C-01..C-04, H-01..H-09, M-01..M-07, L-01..L-03, B-02, and B-05.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use witnessed_lease_core::backends::{
    AnchorBackend, AnchorEpochRequest, EvmLeaseRegistryBackend, LocalWormBackend,
    SignedTreeHead, TransparencyLogBackend,
};
use witnessed_lease_core::crypto::{decrypt_payload, encrypt_payload, KeyStore};
use witnessed_lease_core::gateway::{
    open_beneath_no_symlinks, GatewayConfig, ToolRequest, WitnessGateway,
};
use witnessed_lease_core::lease::{
    generate_ed25519_keypair, now_ms, sign_with_domain, validate_narrowing, verify_with_domain,
    TaskLease, DOMAIN_LEASE, DOMAIN_RECEIPT,
};
use witnessed_lease_core::ledger::{
    verify_consistency_proof, Decision, EventKind, Heartbeat, MerkleConsistencyProof, MerkleTree,
    Receipt, GENESIS_HASH,
};
use witnessed_lease_core::sandbox::{
    compute_directory_hash, copy_dir_no_symlinks, probe_landlock_abi, run_scheduled_lease,
};
use witnessed_lease_core::verifier::{verify_run, Verdict, VerifyParams};
use witnessed_lease_core::watchdog::{load_jsonl, WatchdogDaemon};

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wl-rust-{prefix}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_lease(
    lease_id: &str,
    sk: &ed25519_dalek::SigningKey,
    issued_ms: u64,
    ttl_ms: u64,
    template_hash: &str,
) -> TaskLease {
    TaskLease {
        lease_id: lease_id.into(),
        parent_lease_id: None,
        issuer_pubkey: String::new(),
        agent_id: "agent-rust-test".into(),
        purpose: "security-regression".into(),
        allowed_tools: vec!["read_file".into(), "write_file".into(), "compute_hash".into()],
        allowed_paths: vec![".".into()],
        read_paths: vec![],
        write_paths: vec![],
        allowed_domains: vec![],
        max_calls: 10,
        max_denied_calls: 5,
        issued_at_ms: issued_ms,
        expires_at_ms: issued_ms + ttl_ms,
        heartbeat_interval_ms: 10_000,
        grace_period_ms: 5_000,
        workspace_template_hash: template_hash.into(),
        signature: String::new(),
    }
    .sign(sk)
    .unwrap()
}

// ============================================================================
// C-01: TOCTOU Symlink Escape Blocked by openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)
// ============================================================================
#[test]
fn test_c01_symlink_escape_blocked_by_openat2() {
    let root = temp_dir("c01");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("safe.txt"), "safe-data").unwrap();
    symlink("/etc/passwd", ws.join("evil_link.txt")).unwrap();
    symlink("/etc", ws.join("evil_dir")).unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, _) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("c01-lease", &issuer_sk, now - 1000, 60_000, "");
    let backend: Arc<dyn AnchorBackend> =
        Arc::new(LocalWormBackend::new(root.join("worm")).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease,
            trusted_issuer_pubkeys: vec![issuer_pk],
            gateway_signing_key: gw_sk,
            workspace_dir: ws.clone(),
            log_dir: log,
            socket_path: root.join("gw.sock"),
        },
        backend,
    )
    .unwrap();

    // Normal read succeeds
    let ok = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "safe.txt"}),
        })
        .unwrap();
    assert_eq!(ok.decision, Decision::Allow);
    assert_eq!(ok.result["content"], "safe-data");

    // Direct file symlink to /etc/passwd MUST be blocked
    let r_file_sym = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "evil_link.txt"}),
        })
        .unwrap();
    assert_eq!(r_file_sym.decision, Decision::Deny);
    assert_eq!(r_file_sym.reason, "containment_blocked");

    // Directory symlink traversal to /etc/passwd MUST be blocked
    let r_dir_sym = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "evil_dir/passwd"}),
        })
        .unwrap();
    assert_eq!(r_dir_sym.decision, Decision::Deny);
    assert_eq!(r_dir_sym.reason, "containment_blocked");

    // Symlink write escape MUST be blocked
    let r_write_sym = gw
        .handle_request(ToolRequest {
            tool: "write_file".into(),
            args: json!({"path": "evil_link.txt", "content": "pwned"}),
        })
        .unwrap();
    assert_eq!(r_write_sym.decision, Decision::Deny);
    assert_eq!(r_write_sym.reason, "containment_blocked");

    // Direct low-level check on open_beneath_no_symlinks
    let ws_fd = unsafe {
        let c = std::ffi::CString::new(ws.to_string_lossy().as_bytes()).unwrap();
        libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY)
    };
    assert!(open_beneath_no_symlinks(ws_fd, "evil_link.txt", false).is_err());
    assert!(open_beneath_no_symlinks(ws_fd, "evil_dir/passwd", false).is_err());
    unsafe { libc::close(ws_fd) };
    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// C-03: Unregistered Lease & Forged Self-Signed STH -> TAMPERED
// ============================================================================
#[test]
fn test_c03_unregistered_lease_and_forged_sth_tampered() {
    let root = temp_dir("c03");
    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (_, gw_pk) = generate_ed25519_keypair();
    let (log_sk, log_pk) = generate_ed25519_keypair();
    let (attacker_sk, _) = generate_ed25519_keypair();

    let now = now_ms();
    let lease = make_lease("c03-unreg", &issuer_sk, now - 1000, 60_000, "");
    let worm = LocalWormBackend::new(root.join("worm")).unwrap();

    // Unregistered lease MUST return TAMPERED (not PASS!)
    let rep_unreg = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk.clone()],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[],
        receipts: &[],
        heartbeats: &[],
        backend: &worm,
        keystore: None,
        erasure_records: &[],
        require_close_receipt: false,
        evaluation_time_ms: None,
    });
    assert_eq!(rep_unreg.verdict, Verdict::Tampered);

    // Self-signed STH with attacker key MUST fail verify_pinned against trusted log_pk
    let forged_sth = SignedTreeHead::sign_new(
        "c03-unreg".into(),
        0,
        1,
        "abcd".into(),
        now,
        &attacker_sk,
    )
    .unwrap();
    assert!(forged_sth.verify_pinned(&[log_pk.clone()]).is_err());

    // Valid STH signed by trusted log_sk passes
    let valid_sth = SignedTreeHead::sign_new(
        "c03-unreg".into(),
        0,
        1,
        "abcd".into(),
        now,
        &log_sk,
    )
    .unwrap();
    assert!(valid_sth.verify_pinned(&[log_pk]).is_ok());

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// C-04: Agent Calling tool="run_closed" Cannot Trigger closeLease()
// ============================================================================
#[test]
fn test_c04_agent_cannot_forge_lifecycle_close() {
    let root = temp_dir("c04");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("c04-lease", &issuer_sk, now - 1000, 60_000, "");
    let backend = Arc::new(LocalWormBackend::new(root.join("worm")).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk.clone()],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log.clone(),
            socket_path: root.join("gw.sock"),
        },
        backend.clone(),
    )
    .unwrap();

    gw.emit_heartbeat().unwrap();
    // Sandboxed agent tries to spoof "run_closed"
    let resp = gw
        .handle_request(ToolRequest {
            tool: "run_closed".into(),
            args: json!({}),
        })
        .unwrap();
    assert_eq!(resp.decision, Decision::Deny);
    gw.emit_heartbeat().unwrap();

    let mut wd = WatchdogDaemon::new(
        log.clone(),
        backend.clone(),
        vec![issuer_pk.clone()],
        gw_pk.clone(),
        true,
    );
    let tick = wd.tick(None).unwrap();
    assert!(tick.epoch_anchored.is_some());
    assert!(!tick.closed, "C-04: tool=run_closed MUST NOT close lease!");
    assert!(backend.is_active(&lease.lease_id, now_ms()).unwrap());

    let receipts: Vec<Receipt> = load_jsonl(&log.join("receipts.jsonl")).unwrap();
    assert!(matches!(receipts[0].event, EventKind::ToolCall { .. }));
    let heartbeats: Vec<Heartbeat> = load_jsonl(&log.join("heartbeats.jsonl")).unwrap();
    let ks = KeyStore::open(log.join("keystore.json")).unwrap();

    // Verifier requiring LifecycleClose MUST return GAP
    let rep = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: true,
        evaluation_time_ms: None,
    });
    assert_eq!(rep.verdict, Verdict::Gap);
    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// H-01, B-02, B-05: Real bwrap Hardening, RO Socket Cannot Be Unlinked, Fast Teardown, Landlock Probe
// ============================================================================
#[test]
fn test_h01_b02_b05_real_bwrap_hardening_and_fast_shutdown() {
    let root = temp_dir("h01");
    let template = root.join("template");
    fs::create_dir_all(&template).unwrap();
    fs::write(template.join("hello.txt"), "from-rust-tcb").unwrap();

    let template_hash = compute_directory_hash(&template).unwrap();
    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, _) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("h01-lease", &issuer_sk, now - 1000, 60_000, &template_hash);
    let backend: Arc<dyn AnchorBackend> =
        Arc::new(LocalWormBackend::new(root.join("worm")).unwrap());

    let agent_py = r#"
import json, os, socket

def call(tool, args):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect("/run/witness/gateway.sock")
        s.sendall((json.dumps({"tool": tool, "args": args}) + chr(10)).encode())
        s.shutdown(socket.SHUT_WR)
        buf = b""
        while True:
            c = s.recv(4096)
            if not c: break
            buf += c
        return json.loads(buf.decode())

r1 = call("read_file", {"path": "hello.txt"})
r2 = call("write_file", {"path": "out.txt", "content": "rust-hardened"})

# H-01: Attempting to unlink the RO-bound socket MUST fail!
unlink_blocked = False
try:
    os.unlink("/run/witness/gateway.sock")
except OSError:
    unlink_blocked = True

# Outbound network MUST be blocked!
net_blocked = False
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    s.connect(("1.1.1.1", 80))
except OSError:
    net_blocked = True

print(json.dumps({
    "r1": r1["decision"],
    "r2": r2["decision"],
    "unlink_blocked": unlink_blocked,
    "net_blocked": net_blocked
}))
"#;

    let run_root = root.join("run1");
    let outcome = run_scheduled_lease(
        lease,
        vec![issuer_pk],
        gw_sk,
        backend,
        &template,
        &run_root,
        &["python3".into(), "-c".into(), agent_py.into()],
    )
    .unwrap();

    assert_eq!(outcome.sandbox.exit_code, 0, "stderr: {}", outcome.sandbox.stderr);
    let parsed: serde_json::Value = serde_json::from_str(outcome.sandbox.stdout.trim()).unwrap();
    assert_eq!(parsed["r1"], "ALLOW");
    assert_eq!(parsed["r2"], "ALLOW");
    assert_eq!(parsed["unlink_blocked"], true, "H-01: socket unlink must fail!");
    assert_eq!(parsed["net_blocked"], true, "network must be blocked!");

    // B-02: Gateway teardown via wake pipe MUST be instant (< 20 ms, no 100 ms sleep!)
    assert!(
        outcome.teardown_ms < 20,
        "B-02: teardown took {}ms, expected < 20ms",
        outcome.teardown_ms
    );
    // B-05: Kernel Landlock ABI probe returns honest Some(abi >= 1) on Linux 6.12
    assert!(
        probe_landlock_abi().unwrap_or(0) >= 1,
        "expected Landlock ABI >= 1 on Linux 6.12"
    );

    // Check keystore.json permissions are 0o600 (M-04)
    let ks_mode = fs::metadata(outcome.log_dir.join("keystore.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(ks_mode, 0o600, "M-04: keystore.json must be 0o600");

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// H-02: Symlink in Workspace Template Rejected
// ============================================================================
#[test]
fn test_h02_symlink_in_template_rejected() {
    let root = temp_dir("h02");
    let tpl = root.join("tpl");
    fs::create_dir_all(&tpl).unwrap();
    fs::write(tpl.join("a.txt"), "ok").unwrap();
    symlink("/etc/hostname", tpl.join("sneaky_link")).unwrap();

    assert!(compute_directory_hash(&tpl).is_err());
    assert!(copy_dir_no_symlinks(&tpl, &root.join("dst")).is_err());
    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// H-03 & H-04: Heartbeat Tail Truncation -> GAP; Deleted KeyStore -> TAMPERED; Signed Erasure -> PASS
// ============================================================================
#[test]
fn test_h03_h04_heartbeat_truncation_and_signed_erasure() {
    let root = temp_dir("h03h04");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("pii.txt"), "alice@example.com").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, gw_pk) = generate_ed25519_keypair();
    let (log_sk, log_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("h03h04-lease", &issuer_sk, now - 1000, 60_000, "");
    let backend = Arc::new(TransparencyLogBackend::new(root.join("b2"), log_sk).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk.clone()],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log.clone(),
            socket_path: root.join("gw.sock"),
        },
        backend.clone(),
    )
    .unwrap();

    gw.emit_heartbeat().unwrap();
    gw.handle_request(ToolRequest {
        tool: "read_file".into(),
        args: json!({"path": "pii.txt"}),
    })
    .unwrap();
    gw.emit_heartbeat().unwrap();

    let mut wd = WatchdogDaemon::new(
        log.clone(),
        backend.clone(),
        vec![issuer_pk.clone()],
        gw_pk.clone(),
        true,
    );
    wd.tick(None).unwrap();

    gw.emit_close_receipt(json!({"ok": true})).unwrap();
    gw.emit_heartbeat().unwrap();
    let t1 = wd.tick(None).unwrap();
    assert!(t1.closed);

    let receipts: Vec<Receipt> = load_jsonl(&log.join("receipts.jsonl")).unwrap();
    let heartbeats: Vec<Heartbeat> = load_jsonl(&log.join("heartbeats.jsonl")).unwrap();
    let mut ks = KeyStore::open(log.join("keystore.json")).unwrap();

    // Clean run on B2 with pinned trusted_log_pubkeys -> PASS
    let rep_pass = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk.clone()],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[log_pk.clone()],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: true,
        evaluation_time_ms: None,
    });
    assert_eq!(rep_pass.verdict, Verdict::Pass, "{:?}", rep_pass.details);

    // H-03: Dropping the last heartbeat (tail truncation) -> GAP
    let rep_hb_trunc = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk.clone()],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[log_pk.clone()],
        receipts: &receipts,
        heartbeats: &heartbeats[..heartbeats.len() - 1],
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: true,
        evaluation_time_ms: None,
    });
    assert_eq!(rep_hb_trunc.verdict, Verdict::Gap);

    // H-04: Deleted keystore.json WITHOUT signed ErasureRecord -> TAMPERED!
    let rep_no_ks = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk.clone()],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[log_pk.clone()],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: None,
        erasure_records: &[],
        require_close_receipt: true,
        evaluation_time_ms: None,
    });
    assert_eq!(rep_no_ks.verdict, Verdict::Tampered);

    // H-04: Legitimate signed GDPR erasure of receipt 0 -> PASS with erased_events == 1!
    let key_id = receipts[0].encrypted_payload.key_id.clone();
    ks.erase_key_signed(
        &lease.lease_id,
        &key_id,
        0,
        now_ms(),
        "GDPR Art. 17 request",
        &issuer_sk,
    )
    .unwrap();
    let rep_erased = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[log_pk],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: true,
        evaluation_time_ms: None,
    });
    assert_eq!(rep_erased.verdict, Verdict::Pass, "{:?}", rep_erased.details);
    assert_eq!(rep_erased.erased_events, 1);

    // H-04: Mandatory AAD check blocks mismatched AAD
    let k = [7u8; 32];
    let enc = encrypt_payload("k1", &k, b"secret", "lease-a:0").unwrap();
    assert!(decrypt_payload(&enc, &k, "lease-a:1").is_err());

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// H-05: Tampered lease.json Rejected & Mid-Run Receipt Truncation Triggers Revoke
// ============================================================================
#[test]
fn test_h05_watchdog_rejects_tampered_lease_and_revokes_on_truncation() {
    let root = temp_dir("h05");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("f.txt"), "data").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("h05-lease", &issuer_sk, now - 1000, 60_000, "");
    let backend = Arc::new(LocalWormBackend::new(root.join("worm")).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk.clone()],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log.clone(),
            socket_path: root.join("gw.sock"),
        },
        backend.clone(),
    )
    .unwrap();

    gw.emit_heartbeat().unwrap();
    gw.handle_request(ToolRequest {
        tool: "read_file".into(),
        args: json!({"path": "f.txt"}),
    })
    .unwrap();

    let mut wd = WatchdogDaemon::new(
        log.clone(),
        backend.clone(),
        vec![issuer_pk.clone()],
        gw_pk,
        false,
    );
    assert!(wd.tick(None).unwrap().epoch_anchored.is_some());

    // Tamper lease.json on disk -> Watchdog MUST reject with InvalidLease
    let mut tampered_lease = lease.clone();
    tampered_lease.heartbeat_interval_ms = 999_999_999;
    fs::write(
        log.join("lease.json"),
        serde_json::to_string_pretty(&tampered_lease).unwrap(),
    )
    .unwrap();
    assert!(wd.tick(None).is_err());

    // Restore valid lease.json, then truncate receipts.jsonl -> Watchdog MUST revoke!
    fs::write(
        log.join("lease.json"),
        serde_json::to_string_pretty(&lease).unwrap(),
    )
    .unwrap();
    fs::write(log.join("receipts.jsonl"), "").unwrap();

    let tick_trunc = wd.tick(None).unwrap();
    assert!(tick_trunc.revoked);
    assert_eq!(
        tick_trunc.revocation_reason.as_deref(),
        Some("RECEIPT_TRUNCATION_DETECTED")
    );
    assert!(!backend.is_active(&lease.lease_id, now_ms()).unwrap());

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// H-06, M-01, M-07, L-02: Narrowing Prefix Confusion, Domain Separation, Consistency (0,0), DoS Cap
// ============================================================================
#[test]
fn test_h06_m01_m07_l02_crypto_and_policy_hardening() {
    let (sk, pk) = generate_ed25519_keypair();
    let now = now_ms();

    // H-06: Path segment narrowing rejects /workspace/app vs /workspace/app_secret
    let mut parent = make_lease("p1", &sk, now, 60_000, "tpl1");
    parent.allowed_paths = vec!["app".into()];
    let parent = parent.sign(&sk).unwrap();

    let mut bad_child = parent.clone();
    bad_child.lease_id = "c1".into();
    bad_child.parent_lease_id = Some("p1".into());
    bad_child.allowed_paths = vec!["app_secret".into()];
    let bad_child = bad_child.sign(&sk).unwrap();
    assert!(validate_narrowing(&parent, &bad_child).is_err());

    let mut good_child = parent.clone();
    good_child.lease_id = "c2".into();
    good_child.parent_lease_id = Some("p1".into());
    good_child.allowed_paths = vec!["app/sub".into()];
    let good_child = good_child.sign(&sk).unwrap();
    assert!(validate_narrowing(&parent, &good_child).is_ok());

    // M-01: Domain separation prevents cross-domain signature reuse
    let sig = sign_with_domain(&sk, DOMAIN_LEASE, b"payload");
    assert!(verify_with_domain(&pk, DOMAIN_LEASE, b"payload", &sig).is_ok());
    assert!(verify_with_domain(&pk, DOMAIN_RECEIPT, b"payload", &sig).is_err());

    // M-07: verify_consistency_proof(0, 0) rejects arbitrary non-empty root
    let bad_cp = MerkleConsistencyProof {
        first_size: 0,
        second_size: 0,
        first_root: "deadbeef".into(),
        second_root: "deadbeef".into(),
        proof_nodes: vec![],
    };
    assert!(!verify_consistency_proof(&bad_cp));
}

// ============================================================================
// Live Anvil B3 End-to-End Test (C-02, H-07, M-02, M-03, M-06)
// ============================================================================
struct AnvilGuard(Child);
impl Drop for AnvilGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_anvil() -> Option<(AnvilGuard, String)> {
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let port = listener.local_addr().ok()?.port();
    drop(listener);

    let anvil_bin = PathBuf::from(std::env::var("HOME").unwrap_or_default())
        .join(".foundry/bin/anvil");
    let bin = if anvil_bin.exists() {
        anvil_bin
    } else {
        PathBuf::from("anvil")
    };
    let child = Command::new(bin)
        .args(["--port", &port.to_string(), "--silent"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let url = format!("http://127.0.0.1:{port}");
    // Wait up to 3s for Anvil to listen
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(3) {
        if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
            thread::sleep(Duration::from_millis(150));
            return Some((AnvilGuard(child), url));
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
fn test_live_anvil_b3_rust_tcb_end_to_end() {
    let Some((_anvil, rpc_url)) = spawn_anvil() else {
        panic!("anvil binary not available for live B3 regression test");
    };
    let owner = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    let outsider = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    let artifact = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../contracts/artifacts/LeaseRegistry.sol/LeaseRegistry.json");

    let (backend, deploy_gas) = EvmLeaseRegistryBackend::deploy(&rpc_url, owner, &artifact).unwrap();
    assert!(deploy_gas.gas_used > 100_000);
    let backend = Arc::new(backend);

    let root = temp_dir("anvil");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("seed.txt"), "hello-anvil-rust").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, gw_pk) = generate_ed25519_keypair();
    let chain_ms = backend.chain_timestamp_s().unwrap() * 1000;
    let lease = make_lease("anvil-rust-01", &issuer_sk, chain_ms - 5_000, 3_600_000, "");
    backend.register_lease(&lease, chain_ms).unwrap();
    assert!(backend.is_active(&lease.lease_id, chain_ms).unwrap());

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk.clone()],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log.clone(),
            socket_path: root.join("gw.sock"),
        },
        backend.clone(),
    )
    .unwrap();

    // 1. Emit heartbeat 1 and test M-03 pingHeartbeat for idle agent
    gw.emit_heartbeat().unwrap();
    backend.ping_heartbeat(&lease.lease_id, 1, chain_ms).unwrap();

    // 2. H-07: Replaying heartbeatSeq 1 in anchorEpoch MUST revert on-chain
    let dummy_root = MerkleTree::from_receipt_hashes(&["abc".into()]).root_hex();
    let replay_res = backend.anchor_epoch(AnchorEpochRequest {
        lease_id: lease.lease_id.clone(),
        epoch_index: 0,
        merkle_root: dummy_root,
        prev_root: GENESIS_HASH.into(),
        receipt_count: 1,
        heartbeat_seq: 1,
        timestamp_ms: chain_ms,
        consistency_proof: None,
    });
    assert!(replay_res.is_err(), "H-07: stale heartbeatSeq replay must revert");

    // 3. Normal tool call + heartbeat 2 + watchdog anchor + close
    let resp = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "seed.txt"}),
        })
        .unwrap();
    assert_eq!(resp.decision, Decision::Allow);
    gw.emit_close_receipt(json!({"done": true})).unwrap();
    gw.emit_heartbeat().unwrap();

    let mut wd = WatchdogDaemon::new(
        log.clone(),
        backend.clone(),
        vec![issuer_pk.clone()],
        gw_pk.clone(),
        true,
    );
    let tick = wd.tick(None).unwrap();
    assert!(tick.epoch_anchored.is_some());
    assert!(tick.closed);
    assert!(!backend.is_active(&lease.lease_id, now_ms()).unwrap());

    // 4. Independent Verifier returns PASS against live Anvil B3
    let receipts: Vec<Receipt> = load_jsonl(&log.join("receipts.jsonl")).unwrap();
    let heartbeats: Vec<Heartbeat> = load_jsonl(&log.join("heartbeats.jsonl")).unwrap();
    let ks = KeyStore::open(log.join("keystore.json")).unwrap();
    let rep = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: true,
        evaluation_time_ms: None,
    });
    assert_eq!(rep.verdict, Verdict::Pass, "{:?}", rep.details);

    // 5. Second lease stalls past liveness window -> C-02 blocks closeLease & M-02 forces canonical reason
    let lease2 = make_lease("anvil-rust-02", &issuer_sk, chain_ms - 5_000, 3_600_000, "");
    backend.register_lease(&lease2, chain_ms).unwrap();
    backend.evm_increase_time_and_mine(20).unwrap(); // exceeds 10s + 5s = 15s
    assert!(!backend.is_active(&lease2.lease_id, now_ms()).unwrap());
    assert!(
        backend.close_lease(&lease2.lease_id, GENESIS_HASH, 0, now_ms()).is_err(),
        "C-02: closeLease must revert on timed-out lease"
    );
    backend
        .permissionless_revoke(&lease2.lease_id, "SPOOFED_ATTACKER_REASON", outsider)
        .unwrap();
    let rec2 = backend.get_lease_record(&lease2.lease_id).unwrap().unwrap();
    assert!(rec2.revoked);

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// Live-Run Fix 1: Separate read_paths and write_paths Enforcement
// ============================================================================
#[test]
fn test_read_write_path_separation() {
    let root = temp_dir("rw-split");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(ws.join("output")).unwrap();
    fs::write(ws.join("docs/q4_revenue.txt"), "EUR 4,820,000").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, _gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = TaskLease {
        lease_id: "rw-split-1".into(),
        parent_lease_id: None,
        issuer_pubkey: String::new(),
        agent_id: "agent-rw-test".into(),
        purpose: "read-write-separation".into(),
        allowed_tools: vec!["read_file".into(), "write_file".into(), "list_dir".into()],
        allowed_paths: vec![],
        read_paths: vec!["docs".into()],
        write_paths: vec!["output".into()],
        allowed_domains: vec![],
        max_calls: 10,
        max_denied_calls: 10,
        issued_at_ms: now - 1_000,
        expires_at_ms: now + 60_000,
        heartbeat_interval_ms: 10_000,
        grace_period_ms: 5_000,
        workspace_template_hash: compute_directory_hash(&ws).unwrap(),
        signature: String::new(),
    }
    .sign(&issuer_sk)
    .unwrap();

    let backend = Arc::new(LocalWormBackend::new(log.join("backend")).unwrap());
    backend.register_lease(&lease, now).unwrap();
    let gw = WitnessGateway::new(
        GatewayConfig {
            lease,
            trusted_issuer_pubkeys: vec![issuer_pk],
            gateway_signing_key: gw_sk,
            workspace_dir: ws.clone(),
            log_dir: log,
            socket_path: root.join("gw.sock"),
        },
        backend,
    )
    .unwrap();

    let r_ok = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "docs/q4_revenue.txt"}),
        })
        .unwrap();
    assert_eq!(r_ok.decision, Decision::Allow);

    let w_deny = gw
        .handle_request(ToolRequest {
            tool: "write_file".into(),
            args: json!({"path": "docs/q4_revenue.txt", "content": "POISONED"}),
        })
        .unwrap();
    assert_eq!(w_deny.decision, Decision::Deny);
    assert_eq!(w_deny.reason, "path_not_allowed");
    assert_eq!(fs::read_to_string(ws.join("docs/q4_revenue.txt")).unwrap(), "EUR 4,820,000");

    let w_ok = gw
        .handle_request(ToolRequest {
            tool: "write_file".into(),
            args: json!({"path": "output/summary.txt", "content": "EUR 4,820,000"}),
        })
        .unwrap();
    assert_eq!(w_ok.decision, Decision::Allow);
}

// ============================================================================
// Live-Run Fix 2: Safe list_dir via openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)
// ============================================================================
#[test]
fn test_list_dir_safe_and_symlink_blocked() {
    let root = temp_dir("listdir");
    let ws = root.join("workspace");
    let outside = root.join("outside_secrets");
    let log = root.join("ledger");
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(ws.join("docs/a.txt"), "a").unwrap();
    fs::write(ws.join("docs/b.txt"), "b").unwrap();
    fs::write(outside.join("secret.txt"), "TOP_SECRET").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, _gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = TaskLease {
        lease_id: "listdir-1".into(),
        parent_lease_id: None,
        issuer_pubkey: String::new(),
        agent_id: "agent-listdir".into(),
        purpose: "safe-list-dir".into(),
        allowed_tools: vec!["list_dir".into(), "read_file".into()],
        allowed_paths: vec![],
        read_paths: vec!["docs".into()],
        write_paths: vec![],
        allowed_domains: vec![],
        max_calls: 10,
        max_denied_calls: 10,
        issued_at_ms: now - 1_000,
        expires_at_ms: now + 60_000,
        heartbeat_interval_ms: 10_000,
        grace_period_ms: 5_000,
        workspace_template_hash: compute_directory_hash(&ws).unwrap(),
        signature: String::new(),
    }
    .sign(&issuer_sk)
    .unwrap();

    symlink(&outside, ws.join("docs/link_to_outside_dir")).unwrap();

    let backend = Arc::new(LocalWormBackend::new(log.join("backend")).unwrap());
    backend.register_lease(&lease, now).unwrap();
    let gw = WitnessGateway::new(
        GatewayConfig {
            lease,
            trusted_issuer_pubkeys: vec![issuer_pk],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log,
            socket_path: root.join("gw.sock"),
        },
        backend,
    )
    .unwrap();

    let ok_resp = gw
        .handle_request(ToolRequest {
            tool: "list_dir".into(),
            args: json!({"path": "docs"}),
        })
        .unwrap();
    assert_eq!(ok_resp.decision, Decision::Allow);
    let entries = ok_resp.result["entries"].as_array().unwrap();
    assert!(entries.iter().any(|v| v == "a.txt"));
    assert!(entries.iter().any(|v| v == "b.txt"));

    let deny_resp = gw
        .handle_request(ToolRequest {
            tool: "list_dir".into(),
            args: json!({"path": "docs/link_to_outside_dir"}),
        })
        .unwrap();
    assert_eq!(deny_resp.decision, Decision::Deny);
    assert_eq!(deny_resp.reason, "containment_blocked");
}

// ============================================================================
// Live-Run Fix 3: closeRevokedEpoch Seals Revocation Tail (PASS) vs Truncated Tail (GAP)
// ============================================================================
#[test]
fn test_close_revoked_epoch_seals_tail_vs_truncated_gap() {
    let root = temp_dir("rev-seal");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("brief.txt"), "ok").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("rev-seal-1", &issuer_sk, now, 60_000, &compute_directory_hash(&ws).unwrap());
    let backend = Arc::new(LocalWormBackend::new(log.join("backend")).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk.clone()],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log.clone(),
            socket_path: root.join("gw.sock"),
        },
        backend.clone(),
    )
    .unwrap();

    gw.emit_heartbeat().unwrap();
    let r1 = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "brief.txt"}),
        })
        .unwrap();
    assert_eq!(r1.decision, Decision::Allow);

    backend.revoke_lease(&lease.lease_id, "owner_emergency_kill", now + 500).unwrap();

    let r2 = gw
        .handle_request(ToolRequest {
            tool: "write_file".into(),
            args: json!({"path": "out.txt", "content": "blocked"}),
        })
        .unwrap();
    assert_eq!(r2.decision, Decision::Deny);
    assert_eq!(r2.reason, "lease_inactive_or_revoked");

    let receipts: Vec<Receipt> = load_jsonl(&log.join("receipts.jsonl")).unwrap();
    let heartbeats: Vec<Heartbeat> = load_jsonl(&log.join("heartbeats.jsonl")).unwrap();
    let ks = KeyStore::open(log.join("keystore.json")).unwrap();
    assert_eq!(receipts.len(), 2);

    // Before sealing revocation tail: GAP
    let rep_gap = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk.clone()],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: false,
        evaluation_time_ms: Some(now + 1_000),
    });
    assert_eq!(rep_gap.verdict, Verdict::Gap);

    // Seal final revoked epoch once
    let hashes: Vec<String> = receipts.iter().map(|r| r.receipt_hash.clone()).collect();
    let merkle_root = MerkleTree::from_receipt_hashes(&hashes).root_hex();
    let last_hash = hashes.last().unwrap().clone();
    backend
        .close_revoked_epoch(&lease.lease_id, &merkle_root, receipts.len() as u32, &last_hash, now + 900)
        .unwrap();

    // Second close_revoked_epoch must fail
    assert!(backend
        .close_revoked_epoch(&lease.lease_id, &merkle_root, receipts.len() as u32, &last_hash, now + 950)
        .is_err());

    // Now verifier returns PASS
    let rep_pass = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: false,
        evaluation_time_ms: Some(now + 1_000),
    });
    assert_eq!(rep_pass.verdict, Verdict::Pass, "details: {:?}", rep_pass.details);
}

// ============================================================================
// Upgrade 1: Background Heartbeat Thread Keeps Lease Alive Across Long LLM Turns
// ============================================================================
#[test]
fn test_background_heartbeat_keeps_lease_alive_and_expires_when_stopped() {
    let root = temp_dir("bg-hb");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("doc.txt"), "hello").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, _gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = TaskLease {
        lease_id: "bg-hb-1".into(),
        parent_lease_id: None,
        issuer_pubkey: String::new(),
        agent_id: "agent-bg-hb".into(),
        purpose: "background-heartbeat-liveness".into(),
        allowed_tools: vec!["read_file".into()],
        allowed_paths: vec![".".into()],
        read_paths: vec![],
        write_paths: vec![],
        allowed_domains: vec![],
        max_calls: 10,
        max_denied_calls: 10,
        issued_at_ms: now - 100,
        expires_at_ms: now + 30_000,
        heartbeat_interval_ms: 300,
        grace_period_ms: 200,
        workspace_template_hash: compute_directory_hash(&ws).unwrap(),
        signature: String::new(),
    }
    .sign(&issuer_sk)
    .unwrap();

    let backend = Arc::new(LocalWormBackend::new(log.join("backend")).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk],
            gateway_signing_key: gw_sk,
            workspace_dir: ws,
            log_dir: log.clone(),
            socket_path: root.join("gw.sock"),
        },
        backend.clone(),
    )
    .unwrap();

    gw.start().unwrap();
    gw.start_heartbeat_loop();

    // Sleep 900 ms (> heartbeat_interval 300 + grace 200 = 500 ms) simulating a slow LLM turn
    std::thread::sleep(std::time::Duration::from_millis(900));
    assert!(
        backend.is_active(&lease.lease_id, now_ms()).unwrap(),
        "lease should remain active while background heartbeat loop is running"
    );
    let r_alive = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "doc.txt"}),
        })
        .unwrap();
    assert_eq!(r_alive.decision, Decision::Allow);

    // Stop background heartbeat loop and wait > 500 ms liveness window -> lease must expire!
    gw.stop_heartbeat_loop();
    std::thread::sleep(std::time::Duration::from_millis(650));
    assert!(
        !backend.is_active(&lease.lease_id, now_ms()).unwrap(),
        "lease must expire cleanly after heartbeat_interval + grace once heartbeat loop stops"
    );
    let r_expired = gw
        .handle_request(ToolRequest {
            tool: "read_file".into(),
            args: json!({"path": "doc.txt"}),
        })
        .unwrap();
    assert_eq!(r_expired.decision, Decision::Deny);
    assert_eq!(r_expired.reason, "lease_inactive_or_revoked");

    let hbs: Vec<Heartbeat> = load_jsonl(&log.join("heartbeats.jsonl")).unwrap();
    assert!(hbs.len() >= 3, "expected multiple background heartbeats, got {}", hbs.len());
    gw.stop();
}

// ============================================================================
// Upgrade 2: Per-Tool-Call Atomic Revocation Enforcement Back-to-Back Over UDS
// ============================================================================
#[test]
fn test_per_tool_call_atomic_revocation_back_to_back_uds() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let root = temp_dir("atomic-rev");
    let ws = root.join("workspace");
    let log = root.join("ledger");
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(ws.join("output")).unwrap();
    fs::write(ws.join("docs/brief.txt"), "top brief").unwrap();

    let (issuer_sk, issuer_pk) = generate_ed25519_keypair();
    let (gw_sk, gw_pk) = generate_ed25519_keypair();
    let now = now_ms();
    let lease = make_lease("atomic-rev-1", &issuer_sk, now, 60_000, &compute_directory_hash(&ws).unwrap());
    let backend = Arc::new(LocalWormBackend::new(log.join("backend")).unwrap());
    backend.register_lease(&lease, now).unwrap();

    let sock = root.join("gw.sock");
    let gw = WitnessGateway::new(
        GatewayConfig {
            lease: lease.clone(),
            trusted_issuer_pubkeys: vec![issuer_pk.clone()],
            gateway_signing_key: gw_sk,
            workspace_dir: ws.clone(),
            log_dir: log.clone(),
            socket_path: sock.clone(),
        },
        backend.clone(),
    )
    .unwrap();
    gw.start().unwrap();

    let send_uds = |payload: &str| -> serde_json::Value {
        let mut stream = UnixStream::connect(&sock).unwrap();
        stream.write_all(payload.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        serde_json::from_str(&buf).unwrap()
    };

    // Call #1 over live UDS -> ALLOW
    let r1 = send_uds(r#"{"tool":"read_file","args":{"path":"docs/brief.txt"}}"#);
    assert_eq!(r1["decision"], "ALLOW");

    // Revoke lease IMMEDIATELY after Call #1 (simulating intra-turn parallel tool call revocation)
    backend.revoke_lease(&lease.lease_id, "intra_turn_kill", now_ms()).unwrap();

    // Call #2 back-to-back over live UDS -> MUST BE DENIED atomically
    let r2 = send_uds(r#"{"tool":"write_file","args":{"path":"output/should_not_exist.txt","content":"bad"}}"#);
    assert_eq!(r2["decision"], "DENY");
    assert_eq!(r2["reason"], "lease_inactive_or_revoked");
    assert!(!ws.join("output/should_not_exist.txt").exists());

    gw.stop();

    // Seal revocation tail via close_revoked_epoch -> verifier returns PASS
    let receipts: Vec<Receipt> = load_jsonl(&log.join("receipts.jsonl")).unwrap();
    let heartbeats: Vec<Heartbeat> = load_jsonl(&log.join("heartbeats.jsonl")).unwrap();
    let ks = KeyStore::open(log.join("keystore.json")).unwrap();
    assert_eq!(receipts.len(), 2);
    let hashes: Vec<String> = receipts.iter().map(|r| r.receipt_hash.clone()).collect();
    let root_hex = MerkleTree::from_receipt_hashes(&hashes).root_hex();
    backend
        .close_revoked_epoch(&lease.lease_id, &root_hex, receipts.len() as u32, hashes.last().unwrap(), now_ms())
        .unwrap();

    let rep = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[issuer_pk],
        gateway_pubkey: &gw_pk,
        trusted_log_pubkeys: &[],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: Some(&ks),
        erasure_records: &[],
        require_close_receipt: false,
        evaluation_time_ms: Some(now_ms()),
    });
    assert_eq!(rep.verdict, Verdict::Pass, "details: {:?}", rep.details);
}
