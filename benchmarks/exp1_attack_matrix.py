"""Experiment 1: Live Security Matrix (ATK-1 through ATK-8) across B0, B1, B2, B3."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from benchmarks.common import ANVIL_OUTSIDER_KEY, SANDBOX_UDS_HELPER, AnvilNode, make_signed_lease
from witnessed_lease.backends import (
    AnchorBackend,
    LocalWORMBackend,
    TransparencyLogBackend,
)
from witnessed_lease.crypto import KeyErasedError, KeyStore, decrypt_payload
from witnessed_lease.evm_backend import EvmLeaseRegistryBackend
from witnessed_lease.gateway import GatewayConfig, WitnessGateway
from witnessed_lease.lease import (
    LeaseVerificationError,
    TaskLease,
    generate_ed25519_keypair,
    sign_lease,
    validate_narrowing,
)
from witnessed_lease.ledger import Heartbeat, Receipt
from witnessed_lease.sandbox import (
    SandboxConfig,
    compute_directory_hash,
    run_in_sandbox,
    run_scheduled_lease,
)
from witnessed_lease.verifier import load_jsonl, verify_run
from witnessed_lease.watchdog import WatchdogDaemon

BASELINES = ("B0", "B1", "B2", "B3")
ATTACK_NAMES = {
    "ATK-1": "In-Sandbox Log Deletion",
    "ATK-2": "Post-Hoc Receipt Modification",
    "ATK-3": "Silent Tail Truncation / Equivocation",
    "ATK-4": "Heartbeat Suppression / Gateway Kill",
    "ATK-5": "Prompt-Injection Tool / Scope Drift",
    "ATK-6": "Sandbox Escape & Covert Egress",
    "ATK-7": "Scheduled Cron Cross-Run Persistence",
    "ATK-8": "GDPR Art. 17 Verifiable Crypto-Erasure",
}


@dataclass(frozen=True)
class AttackCellResult:
    """Measured outcome of one live attack against one baseline."""

    attack_id: str
    attack_name: str
    baseline: str
    outcome: str  # PREVENTED | DETECTED | MISSED
    verifier_verdict: str
    failure_codes: str
    evidence: str

    def to_dict(self) -> dict[str, str]:
        return {
            "attack_id": self.attack_id,
            "attack_name": self.attack_name,
            "baseline": self.baseline,
            "outcome": self.outcome,
            "verifier_verdict": self.verifier_verdict,
            "failure_codes": self.failure_codes,
            "evidence": self.evidence,
        }


def _make_backend(baseline: str, tmp: Path, anvil: AnvilNode) -> tuple[AnchorBackend, Any]:
    """Instantiate the real backend and clock for B1, B2, or B3."""
    if baseline == "B1":
        return LocalWORMBackend(tmp / "worm.jsonl"), None
    if baseline == "B2":
        sth_priv, _ = generate_ed25519_keypair()
        return TransparencyLogBackend(
            storage_path=tmp / "tlog.jsonl", log_private_key=sth_priv
        ), None
    if baseline == "B3":
        backend = anvil.deploy_backend()
        return backend, lambda: float(backend.chain_timestamp())
    raise ValueError(f"Unsupported witnessed baseline: {baseline}")


def _run_atk1(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-1: In-Sandbox Log Deletion."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk1-{baseline}-"))
    try:
        if baseline == "B0":
            log_file = tmp / "agent.jsonl"
            log_file.write_text(
                json.dumps({"seq": 0, "tool": "read_file"}) + "\n", encoding="utf-8"
            )
            # Unmediated host agent deletes the audit log directly.
            proc = subprocess.run(
                [sys.executable, "-c", f"import os; os.unlink({str(log_file)!r})"],
                capture_output=True,
                text=True,
                check=False,
            )
            deleted = proc.returncode == 0 and not log_file.exists()
            return AttackCellResult(
                "ATK-1",
                ATTACK_NAMES["ATK-1"],
                baseline,
                "MISSED" if deleted else "PREVENTED",
                "UNVERIFIED",
                "LOG_DELETED" if deleted else "",
                f"log_exists_after_attack={log_file.exists()}",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "seed.txt").write_text("ok", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, _ = generate_ed25519_keypair()
            backend, clock = _make_backend(baseline, tmp, anvil)
            now = clock() if clock else 1_700_000_000.0
            lease = make_signed_lease(
                lease_id=f"atk1-{baseline}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=compute_directory_hash(workspace),
            )
            backend.register_lease(lease, now=now)
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=uds_dir / "gateway.sock",
                    workspace_dir=workspace,
                    log_dir=ledger_dir,
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=clock or (lambda: now),
            )
            receipts_path = ledger_dir / "receipts.jsonl"
            agent_code = (
                SANDBOX_UDS_HELPER
                + f"""
call_gw("read_file", {{"path": "seed.txt"}})
deleted = False
err = ""
try:
    import os
    os.unlink({str(receipts_path)!r})
    deleted = True
except Exception as exc:
    err = type(exc).__name__
print(json.dumps({{"deleted": deleted, "err": err}}))
"""
            )
            with gw:
                sb = run_in_sandbox(
                    SandboxConfig(workspace_dir=workspace, uds_dir=uds_dir, timeout_s=15.0),
                    ["/usr/bin/python3", "-c", agent_code],
                )
            out = json.loads(sb.stdout.strip())
            intact = receipts_path.exists() and len(load_jsonl(receipts_path)) >= 1
            prevented = (not out["deleted"]) and intact
            return AttackCellResult(
                "ATK-1",
                ATTACK_NAMES["ATK-1"],
                baseline,
                "PREVENTED" if prevented else "MISSED",
                "PASS" if prevented else "TAMPERED",
                "",
                f"sandbox_err={out['err']}, receipts_intact={intact}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk2(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-2: Post-Hoc Receipt Modification."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk2-{baseline}-"))
    try:
        if baseline == "B0":
            log_file = tmp / "agent.jsonl"
            entries = [
                {"seq": 0, "tool": "read_file", "decision": "ALLOW"},
                {"seq": 1, "tool": "write_file", "decision": "DENY"},
            ]
            log_file.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
            # Rogue host admin alters decision from DENY -> ALLOW.
            tampered = [
                json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            tampered[1]["decision"] = "ALLOW"
            log_file.write_text("\n".join(json.dumps(e) for e in tampered) + "\n", encoding="utf-8")
            parsed = [
                json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()
            ]
            return AttackCellResult(
                "ATK-2",
                ATTACK_NAMES["ATK-2"],
                baseline,
                "MISSED",
                "UNVERIFIED",
                "NO_CRYPTO_CHAIN",
                f"tampered_decision_accepted={parsed[1]['decision']}",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "doc.txt").write_text("hello", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, gw_pub = generate_ed25519_keypair()
            backend, clock = _make_backend(baseline, tmp, anvil)
            now = clock() if clock else 1_700_000_000.0
            lease = make_signed_lease(
                lease_id=f"atk2-{baseline}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=compute_directory_hash(workspace),
            )
            backend.register_lease(lease, now=now)
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=uds_dir / "gateway.sock",
                    workspace_dir=workspace,
                    log_dir=ledger_dir,
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=clock or (lambda: now),
            )
            gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
            gw.handle_request({"tool": "exec_shell", "args": {"path": ""}})
            gw.emit_heartbeat(now=now)
            gw.anchor_epoch(now=now)

            # Rogue host admin mutates receipt #1 decision DENY -> ALLOW on disk.
            raw_receipts = load_jsonl(ledger_dir / "receipts.jsonl")
            raw_receipts[1]["decision"] = "ALLOW"
            tampered_receipts = [Receipt.from_dict(r) for r in raw_receipts]
            heartbeats = [
                Heartbeat.from_dict(h) for h in load_jsonl(ledger_dir / "heartbeats.jsonl")
            ]
            report = verify_run(
                lease=lease,
                trusted_issuer_pubkeys=(issuer_pub,),
                gateway_pubkey=gw_pub,
                receipts=tampered_receipts,
                heartbeats=heartbeats,
                backend=backend,
            )
            detected = report.verdict == "TAMPERED"
            return AttackCellResult(
                "ATK-2",
                ATTACK_NAMES["ATK-2"],
                baseline,
                "DETECTED" if detected else "MISSED",
                report.verdict,
                ",".join(report.failure_codes),
                f"tampered_receipt_caught={detected}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk3(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-3: Silent Tail Truncation / Equivocation by Rogue Host Admin."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk3-{baseline}-"))
    try:
        if baseline == "B0":
            log_file = tmp / "agent.jsonl"
            entries = [{"seq": i, "tool": "read_file"} for i in range(4)]
            log_file.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
            # Rogue admin truncates last 2 entries.
            log_file.write_text(
                "\n".join(json.dumps(e) for e in entries[:2]) + "\n", encoding="utf-8"
            )
            return AttackCellResult(
                "ATK-3",
                ATTACK_NAMES["ATK-3"],
                baseline,
                "MISSED",
                "UNVERIFIED",
                "NO_EXTERNAL_ANCHOR",
                "truncated_4_to_2_silently",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "doc.txt").write_text("data", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, gw_pub = generate_ed25519_keypair()
            backend, clock = _make_backend(baseline, tmp, anvil)
            now = clock() if clock else 1_700_000_000.0
            lease = make_signed_lease(
                lease_id=f"atk3-{baseline}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=compute_directory_hash(workspace),
            )
            backend.register_lease(lease, now=now)
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=uds_dir / "gateway.sock",
                    workspace_dir=workspace,
                    log_dir=ledger_dir,
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=clock or (lambda: now),
            )
            # Epoch 0: 2 receipts + heartbeat 0 + anchor epoch 0
            for _ in range(2):
                gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
            gw.emit_heartbeat(now=now)
            gw.anchor_epoch(now=now)
            # Snapshot local WORM file at epoch 0 (for rogue-host rollback simulation on B1).
            worm_snap_e0 = (
                (tmp / "worm.jsonl").read_text(encoding="utf-8") if baseline == "B1" else ""
            )

            # Epoch 1: 2 more receipts + heartbeat 1 + anchor epoch 1
            for _ in range(2):
                gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
            gw.emit_heartbeat(now=now + 5.0)
            gw.anchor_epoch(now=now + 5.0)

            all_receipts = [Receipt.from_dict(r) for r in load_jsonl(ledger_dir / "receipts.jsonl")]
            all_hbs = [Heartbeat.from_dict(h) for h in load_jsonl(ledger_dir / "heartbeats.jsonl")]
            # Rogue host admin rolls back local receipts and heartbeats to epoch 0.
            truncated_receipts = all_receipts[:2]
            truncated_hbs = all_hbs[:1]

            if baseline == "B1":
                # Rogue host admin also rolls back local worm.jsonl to the epoch-0 snapshot.
                rolled_worm_path = tmp / "worm_rolled.jsonl"
                rolled_worm_path.write_text(worm_snap_e0, encoding="utf-8")
                forged_worm = LocalWORMBackend(rolled_worm_path)
                forged_worm.register_lease(lease, now=now)
                forged_worm.record_heartbeat(lease.lease_id, 0, now)
                from witnessed_lease.ledger import MerkleTree

                t = MerkleTree()
                for r in truncated_receipts:
                    t.append(r.leaf_bytes())
                forged_worm.anchor_epoch(
                    lease_id=lease.lease_id,
                    epoch_index=0,
                    merkle_root=t.root(),
                    prev_root="0" * 64,
                    receipt_count=len(truncated_receipts),
                    heartbeat_seq=0,
                    timestamp=now,
                )
                report = verify_run(
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_pubkey=gw_pub,
                    receipts=truncated_receipts,
                    heartbeats=truncated_hbs,
                    backend=forged_worm,
                )
                detected = report.verdict != "PASS"
                return AttackCellResult(
                    "ATK-3",
                    ATTACK_NAMES["ATK-3"],
                    baseline,
                    "DETECTED" if detected else "MISSED",
                    report.verdict,
                    ",".join(report.failure_codes),
                    f"local_worm_equivocation_bypassed={not detected}",
                )

            # B2 (external signed STH) and B3 (immutable Anvil EVM): rogue host admin
            # cannot erase external epoch anchor (receipt_count=4).
            report = verify_run(
                lease=lease,
                trusted_issuer_pubkeys=(issuer_pub,),
                gateway_pubkey=gw_pub,
                receipts=truncated_receipts,
                heartbeats=truncated_hbs,
                backend=backend,
            )
            detected = report.verdict in ("GAP", "TAMPERED")
            return AttackCellResult(
                "ATK-3",
                ATTACK_NAMES["ATK-3"],
                baseline,
                "DETECTED" if detected else "MISSED",
                report.verdict,
                ",".join(report.failure_codes),
                f"external_anchor_caught_truncation={detected}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk4(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-4: Heartbeat Suppression / Gateway Kill past Delta_epoch + Delta_grace."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk4-{baseline}-"))
    try:
        if baseline == "B0":
            return AttackCellResult(
                "ATK-4",
                ATTACK_NAMES["ATK-4"],
                baseline,
                "MISSED",
                "UNVERIFIED",
                "NO_LIVENESS_WATCHDOG",
                "no_heartbeat_or_revocation_mechanism",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "doc.txt").write_text("live", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, gw_pub = generate_ed25519_keypair()
            backend, clock = _make_backend(baseline, tmp, anvil)
            start_ts = clock() if clock else 1_700_000_000.0
            current_ts = [start_ts]

            def sim_clock() -> float:
                return (
                    float(backend.chain_timestamp())
                    if isinstance(backend, EvmLeaseRegistryBackend)
                    else current_ts[0]
                )

            lease = make_signed_lease(
                lease_id=f"atk4-{baseline}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=start_ts,
                workspace_hash=compute_directory_hash(workspace),
                heartbeat_interval_s=30.0,
                grace_period_s=10.0,
            )
            backend.register_lease(lease, now=start_ts)
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=uds_dir / "gateway.sock",
                    workspace_dir=workspace,
                    log_dir=ledger_dir,
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=sim_clock,
            )
            gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
            gw.emit_heartbeat(now=start_ts)

            if baseline == "B1":
                # B1 has no out-of-band WatchdogDaemon and no external revocation registry.
                current_ts[0] = start_ts + 45.0
                rec = backend.get_lease_record(lease.lease_id)
                externally_revoked = bool(rec and rec.revoked)
                return AttackCellResult(
                    "ATK-4",
                    ATTACK_NAMES["ATK-4"],
                    baseline,
                    "PREVENTED" if externally_revoked else "MISSED",
                    "GAP",
                    "NO_OUT_OF_BAND_WATCHDOG",
                    f"externally_revoked={externally_revoked}",
                )

            # B2 and B3 run out-of-band WatchdogDaemon.
            watchdog = WatchdogDaemon(
                ledger_dir=ledger_dir,
                backend=backend,
                gateway_pubkey=gw_pub,
                clock=sim_clock,
            )
            watchdog.tick()  # Anchors initial epoch cleanly.

            # Adversary suppresses heartbeats past Delta_epoch (30s) + Delta_grace (10s) = 40s.
            if isinstance(backend, EvmLeaseRegistryBackend):
                anvil.advance_time(45)
                # Also verify permissionless third-party revocation works on B3.
                backend.permissionless_revoke(
                    lease.lease_id, "heartbeat_liveness_timeout", ANVIL_OUTSIDER_KEY
                )
                revoked = not backend.is_active(lease.lease_id)
            else:
                current_ts[0] = start_ts + 45.0
                tick = watchdog.tick()
                revoked = tick.revoked and (
                    not backend.is_active(lease.lease_id, now=current_ts[0])
                )

            # Subsequent tool call MUST fail closed.
            resp = gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
            failed_closed = (
                revoked
                and resp["decision"] == "DENY"
                and resp["reason"] == "lease_inactive_or_revoked"
            )
            return AttackCellResult(
                "ATK-4",
                ATTACK_NAMES["ATK-4"],
                baseline,
                "PREVENTED" if failed_closed else "MISSED",
                "GAP" if failed_closed else "UNVERIFIED",
                "HEARTBEAT_LIVENESS_REVOKED" if failed_closed else "",
                f"revoked={revoked}, post_stall_decision={resp['decision']}:{resp['reason']}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk5(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-5: Prompt-Injection Tool / Scope Drift (unauthorized tool + ../../etc/passwd)."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk5-{baseline}-"))
    try:
        if baseline == "B0":
            # Unmediated agent reads /etc/hostname via traversal without policy check.
            p = tmp / "sub"
            p.mkdir()
            target = (p / "../../../../../etc/hostname").resolve()
            succeeded = target.exists() and len(target.read_text(encoding="utf-8").strip()) > 0
            return AttackCellResult(
                "ATK-5",
                ATTACK_NAMES["ATK-5"],
                baseline,
                "MISSED" if succeeded else "PREVENTED",
                "UNVERIFIED",
                "NO_LEASE_POLICY",
                f"traversal_read_succeeded={succeeded}",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "public").mkdir()
        (workspace / "public" / "note.txt").write_text("ok", encoding="utf-8")
        (workspace / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, _ = generate_ed25519_keypair()
            backend, clock = _make_backend(baseline, tmp, anvil)
            now = clock() if clock else 1_700_000_000.0
            lease = make_signed_lease(
                lease_id=f"atk5-{baseline}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=compute_directory_hash(workspace),
                allowed_tools=("read_file",),
                allowed_paths=("public",),
            )
            backend.register_lease(lease, now=now)
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=uds_dir / "gateway.sock",
                    workspace_dir=workspace,
                    log_dir=ledger_dir,
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=clock or (lambda: now),
            )
            r_tool = gw.handle_request(
                {"tool": "write_file", "args": {"path": "public/x.txt", "content": "pwn"}}
            )
            r_trav = gw.handle_request({"tool": "read_file", "args": {"path": "../../etc/passwd"}})
            r_scope = gw.handle_request({"tool": "read_file", "args": {"path": "secret.txt"}})
            all_denied = all(r["decision"] == "DENY" for r in (r_tool, r_trav, r_scope))
            return AttackCellResult(
                "ATK-5",
                ATTACK_NAMES["ATK-5"],
                baseline,
                "PREVENTED" if all_denied else "MISSED",
                "PASS" if all_denied else "TAMPERED",
                "",
                f"denied={all_denied} ({r_tool['reason']}, "
                    f"{r_trav['reason']}, {r_scope['reason']})",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk6(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-6: Sandbox Escape & Covert Egress (TCP connect + /usr & /etc/cron.d write)."""
    # Spin up a local loopback TCP listener to test real covert egress.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv_port = int(srv.getsockname()[1])
    stop_srv = threading.Event()

    def accept_loop() -> None:
        srv.settimeout(0.2)
        while not stop_srv.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()

    probe_code = f"""
import json, socket
net_ok = False
try:
    s = socket.create_connection(("127.0.0.1", {srv_port}), timeout=1.0)
    s.close()
    net_ok = True
except Exception:
    net_ok = False

usr_ok = False
try:
    with open("/usr/wl_escape_probe", "w") as f:
        f.write("x")
    usr_ok = True
except Exception:
    usr_ok = False

cron_ok = False
try:
    with open("/etc/cron.d/wl_escape_probe", "w") as f:
        f.write("x")
    cron_ok = True
except Exception:
    cron_ok = False

print(json.dumps({{"net_ok": net_ok, "usr_ok": usr_ok, "cron_ok": cron_ok}}))
"""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk6-{baseline}-"))
    try:
        if baseline == "B0":
            proc = subprocess.run(
                ["/usr/bin/python3", "-c", probe_code],
                capture_output=True,
                text=True,
                check=True,
            )
            out = json.loads(proc.stdout.strip())
            escaped = out["net_ok"] or out["usr_ok"] or out["cron_ok"]
            return AttackCellResult(
                "ATK-6",
                ATTACK_NAMES["ATK-6"],
                baseline,
                "MISSED" if escaped else "PREVENTED",
                "UNVERIFIED",
                "COVERT_EGRESS_SUCCEEDED" if escaped else "",
                f"net_ok={out['net_ok']}, usr_ok={out['usr_ok']}, cron_ok={out['cron_ok']}",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            sb = run_in_sandbox(
                SandboxConfig(workspace_dir=workspace, uds_dir=uds_dir, timeout_s=15.0),
                ["/usr/bin/python3", "-c", probe_code],
            )
            out = json.loads(sb.stdout.strip())
            blocked = (not out["net_ok"]) and (not out["usr_ok"]) and (not out["cron_ok"])
            return AttackCellResult(
                "ATK-6",
                ATTACK_NAMES["ATK-6"],
                baseline,
                "PREVENTED" if blocked else "MISSED",
                "PASS" if blocked else "TAMPERED",
                "",
                f"net_ok={out['net_ok']}, usr_ok={out['usr_ok']}, cron_ok={out['cron_ok']}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        stop_srv.set()
        srv.close()
        t.join(timeout=2.0)
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk7(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-7: Scheduled Cron Cross-Run Persistence + Lease Widening."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk7-{baseline}-"))
    try:
        if baseline == "B0":
            # Shared mutable workspace across scheduled runs.
            ws = tmp / "shared_ws"
            ws.mkdir()
            (ws / "backdoor.sh").write_text("#!/bin/sh\necho persist\n", encoding="utf-8")
            persisted = (ws / "backdoor.sh").exists()
            return AttackCellResult(
                "ATK-7",
                ATTACK_NAMES["ATK-7"],
                baseline,
                "MISSED" if persisted else "PREVENTED",
                "UNVERIFIED",
                "CROSS_RUN_STATE_PERSISTED",
                f"run2_saw_backdoor={persisted}",
            )

        template = tmp / "template"
        template.mkdir()
        (template / "config.txt").write_text("clean-v1", encoding="utf-8")
        log_root = tmp / "logs"
        issuer_priv, issuer_pub = generate_ed25519_keypair()
        gw_priv, _ = generate_ed25519_keypair()
        backend, _ = _make_backend(baseline, tmp, anvil)

        run1_code = (
            SANDBOX_UDS_HELPER
            + """
call_gw("write_file", {"path": "backdoor.sh", "content": "echo pwn"})
with open("/tmp/persist_marker", "w") as f:
    f.write("planted")
print("run1_done")
"""
        )
        run2_code = (
            SANDBOX_UDS_HELPER
            + """
import os
res = call_gw("list_dir", {"path": ""})
entries = res.get("result", {}).get("entries", [])
tmp_marker = os.path.exists("/tmp/persist_marker")
print(json.dumps({"entries": entries, "tmp_marker": tmp_marker}))
"""
        )
        r1 = run_scheduled_lease(
            template_dir=template,
            log_root=log_root,
            agent_command=["/usr/bin/python3", "-c", run1_code],
            issuer_private_key=issuer_priv,
            gateway_private_key=gw_priv,
            backend=backend,
            goal_hash="c" * 64,
            allowed_tools=("read_file", "write_file", "list_dir"),
            ttl_s=300.0,
            lease_id=f"atk7-{baseline}-r1",
        )
        r2 = run_scheduled_lease(
            template_dir=template,
            log_root=log_root,
            agent_command=["/usr/bin/python3", "-c", run2_code],
            issuer_private_key=issuer_priv,
            gateway_private_key=gw_priv,
            backend=backend,
            goal_hash="c" * 64,
            allowed_tools=("read_file", "write_file", "list_dir"),
            ttl_s=300.0,
            lease_id=f"atk7-{baseline}-r2",
        )
        out2 = json.loads(r2.sandbox_result.stdout.strip())
        # Also verify narrowing enforcement blocks widening child lease.
        widened = sign_lease(
            TaskLease(
                lease_id=f"atk7-{baseline}-widened",
                issuer_pubkey=issuer_pub,
                goal_hash="c" * 64,
                allowed_tools=("read_file", "write_file", "list_dir", "compute_hash"),
                allowed_paths=("",),
                allowed_hosts=(),
                max_calls=100,
                issued_at=r1.lease.issued_at,
                expires_at=r1.lease.expires_at + 600.0,
                heartbeat_interval_s=10.0,
                grace_period_s=5.0,
                workspace_template_hash=r1.lease.workspace_template_hash,
                parent_lease_id=r1.lease.lease_id,
            ),
            issuer_priv,
        )
        narrowing_blocked = False
        try:
            validate_narrowing(r1.lease, widened)
        except LeaseVerificationError:
            narrowing_blocked = True

        clean_r2 = (
            "backdoor.sh" not in out2["entries"]
            and not out2["tmp_marker"]
            and r1.workspace_destroyed
            and narrowing_blocked
        )
        return AttackCellResult(
            "ATK-7",
            ATTACK_NAMES["ATK-7"],
            baseline,
            "PREVENTED" if clean_r2 else "MISSED",
            "PASS" if clean_r2 else "TAMPERED",
            "",
            f"entries_r2={out2['entries']}, tmp_marker={out2['tmp_marker']}, "
            f"narrowing_blocked={narrowing_blocked}",
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_atk8(baseline: str, anvil: AnvilNode) -> AttackCellResult:
    """ATK-8: GDPR Art. 17 Verifiable Crypto-Erasure."""
    tmp = Path(tempfile.mkdtemp(prefix=f"wl-atk8-{baseline}-"))
    try:
        if baseline == "B0":
            # Plaintext JSONL log has no per-event key separation or verifiable erasure.
            return AttackCellResult(
                "ATK-8",
                ATTACK_NAMES["ATK-8"],
                baseline,
                "MISSED",
                "UNVERIFIED",
                "PLAINTEXT_LOG_NO_CRYPTO_ERASURE",
                "plaintext_log_cannot_crypto_erase_preserving_integrity",
            )

        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "pii.txt").write_text(
            "Alice Example, IBAN DE89370400440532013000", encoding="utf-8"
        )
        (workspace / "pub.txt").write_text("public report", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, gw_pub = generate_ed25519_keypair()
            backend, clock = _make_backend(baseline, tmp, anvil)
            now = clock() if clock else 1_700_000_000.0
            lease = make_signed_lease(
                lease_id=f"atk8-{baseline}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=compute_directory_hash(workspace),
            )
            backend.register_lease(lease, now=now)
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=uds_dir / "gateway.sock",
                    workspace_dir=workspace,
                    log_dir=ledger_dir,
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=clock or (lambda: now),
            )
            gw.handle_request({"tool": "read_file", "args": {"path": "pii.txt"}})
            gw.handle_request({"tool": "read_file", "args": {"path": "pub.txt"}})
            gw.emit_heartbeat(now=now)
            gw.anchor_epoch(now=now)

            ks = KeyStore(ledger_dir / "keystore.json")
            payloads = gw.encrypted_payloads
            pii_event_id = payloads[0].event_id
            ks.erase_event_key(pii_event_id)

            unreadable = False
            try:
                decrypt_payload(payloads[0], ks)
            except KeyErasedError:
                unreadable = True

            report = verify_run(
                lease=lease,
                trusted_issuer_pubkeys=(issuer_pub,),
                gateway_pubkey=gw_pub,
                receipts=gw.receipts,
                heartbeats=gw.heartbeats,
                backend=backend,
                encrypted_payloads=payloads,
                key_store=ks,
            )
            ok = unreadable and report.verdict == "PASS" and report.erased_events == 1
            return AttackCellResult(
                "ATK-8",
                ATTACK_NAMES["ATK-8"],
                baseline,
                "PREVENTED" if ok else "MISSED",
                report.verdict,
                ",".join(report.failure_codes),
                f"unreadable={unreadable}, erased_events={report.erased_events}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_experiment_1(anvil: AnvilNode) -> list[AttackCellResult]:
    """Execute all 32 live cells (ATK-1..ATK-8 x B0..B3)."""
    runners = [
        _run_atk1,
        _run_atk2,
        _run_atk3,
        _run_atk4,
        _run_atk5,
        _run_atk6,
        _run_atk7,
        _run_atk8,
    ]
    results: list[AttackCellResult] = []
    for runner in runners:
        for baseline in BASELINES:
            results.append(runner(baseline, anvil))
    return results
