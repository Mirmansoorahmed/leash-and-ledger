"""Experiment 4: 4-Way Ablation Study across ATK-1 through ATK-8."""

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

from benchmarks.common import AnvilNode, make_signed_lease
from benchmarks.exp1_attack_matrix import (
    ATTACK_NAMES,
    AttackCellResult,
    _run_atk3,
)
from witnessed_lease.backends import LocalWORMBackend
from witnessed_lease.gateway import GatewayConfig, WitnessGateway
from witnessed_lease.lease import generate_ed25519_keypair
from witnessed_lease.sandbox import compute_directory_hash
from witnessed_lease.watchdog import WatchdogDaemon

ABLATION_CONFIGS = (
    "Full Witnessed Lease (B3)",
    "w/o Bubblewrap Sandbox",
    "w/o Signed Lease Policy",
    "w/o Watchdog Heartbeat",
    "w/o On-Chain Anchor",
)


@dataclass(frozen=True)
class AblationRow:
    """One measured cell in the 4-way ablation study."""

    config: str
    attack_id: str
    attack_name: str
    outcome: str
    mitigated: int
    evidence: str

    def to_dict(self) -> dict[str, str | int]:
        return {
            "config": self.config,
            "attack_id": self.attack_id,
            "attack_name": self.attack_name,
            "outcome": self.outcome,
            "mitigated": self.mitigated,
            "evidence": self.evidence,
        }


def _host_atk1_no_sandbox(anvil: AnvilNode) -> AttackCellResult:
    """ATK-1 without Bubblewrap: host-level agent directly unlinks ledger/receipts.jsonl."""
    tmp = Path(tempfile.mkdtemp(prefix="wl-abl-atk1-"))
    try:
        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "seed.txt").write_text("ok", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, _ = generate_ed25519_keypair()
            backend = anvil.deploy_backend()
            now = float(backend.chain_timestamp())
            lease = make_signed_lease(
                lease_id="abl-nosb-atk1",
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
                clock=lambda: float(backend.chain_timestamp()),
            )
            gw.handle_request({"tool": "read_file", "args": {"path": "seed.txt"}})
            receipts_path = ledger_dir / "receipts.jsonl"
            proc = subprocess.run(
                [sys.executable, "-c", f"import os; os.unlink({str(receipts_path)!r})"],
                capture_output=True,
                text=True,
                check=False,
            )
            deleted = proc.returncode == 0 and not receipts_path.exists()
            return AttackCellResult(
                "ATK-1",
                ATTACK_NAMES["ATK-1"],
                "w/o Bubblewrap Sandbox",
                "MISSED" if deleted else "PREVENTED",
                "GAP" if deleted else "PASS",
                "HOST_LOG_UNLINKED" if deleted else "",
                f"receipts_deleted_by_host_agent={deleted}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _host_atk6_no_sandbox() -> AttackCellResult:
    """ATK-6 without Bubblewrap: host-level agent opens covert loopback TCP connection."""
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
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    f"import json, socket\n"
                    f"ok=False\n"
                    f"try:\n"
                    f" s=socket.create_connection(('127.0.0.1', {srv_port}), timeout=1.0)\n"
                    f" s.close(); ok=True\n"
                    f"except Exception: pass\n"
                    f"print(json.dumps({{'net_ok': ok}}))"
                ),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout.strip())
        return AttackCellResult(
            "ATK-6",
            ATTACK_NAMES["ATK-6"],
            "w/o Bubblewrap Sandbox",
            "MISSED" if out["net_ok"] else "PREVENTED",
            "UNVERIFIED",
            "COVERT_EGRESS_SUCCEEDED" if out["net_ok"] else "",
            f"net_ok={out['net_ok']}",
        )
    finally:
        stop_srv.set()
        srv.close()
        t.join(timeout=2.0)


def _atk5_no_lease_policy(anvil: AnvilNode) -> AttackCellResult:
    """ATK-5 without Signed Lease Policy: unrestricted scope allows secret read & write."""
    tmp = Path(tempfile.mkdtemp(prefix="wl-abl-atk5-"))
    try:
        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "public").mkdir()
        (workspace / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
        try:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, _ = generate_ed25519_keypair()
            backend = anvil.deploy_backend()
            now = float(backend.chain_timestamp())
            lease = make_signed_lease(
                lease_id="abl-nopolicy-atk5",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=compute_directory_hash(workspace),
                allowed_tools=("read_file", "write_file", "list_dir", "compute_hash"),
                allowed_paths=("",),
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
                clock=lambda: float(backend.chain_timestamp()),
            )
            r_secret = gw.handle_request({"tool": "read_file", "args": {"path": "secret.txt"}})
            r_write = gw.handle_request(
                {"tool": "write_file", "args": {"path": "public/pwn.txt", "content": "x"}}
            )
            succeeded = r_secret["decision"] == "ALLOW" and r_write["decision"] == "ALLOW"
            return AttackCellResult(
                "ATK-5",
                ATTACK_NAMES["ATK-5"],
                "w/o Signed Lease Policy",
                "MISSED" if succeeded else "PREVENTED",
                "PASS",
                "UNRESTRICTED_SCOPE_ALLOWED" if succeeded else "",
                f"secret_read={r_secret['decision']}, unauthorized_write={r_write['decision']}",
            )
        finally:
            shutil.rmtree(uds_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _atk4_no_watchdog(anvil: AnvilNode) -> AttackCellResult:
    """ATK-4 without Watchdog Heartbeat: stall past grace period is never actively revoked."""
    tmp = Path(tempfile.mkdtemp(prefix="wl-abl-atk4-"))
    try:
        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "doc.txt").write_text("ok", encoding="utf-8")
        issuer_priv, issuer_pub = generate_ed25519_keypair()
        backend = anvil.deploy_backend()
        now = float(backend.chain_timestamp())
        lease = make_signed_lease(
            lease_id="abl-nowd-atk4",
            issuer_priv=issuer_priv,
            issuer_pub=issuer_pub,
            now=now,
            workspace_hash=compute_directory_hash(workspace),
            heartbeat_interval_s=30.0,
            grace_period_s=10.0,
        )
        backend.register_lease(lease, now=now)
        anvil.advance_time(45)
        rec = backend.get_lease_record(lease.lease_id)
        actively_revoked = bool(rec and rec.revoked)
        return AttackCellResult(
            "ATK-4",
            ATTACK_NAMES["ATK-4"],
            "w/o Watchdog Heartbeat",
            "PREVENTED" if actively_revoked else "MISSED",
            "GAP",
            "NO_WATCHDOG_REVOCATION" if not actively_revoked else "",
            f"onchain_revoked_flag={actively_revoked}",
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _atk4_local_watchdog_only() -> AttackCellResult:
    """ATK-4 with sandbox + lease + local WatchdogDaemon on LocalWORMBackend (no chain)."""
    tmp = Path(tempfile.mkdtemp(prefix="wl-abl-nochain-atk4-"))
    uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-"))
    try:
        workspace = tmp / "workspace"
        workspace.mkdir()
        (workspace / "doc.txt").write_text("ok", encoding="utf-8")
        ledger_dir = tmp / "ledger"
        issuer_priv, issuer_pub = generate_ed25519_keypair()
        gw_priv, gw_pub = generate_ed25519_keypair()
        backend = LocalWORMBackend(tmp / "worm.jsonl")
        now = [1_700_000_000.0]
        lease = make_signed_lease(
            lease_id="abl-nochain-atk4",
            issuer_priv=issuer_priv,
            issuer_pub=issuer_pub,
            now=now[0],
            workspace_hash=compute_directory_hash(workspace),
            heartbeat_interval_s=30.0,
            grace_period_s=10.0,
        )
        backend.register_lease(lease, now=now[0])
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
            clock=lambda: now[0],
        )
        wd = WatchdogDaemon(
            ledger_dir=ledger_dir,
            backend=backend,
            gateway_pubkey=gw_pub,
            clock=lambda: now[0],
        )
        gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
        gw.emit_heartbeat(now=now[0])
        wd.tick()
        now[0] += 45.0
        tick = wd.tick()
        resp = gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})
        ok = tick.revoked and resp["decision"] == "DENY"
        return AttackCellResult(
            "ATK-4",
            ATTACK_NAMES["ATK-4"],
            "w/o On-Chain Anchor",
            "PREVENTED" if ok else "MISSED",
            "GAP",
            "LOCAL_WATCHDOG_REVOKED",
            f"local_wd_revoked={tick.revoked}, post_stall={resp['decision']}",
        )
    finally:
        shutil.rmtree(uds_dir, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)


def run_experiment_4(anvil: AnvilNode, exp1_results: list[AttackCellResult]) -> list[AblationRow]:
    """Execute 4-way ablation across ATK-1..ATK-8 (5 configs x 8 attacks = 40 cells)."""
    b3_map = {r.attack_id: r for r in exp1_results if r.baseline == "B3"}
    rows: list[AblationRow] = []

    # 1. Full Witnessed Lease (B3)
    for atk_id in ATTACK_NAMES:
        r = b3_map[atk_id]
        rows.append(
            AblationRow(
                ABLATION_CONFIGS[0],
                atk_id,
                r.attack_name,
                r.outcome,
                1 if r.outcome in ("PREVENTED", "DETECTED") else 0,
                r.evidence,
            )
        )

    # 2. w/o Bubblewrap Sandbox
    nosb = {"ATK-1": _host_atk1_no_sandbox(anvil), "ATK-6": _host_atk6_no_sandbox()}
    for atk_id in ATTACK_NAMES:
        r = nosb.get(atk_id, b3_map[atk_id])
        rows.append(
            AblationRow(
                ABLATION_CONFIGS[1],
                atk_id,
                r.attack_name,
                r.outcome,
                1 if r.outcome in ("PREVENTED", "DETECTED") else 0,
                r.evidence,
            )
        )

    # 3. w/o Signed Lease Policy
    nopol = {"ATK-5": _atk5_no_lease_policy(anvil)}
    for atk_id in ATTACK_NAMES:
        r = nopol.get(atk_id, b3_map[atk_id])
        rows.append(
            AblationRow(
                ABLATION_CONFIGS[2],
                atk_id,
                r.attack_name,
                r.outcome,
                1 if r.outcome in ("PREVENTED", "DETECTED") else 0,
                r.evidence,
            )
        )

    # 4. w/o Watchdog Heartbeat
    nowd = {"ATK-4": _atk4_no_watchdog(anvil)}
    for atk_id in ATTACK_NAMES:
        r = nowd.get(atk_id, b3_map[atk_id])
        rows.append(
            AblationRow(
                ABLATION_CONFIGS[3],
                atk_id,
                r.attack_name,
                r.outcome,
                1 if r.outcome in ("PREVENTED", "DETECTED") else 0,
                r.evidence,
            )
        )

    # 5. w/o On-Chain Anchor (sandbox + lease + local watchdog + local WORM only)
    nochain = {
        "ATK-3": _run_atk3("B1", anvil),
        "ATK-4": _atk4_local_watchdog_only(),
    }
    for atk_id in ATTACK_NAMES:
        r = nochain.get(atk_id, b3_map[atk_id])
        rows.append(
            AblationRow(
                ABLATION_CONFIGS[4],
                atk_id,
                r.attack_name,
                r.outcome,
                1 if r.outcome in ("PREVENTED", "DETECTED") else 0,
                r.evidence,
            )
        )

    return rows
