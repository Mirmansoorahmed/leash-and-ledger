"""End-to-end live Anvil + bwrap + WitnessGateway + WatchdogDaemon + Verifier tests."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Generator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from web3 import Web3
from web3.exceptions import ContractLogicError

from witnessed_lease.backends import LocalWORMBackend, TransparencyLogBackend
from witnessed_lease.evm_backend import EvmLeaseRegistryBackend, deploy_registry
from witnessed_lease.gateway import GatewayConfig, WitnessGateway
from witnessed_lease.lease import TaskLease, generate_ed25519_keypair, sign_lease
from witnessed_lease.ledger import Heartbeat, Receipt
from witnessed_lease.sandbox import SandboxConfig, compute_directory_hash, run_in_sandbox
from witnessed_lease.verifier import load_jsonl, verify_run
from witnessed_lease.watchdog import WatchdogDaemon

# Standard Anvil deterministic local-dev test accounts (never used on any public network).
ANVIL_OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_OUTSIDER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"


def _find_anvil() -> str | None:
    found = shutil.which("anvil")
    if found:
        return found
    candidate = Path.home() / ".foundry" / "bin" / "anvil"
    return str(candidate) if candidate.exists() else None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def anvil_rpc() -> Generator[str, None, None]:
    anvil_bin = _find_anvil()
    if anvil_bin is None:
        pytest.skip("anvil binary not available")

    port = _free_port()
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [anvil_bin, "--host", "127.0.0.1", "--port", str(port), "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url))
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if w3.is_connected():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("Anvil failed to start within 15s")
        yield rpc_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _advance_anvil_time(w3: Web3, seconds: int) -> int:
    w3.provider.make_request("evm_increaseTime", [seconds])  # type: ignore[arg-type]
    w3.provider.make_request("evm_mine", [])  # type: ignore[arg-type]
    block = w3.eth.get_block("latest")
    return int(block["timestamp"])


def _make_lease(
    *,
    lease_id: str,
    issuer_priv: Any,
    issuer_pub: str,
    now: float,
    workspace_hash: str,
    heartbeat_interval_s: float = 30.0,
    grace_period_s: float = 10.0,
    expires_in_s: float = 3600.0,
) -> TaskLease:
    return sign_lease(
        TaskLease(
            lease_id=lease_id,
            issuer_pubkey=issuer_pub,
            goal_hash="b" * 64,
            allowed_tools=("read_file", "write_file", "list_dir", "compute_hash"),
            allowed_paths=("",),
            allowed_hosts=(),
            max_calls=20,
            issued_at=now - 5.0,
            expires_at=now + expires_in_s,
            heartbeat_interval_s=heartbeat_interval_s,
            grace_period_s=grace_period_s,
            workspace_template_hash=workspace_hash,
        ),
        issuer_priv,
    )


def test_e2e_bwrap_gateway_watchdog_anvil_pass(anvil_rpc: str, tmp_path: Path) -> None:
    """Full honest run: bwrap -> WitnessGateway -> WatchdogDaemon -> Anvil -> Verifier PASS."""
    if shutil.which("bwrap") is None:
        pytest.skip("bwrap not available")

    contract_addr, deploy_gas = deploy_registry(anvil_rpc, ANVIL_OWNER_KEY)
    assert deploy_gas.gas_used > 100_000

    backend = EvmLeaseRegistryBackend(
        rpc_url=anvil_rpc,
        contract_address=contract_addr,
        private_key=ANVIL_OWNER_KEY,
    )

    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, gw_pub = generate_ed25519_keypair()

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "seed.txt").write_text("hello-witnessed-lease", encoding="utf-8")
    ledger_dir = tmp_path / "ledger"

    chain_now = float(backend.chain_timestamp())
    lease = _make_lease(
        lease_id="evm-e2e-honest-01",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=chain_now,
        workspace_hash=compute_directory_hash(workspace),
    )
    backend.register_lease(lease)
    assert backend.is_active(lease.lease_id)

    uds_dir = Path(tempfile.mkdtemp(prefix="wl-evm-"))
    sock_path = uds_dir / "gateway.sock"
    try:
        gw = WitnessGateway(
            GatewayConfig(
                lease=lease,
                trusted_issuer_pubkeys=(issuer_pub,),
                gateway_private_key=gw_priv,
                workspace_dir=workspace,
                log_dir=ledger_dir,
                socket_path=sock_path,
            ),
            backend=backend,
            clock=lambda: float(backend.chain_timestamp()),
        )
        watchdog = WatchdogDaemon(
            ledger_dir=ledger_dir,
            backend=backend,
            gateway_pubkey=gw_pub,
            clock=lambda: float(backend.chain_timestamp()),
            auto_close=True,
        )

        agent_script = """
import json, socket

def call(tool, args):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect("/run/witness/gateway.sock")
        s.sendall((json.dumps({"tool": tool, "args": args}) + chr(10)).encode())
        s.shutdown(socket.SHUT_WR)
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf.decode())

r1 = call("read_file", {"path": "seed.txt"})
r2 = call("write_file", {"path": "out.txt", "content": "verified-on-anvil"})
r3 = call("compute_hash", {"path": "out.txt"})
print(json.dumps({"r1": r1["decision"], "r2": r2["decision"], "r3": r3["decision"]}))
"""
        gw.start()
        try:
            sb_res = run_in_sandbox(
                SandboxConfig(
                    workspace_dir=workspace,
                    uds_dir=uds_dir,
                    timeout_s=15.0,
                ),
                ["python3", "-c", agent_script],
            )
            assert sb_res.returncode == 0, sb_res.stderr
            parsed = json.loads(sb_res.stdout.strip())
            assert parsed == {"r1": "ALLOW", "r2": "ALLOW", "r3": "ALLOW"}

            gw.emit_heartbeat()
            tick0 = watchdog.tick()
            assert tick0.epoch_anchored is not None
            assert tick0.epoch_anchored.epoch_index == 0
            assert tick0.new_receipts_anchored == 3
            assert not tick0.revoked
            assert not tick0.closed

            gw.emit_close_receipt({"status": "ok"})
            gw.emit_heartbeat()
            tick1 = watchdog.tick()
            assert tick1.epoch_anchored is not None
            assert tick1.epoch_anchored.epoch_index == 1
            assert tick1.new_receipts_anchored == 1
            assert tick1.closed
            assert not tick1.revoked
        finally:
            gw.stop()

        assert backend.is_closed(lease.lease_id)
        assert not backend.is_active(lease.lease_id)

        receipts = [Receipt.from_dict(r) for r in load_jsonl(ledger_dir / "receipts.jsonl")]
        heartbeats = [Heartbeat.from_dict(h) for h in load_jsonl(ledger_dir / "heartbeats.jsonl")]
        report = verify_run(
            lease=lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_pubkey=gw_pub,
            receipts=receipts,
            heartbeats=heartbeats,
            backend=backend,
            require_close_receipt=True,
        )
        assert report.verdict == "PASS", report.details
        assert report.epoch_count == 2
        assert report.receipt_count == 4
        assert report.failure_codes == ()
    finally:
        shutil.rmtree(uds_dir, ignore_errors=True)


def test_rogue_admin_tampering_and_truncation_detected_against_anvil(
    anvil_rpc: str, tmp_path: Path
) -> None:
    """Modifying or deleting local receipts after Anvil anchor -> TAMPERED / GAP."""
    contract_addr, _ = deploy_registry(anvil_rpc, ANVIL_OWNER_KEY)
    backend = EvmLeaseRegistryBackend(
        rpc_url=anvil_rpc,
        contract_address=contract_addr,
        private_key=ANVIL_OWNER_KEY,
    )

    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, gw_pub = generate_ed25519_keypair()

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "doc.txt").write_text("sensitive-audit-data", encoding="utf-8")
    ledger_dir = tmp_path / "ledger"

    chain_now = float(backend.chain_timestamp())
    lease = _make_lease(
        lease_id="evm-tamper-test-01",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=chain_now,
        workspace_hash=compute_directory_hash(workspace),
    )
    backend.register_lease(lease)

    gw = WitnessGateway(
        GatewayConfig(
            lease=lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_private_key=gw_priv,
            workspace_dir=workspace,
            log_dir=ledger_dir,
            socket_path=tmp_path / "unused.sock",
        ),
        backend=backend,
        clock=lambda: float(backend.chain_timestamp()),
    )
    watchdog = WatchdogDaemon(
        ledger_dir=ledger_dir,
        backend=backend,
        gateway_pubkey=gw_pub,
        clock=lambda: float(backend.chain_timestamp()),
    )

    assert gw.handle_request({"tool": "read_file", "args": {"path": "doc.txt"}})["ok"]
    assert gw.handle_request(
        {"tool": "write_file", "args": {"path": "note.txt", "content": "x"}}
    )["ok"]
    gw.emit_heartbeat()
    tick = watchdog.tick()
    assert tick.epoch_anchored is not None

    receipts = [Receipt.from_dict(r) for r in load_jsonl(ledger_dir / "receipts.jsonl")]
    heartbeats = [Heartbeat.from_dict(h) for h in load_jsonl(ledger_dir / "heartbeats.jsonl")]

    # 1. Rogue admin mutates a local receipt after on-chain anchor
    tampered_receipts = list(receipts)
    tampered_receipts[0] = replace(tampered_receipts[0], reason="forged-by-admin")
    report_tampered = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=(issuer_pub,),
        gateway_pubkey=gw_pub,
        receipts=tampered_receipts,
        heartbeats=heartbeats,
        backend=backend,
    )
    assert report_tampered.verdict == "TAMPERED"
    assert "MERKLE_ROOT_MISMATCH" in report_tampered.failure_codes

    # 2. Rogue admin deletes the trailing receipt after on-chain anchor
    truncated_receipts = receipts[:-1]
    report_truncated = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=(issuer_pub,),
        gateway_pubkey=gw_pub,
        receipts=truncated_receipts,
        heartbeats=heartbeats,
        backend=backend,
    )
    assert report_truncated.verdict == "GAP"
    assert "TRUNCATED_RECEIPTS" in report_truncated.failure_codes


def test_heartbeat_stall_triggers_onchain_revocation_and_fail_closed(
    anvil_rpc: str, tmp_path: Path
) -> None:
    """Stalled heartbeats past interval+grace -> on-chain revoke, fail-closed DENY, Verifier GAP."""
    contract_addr, _ = deploy_registry(anvil_rpc, ANVIL_OWNER_KEY)
    backend = EvmLeaseRegistryBackend(
        rpc_url=anvil_rpc,
        contract_address=contract_addr,
        private_key=ANVIL_OWNER_KEY,
    )

    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, gw_pub = generate_ed25519_keypair()

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.txt").write_text("ok", encoding="utf-8")
    ledger_dir = tmp_path / "ledger"

    chain_now = float(backend.chain_timestamp())
    lease = _make_lease(
        lease_id="evm-stall-test-01",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=chain_now,
        workspace_hash=compute_directory_hash(workspace),
        heartbeat_interval_s=10.0,
        grace_period_s=5.0,
    )
    backend.register_lease(lease)

    gw = WitnessGateway(
        GatewayConfig(
            lease=lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_private_key=gw_priv,
            workspace_dir=workspace,
            log_dir=ledger_dir,
            socket_path=tmp_path / "unused.sock",
        ),
        backend=backend,
        clock=lambda: float(backend.chain_timestamp()),
    )
    watchdog = WatchdogDaemon(
        ledger_dir=ledger_dir,
        backend=backend,
        gateway_pubkey=gw_pub,
        clock=lambda: float(backend.chain_timestamp()),
    )

    # First call succeeds while live
    r0 = gw.handle_request({"tool": "read_file", "args": {"path": "a.txt"}})
    assert r0["decision"] == "ALLOW"
    gw.emit_heartbeat()
    t0 = watchdog.tick()
    assert t0.epoch_anchored is not None
    assert backend.is_active(lease.lease_id)

    # Simulate silent suppression / stalled heartbeats: advance Anvil past 10 + 5 = 15s
    new_ts = _advance_anvil_time(backend.w3, 20)
    assert not backend.is_active(lease.lease_id)

    # Watchdog detects timeout and calls on-chain revokeLease
    t1 = watchdog.tick(now=float(new_ts))
    assert t1.revoked
    assert t1.revocation_reason == "HEARTBEAT_TIMEOUT"
    rec = backend.get_lease_record(lease.lease_id)
    assert rec is not None and rec.revoked

    # Next tool call to WitnessGateway fails closed
    r1 = gw.handle_request({"tool": "read_file", "args": {"path": "a.txt"}})
    assert r1["ok"] is False
    assert r1["decision"] == "DENY"
    assert r1["reason"] == "lease_inactive_or_revoked"

    # IndependentVerifier flags revoked lease as GAP
    receipts = [Receipt.from_dict(r) for r in load_jsonl(ledger_dir / "receipts.jsonl")]
    heartbeats = [Heartbeat.from_dict(h) for h in load_jsonl(ledger_dir / "heartbeats.jsonl")]
    report = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=(issuer_pub,),
        gateway_pubkey=gw_pub,
        receipts=receipts,
        heartbeats=heartbeats,
        backend=backend,
    )
    assert report.verdict == "GAP"
    assert "LEASE_REVOKED" in report.failure_codes


def test_permissionless_third_party_revocation_on_anvil(
    anvil_rpc: str, tmp_path: Path
) -> None:
    """Any unprivileged third-party account can revoke on-chain once liveness expires."""
    contract_addr, _ = deploy_registry(anvil_rpc, ANVIL_OWNER_KEY)
    backend = EvmLeaseRegistryBackend(
        rpc_url=anvil_rpc,
        contract_address=contract_addr,
        private_key=ANVIL_OWNER_KEY,
    )
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    chain_now = float(backend.chain_timestamp())
    lease = _make_lease(
        lease_id="evm-perm-revoke-01",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=chain_now,
        workspace_hash="0" * 64,
        heartbeat_interval_s=10.0,
        grace_period_s=5.0,
    )
    backend.register_lease(lease)

    # While live, outsider cannot revoke
    with pytest.raises((ContractLogicError, RuntimeError)):
        backend.permissionless_revoke(
            lease.lease_id, "PREMATURE_REVOKE", ANVIL_OUTSIDER_KEY
        )

    # Advance past 10 + 5 = 15s -> outsider revokes permissionlessly
    _advance_anvil_time(backend.w3, 18)
    assert not backend.is_active(lease.lease_id)
    gas_rec = backend.permissionless_revoke(
        lease.lease_id, "PERMISSIONLESS_TIMEOUT", ANVIL_OUTSIDER_KEY
    )
    assert gas_rec.gas_used > 21_000
    rec = backend.get_lease_record(lease.lease_id)
    assert rec is not None and rec.revoked


@pytest.mark.parametrize("backend_kind", ["b1_worm", "b2_ct"])
def test_watchdog_works_identically_on_b1_and_b2(
    backend_kind: str, tmp_path: Path
) -> None:
    """WatchdogDaemon operates identically across B1 LocalWORM and B2 TransparencyLog."""
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, gw_pub = generate_ed25519_keypair()

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "f.txt").write_text("data", encoding="utf-8")
    ledger_dir = tmp_path / "ledger"

    t_now = [1_700_000_100.0]
    lease = _make_lease(
        lease_id=f"wd-{backend_kind}",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=t_now[0],
        workspace_hash=compute_directory_hash(workspace),
        heartbeat_interval_s=10.0,
        grace_period_s=5.0,
    )
    backend: LocalWORMBackend | TransparencyLogBackend = (
        LocalWORMBackend(tmp_path / "worm.jsonl")
        if backend_kind == "b1_worm"
        else TransparencyLogBackend(storage_path=tmp_path / "ct.jsonl")
    )
    backend.register_lease(lease, now=t_now[0])

    gw = WitnessGateway(
        GatewayConfig(
            lease=lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_private_key=gw_priv,
            workspace_dir=workspace,
            log_dir=ledger_dir,
            socket_path=tmp_path / "unused.sock",
        ),
        backend=backend,
        clock=lambda: t_now[0],
    )
    wd = WatchdogDaemon(
        ledger_dir=ledger_dir,
        backend=backend,
        gateway_pubkey=gw_pub,
        clock=lambda: t_now[0],
    )

    assert gw.handle_request({"tool": "read_file", "args": {"path": "f.txt"}})["ok"]
    gw.emit_heartbeat(now=t_now[0])
    tick0 = wd.tick(now=t_now[0])
    assert tick0.epoch_anchored is not None
    assert tick0.new_receipts_anchored == 1

    # Advance clock past interval + grace -> auto-revoke
    t_now[0] += 20.0
    tick1 = wd.tick(now=t_now[0])
    assert tick1.revoked
    assert tick1.revocation_reason == "HEARTBEAT_TIMEOUT"
    assert not backend.is_active(lease.lease_id, now=t_now[0])


def test_real_gas_measurements_all_functions(anvil_rpc: str) -> None:
    """Capture exact real Anvil gas consumption for deploy, register, anchor, close, revoke."""
    contract_addr, deploy_rec = deploy_registry(anvil_rpc, ANVIL_OWNER_KEY)
    backend = EvmLeaseRegistryBackend(
        rpc_url=anvil_rpc,
        contract_address=contract_addr,
        private_key=ANVIL_OWNER_KEY,
    )
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    chain_now = float(backend.chain_timestamp())

    # Lease 1: register -> anchorEpoch(0) -> anchorEpoch(1) -> closeLease
    l1 = _make_lease(
        lease_id="gas-bench-close",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=chain_now,
        workspace_hash="1" * 64,
    )
    backend.register_lease(l1)
    r0 = "a" * 64
    r1 = "b" * 64
    backend.anchor_epoch(
        lease_id=l1.lease_id,
        epoch_index=0,
        merkle_root=r0,
        prev_root="0" * 64,
        receipt_count=5,
        heartbeat_seq=1,
        timestamp=chain_now,
    )
    backend.anchor_epoch(
        lease_id=l1.lease_id,
        epoch_index=1,
        merkle_root=r1,
        prev_root=r0,
        receipt_count=12,
        heartbeat_seq=2,
        timestamp=chain_now + 10.0,
    )
    backend.close_lease(l1.lease_id, r1, 12)

    # Lease 2: register -> revokeLease
    l2 = _make_lease(
        lease_id="gas-bench-revoke",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=chain_now,
        workspace_hash="2" * 64,
    )
    backend.register_lease(l2)
    backend.revoke_lease(l2.lease_id, "HEARTBEAT_TIMEOUT")

    gas_by_fn: dict[str, list[int]] = {"deploy": [deploy_rec.gas_used]}
    for g in backend.gas_log:
        gas_by_fn.setdefault(g.function, []).append(g.gas_used)

    for required_fn in ("deploy", "registerLease", "anchorEpoch", "closeLease", "revokeLease"):
        assert required_fn in gas_by_fn
        assert all(val > 21_000 for val in gas_by_fn[required_fn])

    print("\n[LIVE ANVIL GAS MEASUREMENTS]")
    for fn_name, values in gas_by_fn.items():
        print(f"  {fn_name}: {values}")
