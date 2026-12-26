"""Experiment 3: Performance & Cost Microbenchmarks.

Measures:
  3a. Per-tool-call latency (N=200 per baseline: B0, B1, B2, B3) + crypto/IPC breakdown.
  3b. Stateless cron bwrap cold-start latency (N=30 full runs).
  3c. Merkle batching & on-chain gas scaling (N in {1, 10, 50, 100, 500, 1000}) on live Anvil.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from benchmarks.common import AnvilNode, make_signed_lease, summarize_ms
from witnessed_lease.backends import (
    AnchorBackend,
    LocalWORMBackend,
    TransparencyLogBackend,
)
from witnessed_lease.crypto import KeyStore, encrypt_payload
from witnessed_lease.gateway import GatewayConfig, WitnessClient, WitnessGateway
from witnessed_lease.lease import (
    generate_ed25519_keypair,
    sign_bytes,
    verify_lease,
)
from witnessed_lease.ledger import GENESIS_HASH, MerkleTree, Receipt
from witnessed_lease.sandbox import compute_directory_hash, run_scheduled_lease

N_LATENCY_CALLS = 200
N_CRON_RUNS = 30
BATCH_SIZES = (1, 10, 50, 100, 500, 1000)

# Documented sensitivity parameters for Base L2 USD cost estimation from measured gas.
ETH_USD_REF = 2500.0
BASE_L2_GWEI_LOW = 0.01
BASE_L2_GWEI_HIGH = 0.10


def _gas_to_usd(gas_used: float, gwei: float, eth_usd: float = ETH_USD_REF) -> float:
    return gas_used * (gwei * 1e-9) * eth_usd


def run_latency_benchmarks(
    anvil: AnvilNode,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Measure per-tool-call latency (N=200) for B0..B3 and cryptographic/IPC breakdown."""
    tmp = Path(tempfile.mkdtemp(prefix="wl-exp3-lat-"))
    uds_dir = Path(tempfile.mkdtemp(prefix="wl-uds-lat-"))
    try:
        ws = tmp / "workspace"
        ws.mkdir()
        sample_file = ws / "doc.txt"
        sample_file.write_text("witnessed-lease benchmark payload " * 16, encoding="utf-8")
        ws_hash = compute_directory_hash(ws)

        latency_rows: list[dict[str, Any]] = []

        # --- B0: direct local file read + JSONL append ---
        b0_log = tmp / "b0.jsonl"
        for _ in range(10):  # warm-up
            _ = sample_file.read_bytes()
        b0_samples: list[float] = []
        for i in range(N_LATENCY_CALLS):
            t0 = time.perf_counter()
            raw = sample_file.read_bytes().decode("utf-8")
            with b0_log.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"seq": i, "tool": "read_file", "bytes": len(raw)}) + "\n")
            b0_samples.append((time.perf_counter() - t0) * 1000.0)
        latency_rows.append(
            {
                "baseline": "B0",
                "description": "Direct Local + JSONL",
                **summarize_ms(b0_samples).to_dict(),
            }
        )

        # --- B1, B2, B3 via real UDS WitnessClient -> WitnessGateway ---
        evm_backend = anvil.deploy_backend()
        configs: list[tuple[str, str, AnchorBackend, Any]] = [
            ("B1", "UDS Gateway + Local WORM", LocalWORMBackend(tmp / "b1_worm.jsonl"), None),
            (
                "B2",
                "UDS Gateway + Transparency Log",
                TransparencyLogBackend(
                    storage_path=tmp / "b2_tlog.jsonl",
                    log_private_key=generate_ed25519_keypair()[0],
                ),
                None,
            ),
            (
                "B3",
                "UDS Gateway + Live Anvil EVM",
                evm_backend,
                lambda: float(evm_backend.chain_timestamp()),
            ),
        ]
        for bname, desc, backend, clock in configs:
            issuer_priv, issuer_pub = generate_ed25519_keypair()
            gw_priv, _ = generate_ed25519_keypair()
            now = clock() if clock else time.time()
            lease = make_signed_lease(
                lease_id=f"lat-{bname}",
                issuer_priv=issuer_priv,
                issuer_pub=issuer_pub,
                now=now,
                workspace_hash=ws_hash,
                max_calls=N_LATENCY_CALLS + 50,
            )
            backend.register_lease(lease, now=now)
            sock_path = uds_dir / f"{bname}.sock"
            gw = WitnessGateway(
                GatewayConfig(
                    socket_path=sock_path,
                    workspace_dir=ws,
                    log_dir=tmp / f"ledger_{bname}",
                    lease=lease,
                    trusted_issuer_pubkeys=(issuer_pub,),
                    gateway_private_key=gw_priv,
                ),
                backend=backend,
                clock=clock or time.time,
            )
            samples: list[float] = []
            with gw:
                client = WitnessClient(sock_path)
                for _ in range(10):  # warm-up
                    resp = client.call_tool("read_file", {"path": "doc.txt"})
                    assert resp["ok"]
                for _ in range(N_LATENCY_CALLS):
                    t0 = time.perf_counter()
                    resp = client.call_tool("read_file", {"path": "doc.txt"})
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    assert resp["ok"]
                    samples.append(dt_ms)
            latency_rows.append(
                {"baseline": bname, "description": desc, **summarize_ms(samples).to_dict()}
            )

        # --- Cryptographic & IPC Component Breakdown (N=200 each) ---
        issuer_priv, issuer_pub = generate_ed25519_keypair()
        gw_priv, _ = generate_ed25519_keypair()
        now_chain = float(evm_backend.chain_timestamp())
        lease_bd = make_signed_lease(
            lease_id="breakdown-01",
            issuer_priv=issuer_priv,
            issuer_pub=issuer_pub,
            now=now_chain,
            workspace_hash=ws_hash,
            max_calls=500,
        )
        evm_backend.register_lease(lease_bd, now=now_chain)

        s_verify: list[float] = []
        for _ in range(N_LATENCY_CALLS):
            t0 = time.perf_counter()
            verify_lease(lease_bd, (issuer_pub,), now=now_chain)
            s_verify.append((time.perf_counter() - t0) * 1000.0)

        ks = KeyStore()
        payload = {
            "tool": "read_file",
            "args": {"path": "doc.txt"},
            "result": {"content": "x" * 512},
        }
        s_aead: list[float] = []
        for i in range(N_LATENCY_CALLS):
            t0 = time.perf_counter()
            encrypt_payload(f"ev-{i}", payload, b"breakdown-01", ks)
            s_aead.append((time.perf_counter() - t0) * 1000.0)

        sample_bytes = b'{"lease_id":"breakdown-01","seq":1,"tool":"read_file","decision":"ALLOW"}'
        s_sign: list[float] = []
        for _ in range(N_LATENCY_CALLS):
            t0 = time.perf_counter()
            sign_bytes(gw_priv, sample_bytes)
            s_sign.append((time.perf_counter() - t0) * 1000.0)

        s_evm: list[float] = []
        for _ in range(N_LATENCY_CALLS):
            t0 = time.perf_counter()
            assert evm_backend.is_active(lease_bd.lease_id)
            s_evm.append((time.perf_counter() - t0) * 1000.0)

        breakdown_rows = [
            {"component": "Ed25519 Lease Verify", **summarize_ms(s_verify).to_dict()},
            {"component": "AES-256-GCM + HMAC Commit", **summarize_ms(s_aead).to_dict()},
            {"component": "Ed25519 Receipt Sign", **summarize_ms(s_sign).to_dict()},
            {"component": "Anvil EVM isActive eth_call", **summarize_ms(s_evm).to_dict()},
        ]
        return latency_rows, breakdown_rows
    finally:
        shutil.rmtree(uds_dir, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)


def run_cron_coldstart_benchmark() -> list[dict[str, Any]]:
    """Measure N=30 full stateless cron bwrap cold-start lifecycles."""
    tmp = Path(tempfile.mkdtemp(prefix="wl-exp3-cron-"))
    try:
        template = tmp / "template"
        template.mkdir()
        (template / "config.yaml").write_text("mode: audit\n", encoding="utf-8")
        (template / "data.txt").write_text("scheduled input\n", encoding="utf-8")
        log_root = tmp / "logs"

        issuer_priv, _ = generate_ed25519_keypair()
        gw_priv, _ = generate_ed25519_keypair()
        backend = LocalWORMBackend(tmp / "cron_worm.jsonl")

        cmd = ["/usr/bin/python3", "-c", "print('ok')"]

        for i in range(2):
            run_scheduled_lease(
                template_dir=template,
                log_root=log_root,
                agent_command=cmd,
                issuer_private_key=issuer_priv,
                gateway_private_key=gw_priv,
                backend=backend,
                goal_hash="d" * 64,
                allowed_tools=("read_file",),
                lease_id=f"cron-warm-{i}",
            )

        samples: list[float] = []
        per_run_rows: list[dict[str, Any]] = []
        for i in range(N_CRON_RUNS):
            t0 = time.perf_counter()
            res = run_scheduled_lease(
                template_dir=template,
                log_root=log_root,
                agent_command=cmd,
                issuer_private_key=issuer_priv,
                gateway_private_key=gw_priv,
                backend=backend,
                goal_hash="d" * 64,
                allowed_tools=("read_file",),
                lease_id=f"cron-bench-{i}",
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert res.sandbox_result.returncode == 0
            assert res.workspace_destroyed
            samples.append(dt_ms)
            per_run_rows.append({"run_index": i + 1, "coldstart_ms": round(dt_ms, 4)})

        stats = summarize_ms(samples)
        per_run_rows.append(
            {
                "run_index": "SUMMARY",
                "coldstart_ms": round(stats.p50_ms, 4),
                "mean_ms": round(stats.mean_ms, 4),
                "std_ms": round(stats.std_ms, 4),
                "min_ms": round(stats.min_ms, 4),
                "p50_ms": round(stats.p50_ms, 4),
                "p95_ms": round(stats.p95_ms, 4),
                "p99_ms": round(stats.p99_ms, 4),
                "max_ms": round(stats.max_ms, 4),
            }
        )
        return per_run_rows
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_gas_batching_benchmark(
    anvil: AnvilNode,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Measure real Anvil gas & Merkle build time for N in {1, 10, 50, 100, 500, 1000}."""
    backend = anvil.deploy_backend()
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, _ = generate_ed25519_keypair()

    receipts: list[Receipt] = []
    prev_h = GENESIS_HASH
    base_ts = float(backend.chain_timestamp())
    for seq in range(max(BATCH_SIZES)):
        draft = Receipt(
            seq=seq,
            lease_id="gas-batch-template",
            timestamp=base_ts + seq * 0.001,
            tool_name="read_file",
            decision="ALLOW",
            reason="ok",
            payload_commitment=f"{seq:064x}",
            prev_receipt_hash=prev_h,
            receipt_hash="",
            gateway_sig="",
        )
        r_hash = draft.compute_hash()
        r = Receipt(
            seq=draft.seq,
            lease_id=draft.lease_id,
            timestamp=draft.timestamp,
            tool_name=draft.tool_name,
            decision=draft.decision,
            reason=draft.reason,
            payload_commitment=draft.payload_commitment,
            prev_receipt_hash=draft.prev_receipt_hash,
            receipt_hash=r_hash,
            gateway_sig=sign_bytes(gw_priv, bytes.fromhex(r_hash)),
        )
        prev_h = r.receipt_hash
        receipts.append(r)

    rows: list[dict[str, Any]] = []
    lifecycle_gas: dict[str, int] = {}

    for batch_n in BATCH_SIZES:
        now = float(backend.chain_timestamp())
        lease = make_signed_lease(
            lease_id=f"gas-batch-n{batch_n}",
            issuer_priv=issuer_priv,
            issuer_pub=issuer_pub,
            now=now,
            workspace_hash="e" * 64,
            max_calls=batch_n + 10,
        )
        backend.register_lease(lease, now=now)
        reg_gas = backend.gas_log[-1].gas_used
        if "registerLease" not in lifecycle_gas:
            lifecycle_gas["registerLease"] = reg_gas

        t0 = time.perf_counter()
        tree = MerkleTree()
        for r in receipts[:batch_n]:
            tree.append(r.leaf_bytes())
        root = tree.root()
        merkle_ms = (time.perf_counter() - t0) * 1000.0

        backend.anchor_epoch(
            lease_id=lease.lease_id,
            epoch_index=0,
            merkle_root=root,
            prev_root=GENESIS_HASH,
            receipt_count=batch_n,
            heartbeat_seq=0,
            timestamp=now,
        )
        anchor_gas = backend.gas_log[-1].gas_used
        amortized_gas = anchor_gas / batch_n

        rows.append(
            {
                "batch_size": batch_n,
                "merkle_build_ms": round(merkle_ms, 4),
                "anchor_tx_gas": anchor_gas,
                "amortized_gas_per_receipt": round(amortized_gas, 2),
                "est_usd_per_epoch_0_01gwei": round(_gas_to_usd(anchor_gas, BASE_L2_GWEI_LOW), 8),
                "est_usd_per_receipt_0_01gwei": round(
                    _gas_to_usd(amortized_gas, BASE_L2_GWEI_LOW), 10
                ),
                "est_usd_per_epoch_0_10gwei": round(_gas_to_usd(anchor_gas, BASE_L2_GWEI_HIGH), 8),
                "est_usd_per_receipt_0_10gwei": round(
                    _gas_to_usd(amortized_gas, BASE_L2_GWEI_HIGH), 10
                ),
            }
        )

        if batch_n == 100:
            backend.close_lease(lease.lease_id, root, batch_n)
            lifecycle_gas["closeLease"] = backend.gas_log[-1].gas_used

    now = float(backend.chain_timestamp())
    rev_lease = make_signed_lease(
        lease_id="gas-revoke-probe",
        issuer_priv=issuer_priv,
        issuer_pub=issuer_pub,
        now=now,
        workspace_hash="e" * 64,
    )
    backend.register_lease(rev_lease, now=now)
    backend.revoke_lease(rev_lease.lease_id, "benchmark_revoke", timestamp=now)
    lifecycle_gas["revokeLease"] = backend.gas_log[-1].gas_used

    return rows, lifecycle_gas
