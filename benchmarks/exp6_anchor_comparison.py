"""Experiment 6: First-Principles Anchoring Backend Comparison (N = 1,000 Signed Receipts).

Directly answers the core systems/security reviewer question:
  "Why an on-chain LeaseRegistry instead of a local WORM SQLite/JSONL log
   or a Trillian/Sigstore-style Transparency Log?"
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from benchmarks.common import ANVIL_OWNER_KEY, AnvilNode, make_signed_lease, write_json  # noqa: E402
from witnessed_lease.lease import generate_ed25519_keypair  # noqa: E402

N_RECEIPTS = 1_000
N_EPOCHS = 10
BATCH_SIZE = N_RECEIPTS // N_EPOCHS

# Parameterized gas-price assumptions (explicitly not live market quotes)
ETH_USD = 3_000.0
L1_GWEI = 10.0
L2_GWEI = 0.05


def gas_to_usd(gas: int, gwei: float, eth_usd: float = ETH_USD) -> float:
    return gas * gwei * 1e-9 * eth_usd


def generate_signed_receipts(n: int) -> tuple[list[dict[str, Any]], bytes]:
    sk = Ed25519PrivateKey.generate()
    pk_bytes = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pk_hex = pk_bytes.hex()
    prev = "0" * 64
    receipts: list[dict[str, Any]] = []
    base_ts = int(time.time() * 1000)
    for seq in range(n):
        body = {
            "seq": seq,
            "lease_id": "exp6-compare-lease",
            "timestamp_ms": base_ts + seq * 10,
            "tool": "read_file" if seq % 2 == 0 else "write_file",
            "decision": "ALLOW",
            "prev_hash": prev,
            "args_hash": hashlib.sha256(f"args-{seq}".encode()).hexdigest(),
            "result_hash": hashlib.sha256(f"res-{seq}".encode()).hexdigest(),
            "gateway_pubkey": pk_hex,
        }
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        rhash = hashlib.sha256(canon).hexdigest()
        sig = sk.sign(b"WL-RECEIPT-V1\x00" + rhash.encode("utf-8")).hex()
        body["receipt_hash"] = rhash
        body["signature"] = sig
        receipts.append(body)
        prev = rhash
    return receipts, pk_bytes


def mth(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def consistency_subproof(m: int, leaves: list[bytes], complete: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if complete else [mth(leaves)]
    k = 1
    while (k << 1) < n:
        k <<= 1
    if m <= k:
        return consistency_subproof(m, leaves[:k], complete) + [mth(leaves[k:])]
    return consistency_subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, proof: list[bytes]) -> bool:
    if first == second:
        return first_root == second_root and len(proof) == 0
    if first <= 0 or first > second or not proof:
        return False
    fn, sn, idx = first - 1, second - 1, 0
    if (first & (first - 1)) == 0:
        fr = sr = first_root
    else:
        fr = sr = proof[0]
        idx = 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    while idx < len(proof):
        c = proof[idx]
        idx += 1
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = hashlib.sha256(b"\x01" + c + fr).digest()
            sr = hashlib.sha256(b"\x01" + c + sr).digest()
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hashlib.sha256(b"\x01" + sr + c).digest()
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


def bench_local_worm(receipts: list[dict[str, Any]], pk_bytes: bytes) -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix="wl-exp6-worm-"))
    try:
        jsonl_path = tmp / "receipts.jsonl"
        t0 = time.perf_counter()
        with jsonl_path.open("w", encoding="utf-8") as fh:
            for r in receipts:
                fh.write(json.dumps(r, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        jsonl_write_ms = (time.perf_counter() - t0) * 1000.0
        jsonl_bytes = jsonl_path.stat().st_size

        db_path = tmp / "worm.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE receipts (seq INTEGER PRIMARY KEY, receipt_hash TEXT NOT NULL, payload TEXT NOT NULL)")
        t1 = time.perf_counter()
        for r in receipts:
            conn.execute("INSERT INTO receipts (seq, receipt_hash, payload) VALUES (?, ?, ?)", (r["seq"], r["receipt_hash"], json.dumps(r, separators=(",", ":"))))
            conn.commit()
        sqlite_write_ms = (time.perf_counter() - t1) * 1000.0
        conn.close()
        sqlite_bytes = db_path.stat().st_size

        pk = Ed25519PublicKey.from_public_bytes(pk_bytes)
        t2 = time.perf_counter()
        prev = "0" * 64
        with jsonl_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                assert r["prev_hash"] == prev
                pk.verify(bytes.fromhex(r["signature"]), b"WL-RECEIPT-V1\x00" + r["receipt_hash"].encode("utf-8"))
                prev = r["receipt_hash"]
        verify_ms = (time.perf_counter() - t2) * 1000.0

        return {
            "backend": "Local Append-Only WORM (JSONL+fsync / SQLite WAL)",
            "n_receipts": len(receipts),
            "jsonl_write_total_ms": round(jsonl_write_ms, 2),
            "jsonl_write_per_receipt_ms": round(jsonl_write_ms / len(receipts), 4),
            "sqlite_write_total_ms": round(sqlite_write_ms, 2),
            "sqlite_write_per_receipt_ms": round(sqlite_write_ms / len(receipts), 4),
            "verify_1000_ms": round(verify_ms, 2),
            "jsonl_storage_bytes": jsonl_bytes,
            "sqlite_storage_bytes": sqlite_bytes,
            "usd_cost_1000_receipts": 0.0,
            "equivocation_resistance": "None (compromised host/operator can rewrite or truncate entire log)",
            "atomic_revocation": "None (local state only; no external kill-switch authority)",
            "cross_org_auditability": "Low (requires trusting operator local storage)",
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def bench_transparency_log(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    log_sk = Ed25519PrivateKey.generate()
    log_pk = log_sk.public_key()
    leaves = [hashlib.sha256(b"\x00" + r["receipt_hash"].encode("utf-8")).digest() for r in receipts]
    sths: list[dict[str, Any]] = []
    proofs: list[list[bytes]] = []

    t0 = time.perf_counter()
    prev_size = 0
    for ep in range(N_EPOCHS):
        size = (ep + 1) * BATCH_SIZE
        root = mth(leaves[:size])
        sth_body = {"epoch": ep, "tree_size": size, "root_hash": root.hex(), "timestamp_ms": int(time.time() * 1000)}
        canon = json.dumps(sth_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sth_body["signature"] = log_sk.sign(b"WL-STH-V1\x00" + canon).hex()
        sths.append(sth_body)
        if prev_size > 0:
            proofs.append(consistency_subproof(prev_size, leaves[:size], True))
        prev_size = size
    build_and_sign_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    for i, sth in enumerate(sths):
        body = {k: v for k, v in sth.items() if k != "signature"}
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        log_pk.verify(bytes.fromhex(sth["signature"]), b"WL-STH-V1\x00" + canon)
        if i > 0:
            assert verify_consistency(sths[i - 1]["tree_size"], sth["tree_size"], bytes.fromhex(sths[i - 1]["root_hash"]), bytes.fromhex(sth["root_hash"]), proofs[i - 1])
    verify_ms = (time.perf_counter() - t1) * 1000.0

    sth_bytes = sum(len(json.dumps(s, separators=(",", ":")).encode("utf-8")) for s in sths)
    proof_bytes = sum(sum(len(h) for h in p) for p in proofs)
    return {
        "backend": "Append-Only Transparency Log (RFC 6962 STH + Consistency Proofs)",
        "n_receipts": len(receipts),
        "n_epochs": N_EPOCHS,
        "batch_size": BATCH_SIZE,
        "merkle_sth_build_ms": round(build_and_sign_ms, 2),
        "per_epoch_sth_ms": round(build_and_sign_ms / N_EPOCHS, 3),
        "verify_sths_and_consistency_ms": round(verify_ms, 2),
        "anchor_storage_bytes": sth_bytes + proof_bytes,
        "usd_cost_1000_receipts": 0.0,
        "equivocation_resistance": "Conditional (requires external witness quorum / gossip network to detect split-view)",
        "atomic_revocation": "None natively (append-only log only; revocation needs a separate state authority)",
        "cross_org_auditability": "Medium-High (cryptographic proofs, relies on witness quorum availability)",
    }


def bench_onchain_evm(receipts: list[dict[str, Any]]) -> dict[str, Any]:
    leaves = [hashlib.sha256(b"\x00" + r["receipt_hash"].encode("utf-8")).digest() for r in receipts]
    issuer_priv, issuer_pub = generate_ed25519_keypair()

    with AnvilNode() as anvil:
        evm = anvil.deploy_backend(ANVIL_OWNER_KEY)
        now = float(evm.chain_timestamp())
        lease_a = make_signed_lease(lease_id="exp6-evm-batched", issuer_priv=issuer_priv, issuer_pub=issuer_pub, now=now, workspace_hash="b" * 64)
        t_reg = time.perf_counter()
        evm.register_lease(lease_a, now=now)
        reg_ms = (time.perf_counter() - t_reg) * 1000.0
        reg_gas = evm.gas_log[-1].gas_used

        anchor_latencies_ms: list[float] = []
        anchor_gas_list: list[int] = []
        prev_root = "0" * 64
        hb_seq = 0
        for ep in range(N_EPOCHS):
            size = (ep + 1) * BATCH_SIZE
            root_hex = mth(leaves[:size]).hex()
            hb_seq += 1
            t_ep = time.perf_counter()
            evm.anchor_epoch(lease_id=lease_a.lease_id, epoch_index=ep, merkle_root=root_hex, prev_root=prev_root, receipt_count=size, heartbeat_seq=hb_seq, timestamp=now + ep + 1)
            anchor_latencies_ms.append((time.perf_counter() - t_ep) * 1000.0)
            anchor_gas_list.append(evm.gas_log[-1].gas_used)
            prev_root = root_hex

        t_ping = time.perf_counter()
        evm.ping_heartbeat(lease_a.lease_id, hb_seq + 1)
        ping_ms = (time.perf_counter() - t_ping) * 1000.0
        ping_gas = evm.gas_log[-1].gas_used

        lease_b = make_signed_lease(lease_id="exp6-evm-revoked", issuer_priv=issuer_priv, issuer_pub=issuer_pub, now=now, workspace_hash="c" * 64)
        evm.register_lease(lease_b, now=now)
        t_rev = time.perf_counter()
        evm.revoke_lease(lease_b.lease_id, "owner_emergency_kill_switch")
        rev_ms = (time.perf_counter() - t_rev) * 1000.0
        rev_gas = evm.gas_log[-1].gas_used

        t_cre = time.perf_counter()
        cre_rec = evm.close_revoked_epoch(lease_id=lease_b.lease_id, merkle_root=mth(leaves).hex(), receipt_count=len(receipts), last_receipt_hash=receipts[-1]["receipt_hash"])
        cre_ms = (time.perf_counter() - t_cre) * 1000.0
        cre_gas = cre_rec.gas_used

        t_act = time.perf_counter()
        for _ in range(20):
            assert evm.is_active(lease_a.lease_id) is True
        is_active_ms = ((time.perf_counter() - t_act) * 1000.0) / 20.0

        total_10ep_gas = reg_gas + sum(anchor_gas_list)
        total_1ep_gas = reg_gas + anchor_gas_list[0]
        return {
            "backend": "On-Chain LeaseRegistry.sol (Live Anvil EVM)",
            "n_receipts": len(receipts),
            "n_epochs": N_EPOCHS,
            "batch_size": BATCH_SIZE,
            "onchain_storage_bytes": 32 * 4 + N_EPOCHS * (32 * 3 + 24),
            "gas_measured": {
                "registerLease": reg_gas,
                "anchorEpoch_first": anchor_gas_list[0],
                "anchorEpoch_subsequent_mean": round(sum(anchor_gas_list[1:]) / max(1, len(anchor_gas_list) - 1)),
                "anchorEpoch_10x_total": sum(anchor_gas_list),
                "pingHeartbeat": ping_gas,
                "revokeLease": rev_gas,
                "closeRevokedEpoch": cre_gas,
                "full_run_register_plus_10_epochs": total_10ep_gas,
                "full_run_register_plus_1_epoch": total_1ep_gas,
            },
            "latency_ms_local_anvil": {
                "registerLease_ms": round(reg_ms, 2),
                "anchorEpoch_mean_ms": round(sum(anchor_latencies_ms) / len(anchor_latencies_ms), 2),
                "anchorEpoch_10x_total_ms": round(sum(anchor_latencies_ms), 2),
                "pingHeartbeat_ms": round(ping_ms, 2),
                "revokeLease_ms": round(rev_ms, 2),
                "closeRevokedEpoch_ms": round(cre_ms, 2),
                "isActive_eth_call_ms": round(is_active_ms, 3),
            },
            "cost_model_assumptions": {
                "note": "Deterministic parameterized gas-price model (not live market quotes)",
                "eth_usd": ETH_USD,
                "l1_gas_price_gwei": L1_GWEI,
                "l2_gas_price_gwei": L2_GWEI,
            },
            "estimated_usd_cost": {
                "l1_register_plus_10_epochs_1000_receipts": round(gas_to_usd(total_10ep_gas, L1_GWEI), 4),
                "l1_register_plus_1_epoch_1000_receipts": round(gas_to_usd(total_1ep_gas, L1_GWEI), 4),
                "l1_per_receipt_10ep_usd": round(gas_to_usd(total_10ep_gas, L1_GWEI) / N_RECEIPTS, 6),
                "l2_register_plus_10_epochs_1000_receipts": round(gas_to_usd(total_10ep_gas, L2_GWEI), 6),
                "l2_register_plus_1_epoch_1000_receipts": round(gas_to_usd(total_1ep_gas, L2_GWEI), 6),
                "l2_per_receipt_10ep_usd": round(gas_to_usd(total_10ep_gas, L2_GWEI) / N_RECEIPTS, 8),
                "l2_revoke_plus_close_revoked_epoch_usd": round(gas_to_usd(rev_gas + cre_gas, L2_GWEI), 6),
            },
            "equivocation_resistance": "Strong (public consensus prevents split-view equivocation without custom gossip)",
            "atomic_revocation": "Native (on-chain isActive/revokeLease + permissionless liveness-timeout kill switch)",
            "cross_org_auditability": "High (zero-trust third-party verification against immutable on-chain roots)",
        }


def write_markdown(path: Path, report: dict[str, Any]) -> None:
    w = report["backends"]["local_worm"]
    t = report["backends"]["transparency_log"]
    e = report["backends"]["onchain_evm"]
    g = e["gas_measured"]
    c = e["estimated_usd_cost"]
    lat = e["latency_ms_local_anvil"]
    lines = [
        f"# Experiment 6: First-Principles Anchoring Backend Comparison (N = {N_RECEIPTS:,} Signed Receipts)",
        "",
        "All three backends were benchmarked on the exact same **N = 1,000 Ed25519-signed, hash-chained receipts** (10 epochs x 100 receipts for batched anchoring).",
        "",
        "## 1. Side-by-Side Comparison",
        "",
        "| Dimension | Local WORM (JSONL+fsync / SQLite WAL) | Transparency Log (RFC 6962 STH) | On-Chain LeaseRegistry.sol (Anvil EVM) |",
        "|---|---|---|---|",
        f"| **Anchor / Write Time (1,000 receipts)** | {w['jsonl_write_total_ms']:.2f} ms (JSONL) / {w['sqlite_write_total_ms']:.2f} ms (SQLite) | {t['merkle_sth_build_ms']:.2f} ms (10 STHs + 9 consistency proofs) | {lat['anchorEpoch_10x_total_ms']:.2f} ms (10 Anvil txs; {lat['anchorEpoch_mean_ms']:.2f} ms/tx) |",
        f"| **Verification / Read Time** | {w['verify_1000_ms']:.2f} ms (1,000 Ed25519 receipts) | {t['verify_sths_and_consistency_ms']:.2f} ms (10 STHs + 9 proofs) | {lat['isActive_eth_call_ms']:.3f} ms (eth_call isActive) |",
        f"| **Storage Footprint** | {w['jsonl_storage_bytes']:,} B (JSONL) / {w['sqlite_storage_bytes']:,} B (SQLite) | {t['anchor_storage_bytes']:,} B (STHs + proofs) | {e['onchain_storage_bytes']:,} B on-chain (hashes/counters only, 0 PII) |",
        f"| **Est. USD Cost (1,000 receipts, 10 epochs)** | $0.00 | $0.00 (self-hosted witness infra) | ${c['l2_register_plus_10_epochs_1000_receipts']:.5f} (L2 @ 0.05 gwei) / ${c['l1_register_plus_10_epochs_1000_receipts']:.2f} (L1 @ 10 gwei) |",
        "| **Equivocation Resistance** | None (compromised operator can rewrite/truncate) | Conditional (requires external witness quorum/gossip) | **Strong** (consensus-ordered public state, zero custom gossip) |",
        "| **Atomic Revocation & Kill-Switch** | None | None natively (append-only log only) | **Native** (revokeLease + permissionless timeout + closeRevokedEpoch) |",
        "| **Cross-Org Zero-Trust Audit** | Low | Medium-High | **High** |",
        "",
        "## 2. Measured EVM Gas & Parameterized USD Cost Model",
        "",
        f"> **Parameterized Gas-Price Model (not live market quotes):** ETH = ${ETH_USD:,.0f}, Ethereum L1 = {L1_GWEI} gwei, L2 rollup (Base/Arbitrum) = {L2_GWEI} gwei.",
        "",
        "| Contract Function | Measured Gas (Anvil) | Local Anvil Latency | Est. L2 Cost (0.05 gwei) | Est. L1 Cost (10 gwei) |",
        "|---|---:|---:|---:|---:|",
        f"| `registerLease` | {g['registerLease']:,} | {lat['registerLease_ms']:.2f} ms | ${gas_to_usd(g['registerLease'], L2_GWEI):.6f} | ${gas_to_usd(g['registerLease'], L1_GWEI):.4f} |",
        f"| `anchorEpoch` (1st epoch) | {g['anchorEpoch_first']:,} | {lat['anchorEpoch_mean_ms']:.2f} ms | ${gas_to_usd(g['anchorEpoch_first'], L2_GWEI):.6f} | ${gas_to_usd(g['anchorEpoch_first'], L1_GWEI):.4f} |",
        f"| `anchorEpoch` (subsequent mean) | {g['anchorEpoch_subsequent_mean']:,} | {lat['anchorEpoch_mean_ms']:.2f} ms | ${gas_to_usd(g['anchorEpoch_subsequent_mean'], L2_GWEI):.6f} | ${gas_to_usd(g['anchorEpoch_subsequent_mean'], L1_GWEI):.4f} |",
        f"| `pingHeartbeat` | {g['pingHeartbeat']:,} | {lat['pingHeartbeat_ms']:.2f} ms | ${gas_to_usd(g['pingHeartbeat'], L2_GWEI):.6f} | ${gas_to_usd(g['pingHeartbeat'], L1_GWEI):.4f} |",
        f"| `revokeLease` | {g['revokeLease']:,} | {lat['revokeLease_ms']:.2f} ms | ${gas_to_usd(g['revokeLease'], L2_GWEI):.6f} | ${gas_to_usd(g['revokeLease'], L1_GWEI):.4f} |",
        f"| `closeRevokedEpoch` | {g['closeRevokedEpoch']:,} | {lat['closeRevokedEpoch_ms']:.2f} ms | ${gas_to_usd(g['closeRevokedEpoch'], L2_GWEI):.6f} | ${gas_to_usd(g['closeRevokedEpoch'], L1_GWEI):.4f} |",
        f"| **Full 1,000-Receipt Run (1 reg + 10 epochs)** | **{g['full_run_register_plus_10_epochs']:,}** | **{lat['anchorEpoch_10x_total_ms']:.2f} ms** | **${c['l2_register_plus_10_epochs_1000_receipts']:.5f}** | **${c['l1_register_plus_10_epochs_1000_receipts']:.2f}** |",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    receipts, pk_bytes = generate_signed_receipts(N_RECEIPTS)
    worm = bench_local_worm(receipts, pk_bytes)
    tlog = bench_transparency_log(receipts)
    evm = bench_onchain_evm(receipts)
    report = {
        "experiment": "exp6_anchor_comparison",
        "n_receipts": N_RECEIPTS,
        "n_epochs": N_EPOCHS,
        "batch_size": BATCH_SIZE,
        "backends": {"local_worm": worm, "transparency_log": tlog, "onchain_evm": evm},
    }
    results_dir = REPO_ROOT / "results"
    write_json(results_dir / "exp6_anchor_comparison.json", report)
    write_markdown(results_dir / "exp6_anchor_comparison.md", report)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
