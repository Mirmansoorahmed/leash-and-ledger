"""Tests for pluggable AnchorBackend baselines B0, B1, and B2."""

from __future__ import annotations

from pathlib import Path

import pytest

from witnessed_lease.backends import (
    AnchorBackend,
    LocalJSONLBackend,
    LocalWORMBackend,
    TransparencyLogBackend,
    verify_signed_tree_head,
)
from witnessed_lease.lease import TaskLease, generate_ed25519_keypair, sign_lease
from witnessed_lease.ledger import GENESIS_HASH, MerkleTree, verify_consistency_proof


def _signed_lease(lease_id: str = "lease-b") -> TaskLease:
    priv, pub = generate_ed25519_keypair()
    lease = TaskLease(
        lease_id=lease_id,
        issuer_pubkey=pub,
        goal_hash="a" * 64,
        allowed_tools=("read_file",),
        allowed_paths=("",),
        allowed_hosts=(),
        max_calls=10,
        issued_at=1000.0,
        expires_at=2000.0,
        heartbeat_interval_s=10.0,
        grace_period_s=5.0,
        workspace_template_hash="b" * 64,
    )
    return sign_lease(lease, priv)


@pytest.mark.parametrize("kind", ["B0", "B1", "B2"])
def test_all_backends_lifecycle_liveness_and_revocation(tmp_path: Path, kind: str) -> None:
    backend: AnchorBackend
    if kind == "B0":
        backend = LocalJSONLBackend(tmp_path / "b0.jsonl")
    elif kind == "B1":
        backend = LocalWORMBackend(tmp_path / "b1.worm.jsonl")
    else:
        backend = TransparencyLogBackend(storage_path=tmp_path / "b2.tlog.jsonl")

    lease = _signed_lease(f"lease-{kind}")
    backend.register_lease(lease, now=1000.0)
    assert backend.is_active(lease.lease_id, now=1010.0)

    # Exceeding heartbeat_interval_s + grace_period_s (15s) lapses liveness.
    assert not backend.is_active(lease.lease_id, now=1016.0)

    # Recording a heartbeat restores liveness.
    backend.record_heartbeat(lease.lease_id, heartbeat_seq=0, timestamp=1012.0)
    assert backend.is_active(lease.lease_id, now=1025.0)

    tree = MerkleTree([b"r0", b"r1"])
    root0 = tree.root()
    ep0 = backend.anchor_epoch(
        lease_id=lease.lease_id,
        epoch_index=0,
        merkle_root=root0,
        prev_root=GENESIS_HASH,
        receipt_count=2,
        heartbeat_seq=0,
        timestamp=1015.0,
    )
    assert ep0.merkle_root == root0

    tree.append(b"r2")
    tree.append(b"r3")
    root1 = tree.root()
    cp = tree.consistency_proof(2, 4)
    ep1 = backend.anchor_epoch(
        lease_id=lease.lease_id,
        epoch_index=1,
        merkle_root=root1,
        prev_root=root0,
        receipt_count=4,
        heartbeat_seq=1,
        timestamp=1020.0,
        consistency_proof=cp,
    )
    assert len(backend.get_epochs(lease.lease_id)) == 2
    assert ep1.merkle_root == root1

    backend.revoke_lease(lease.lease_id, reason="missed_heartbeat", timestamp=1030.0)
    assert not backend.is_active(lease.lease_id, now=1030.0)


def test_b1_worm_detects_disk_tampering(tmp_path: Path) -> None:
    worm_path = tmp_path / "worm.jsonl"
    backend = LocalWORMBackend(worm_path)
    lease = _signed_lease("lease-worm")
    backend.register_lease(lease, now=1000.0)
    backend.record_heartbeat(lease.lease_id, 0, 1005.0)
    assert backend.verify_worm_chain()

    tampered = worm_path.read_text(encoding="utf-8").replace("lease-worm", "lease-evil", 1)
    worm_path.write_text(tampered, encoding="utf-8")
    assert not backend.verify_worm_chain()


def test_b2_transparency_log_sth_and_consistency_enforcement() -> None:
    backend = TransparencyLogBackend()
    lease = _signed_lease("lease-tlog")
    backend.register_lease(lease, now=1000.0)

    tree = MerkleTree([b"a", b"b"])
    root0 = tree.root()
    ep0 = backend.anchor_epoch(
        lease_id=lease.lease_id,
        epoch_index=0,
        merkle_root=root0,
        prev_root=GENESIS_HASH,
        receipt_count=2,
        heartbeat_seq=0,
        timestamp=1005.0,
    )
    assert ep0.sth is not None
    assert verify_signed_tree_head(ep0.sth)

    tree.append(b"c")
    bad_cp = tree.consistency_proof(1, 3)  # wrong first_size (1 != 2)
    with pytest.raises(ValueError, match="MerkleConsistencyProof"):
        backend.anchor_epoch(
            lease_id=lease.lease_id,
            epoch_index=1,
            merkle_root=tree.root(),
            prev_root=root0,
            receipt_count=3,
            heartbeat_seq=1,
            timestamp=1010.0,
            consistency_proof=bad_cp,
        )

    good_cp = tree.consistency_proof(2, 3)
    ep1 = backend.anchor_epoch(
        lease_id=lease.lease_id,
        epoch_index=1,
        merkle_root=tree.root(),
        prev_root=root0,
        receipt_count=3,
        heartbeat_seq=1,
        timestamp=1010.0,
        consistency_proof=good_cp,
    )
    assert ep1.sth is not None
    assert verify_signed_tree_head(ep1.sth)

    log_cp = backend.get_log_consistency_proof(ep0.sth.tree_size, ep1.sth.tree_size)
    assert verify_consistency_proof(log_cp)
