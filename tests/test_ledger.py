"""Tests for hash-chained receipts, heartbeats, and RFC 6962 Merkle proofs."""

from __future__ import annotations

from dataclasses import replace

from witnessed_lease.lease import generate_ed25519_keypair
from witnessed_lease.ledger import (
    GENESIS_HASH,
    MerkleTree,
    create_signed_heartbeat,
    create_signed_receipt,
    merkle_leaf_hash,
    merkle_node_hash,
    verify_consistency_proof,
    verify_heartbeat_signature,
    verify_inclusion_proof,
    verify_receipt_signature,
)


def test_receipt_and_heartbeat_signatures() -> None:
    gw_priv, gw_pub = generate_ed25519_keypair()
    r0 = create_signed_receipt(
        seq=0,
        lease_id="lease-1",
        timestamp=1000.0,
        tool_name="read_file",
        decision="ALLOW",
        reason="ok",
        payload_commitment="a" * 64,
        prev_receipt_hash=GENESIS_HASH,
        gateway_private_key=gw_priv,
    )
    assert verify_receipt_signature(r0, gw_pub)
    assert not verify_receipt_signature(replace(r0, reason="tampered"), gw_pub)

    hb = create_signed_heartbeat(
        seq=0,
        lease_id="lease-1",
        timestamp=1005.0,
        last_receipt_seq=0,
        last_receipt_hash=r0.receipt_hash,
        gateway_private_key=gw_priv,
    )
    assert verify_heartbeat_signature(hb, gw_pub)
    assert not verify_heartbeat_signature(replace(hb, seq=99), gw_pub)


def test_merkle_domain_separation() -> None:
    left = merkle_leaf_hash(b"a")
    right = merkle_leaf_hash(b"b")
    assert merkle_leaf_hash(left + right) != merkle_node_hash(left, right)


def test_merkle_inclusion_proofs_across_sizes() -> None:
    for size in range(1, 18):
        leaves = [f"leaf-{i}".encode() for i in range(size)]
        tree = MerkleTree(leaves)
        root = tree.root()
        for idx, leaf in enumerate(leaves):
            proof = tree.inclusion_proof(idx)
            assert verify_inclusion_proof(leaf, proof, root)
            assert not verify_inclusion_proof(b"wrong-leaf", proof, root)
            assert not verify_inclusion_proof(leaf, proof, "f" * 64)


def test_merkle_consistency_proofs_all_pairs() -> None:
    leaves = [f"event-{i}".encode() for i in range(12)]
    tree = MerkleTree(leaves)

    for first in range(1, 13):
        for second in range(first, 13):
            cp = tree.consistency_proof(first, second)
            assert verify_consistency_proof(cp), f"failed for ({first}, {second})"

            if first < second:
                forged = replace(cp, first_root="1" * 64)
                assert not verify_consistency_proof(forged)
                forged_second = replace(cp, second_root="2" * 64)
                assert not verify_consistency_proof(forged_second)
