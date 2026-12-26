"""Hash-chained receipts, heartbeats, and RFC-6962-style binary Merkle trees."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnessed_lease.lease import canonical_json, sign_bytes, verify_signature

GENESIS_HASH = "0" * 64
EMPTY_TREE_ROOT = hashlib.sha256(b"").hexdigest()

Decision = Literal["ALLOW", "DENY"]


@dataclass(frozen=True)
class Receipt:
    """Signed, hash-chained audit receipt emitted by the Witness Gateway."""

    seq: int
    lease_id: str
    timestamp: float
    tool_name: str
    decision: Decision
    reason: str
    payload_commitment: str
    prev_receipt_hash: str
    receipt_hash: str
    gateway_sig: str

    def body_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "lease_id": self.lease_id,
            "payload_commitment": self.payload_commitment,
            "prev_receipt_hash": self.prev_receipt_hash,
            "reason": self.reason,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "tool_name": self.tool_name,
        }

    def compute_hash(self) -> str:
        return hashlib.sha256(canonical_json(self.body_dict())).hexdigest()

    def leaf_bytes(self) -> bytes:
        """Canonical bytes hashed into the Merkle tree leaf."""
        return canonical_json(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        data = self.body_dict()
        data["receipt_hash"] = self.receipt_hash
        data["gateway_sig"] = self.gateway_sig
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Receipt:
        raw_decision = str(data["decision"])
        if raw_decision not in ("ALLOW", "DENY"):
            raise ValueError(f"invalid receipt decision: {raw_decision!r}")
        decision: Decision = "ALLOW" if raw_decision == "ALLOW" else "DENY"
        return cls(
            seq=int(data["seq"]),
            lease_id=str(data["lease_id"]),
            timestamp=float(data["timestamp"]),
            tool_name=str(data["tool_name"]),
            decision=decision,
            reason=str(data["reason"]),
            payload_commitment=str(data["payload_commitment"]),
            prev_receipt_hash=str(data["prev_receipt_hash"]),
            receipt_hash=str(data["receipt_hash"]),
            gateway_sig=str(data["gateway_sig"]),
        )


def create_signed_receipt(
    *,
    seq: int,
    lease_id: str,
    timestamp: float,
    tool_name: str,
    decision: Decision,
    reason: str,
    payload_commitment: str,
    prev_receipt_hash: str,
    gateway_private_key: Ed25519PrivateKey,
) -> Receipt:
    """Create and Ed25519-sign a new hash-chained Receipt."""
    draft = Receipt(
        seq=seq,
        lease_id=lease_id,
        timestamp=timestamp,
        tool_name=tool_name,
        decision=decision,
        reason=reason,
        payload_commitment=payload_commitment,
        prev_receipt_hash=prev_receipt_hash,
        receipt_hash="",
        gateway_sig="",
    )
    r_hash = draft.compute_hash()
    sig = sign_bytes(gateway_private_key, bytes.fromhex(r_hash))
    return Receipt(
        seq=seq,
        lease_id=lease_id,
        timestamp=timestamp,
        tool_name=tool_name,
        decision=decision,
        reason=reason,
        payload_commitment=payload_commitment,
        prev_receipt_hash=prev_receipt_hash,
        receipt_hash=r_hash,
        gateway_sig=sig,
    )


def verify_receipt_signature(receipt: Receipt, gateway_pubkey_hex: str) -> bool:
    """Verify both the receipt's self-hash and its Ed25519 gateway signature."""
    if receipt.compute_hash() != receipt.receipt_hash:
        return False
    try:
        hash_bytes = bytes.fromhex(receipt.receipt_hash)
    except ValueError:
        return False
    return verify_signature(gateway_pubkey_hex, hash_bytes, receipt.gateway_sig)


@dataclass(frozen=True)
class Heartbeat:
    """Signed liveness heartbeat emitted periodically by the Witness Gateway."""

    seq: int
    lease_id: str
    timestamp: float
    last_receipt_seq: int
    last_receipt_hash: str
    gateway_sig: str

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "last_receipt_hash": self.last_receipt_hash,
            "last_receipt_seq": self.last_receipt_seq,
            "lease_id": self.lease_id,
            "seq": self.seq,
            "timestamp": self.timestamp,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.unsigned_dict()
        data["gateway_sig"] = self.gateway_sig
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Heartbeat:
        return cls(
            seq=int(data["seq"]),
            lease_id=str(data["lease_id"]),
            timestamp=float(data["timestamp"]),
            last_receipt_seq=int(data["last_receipt_seq"]),
            last_receipt_hash=str(data["last_receipt_hash"]),
            gateway_sig=str(data["gateway_sig"]),
        )


def create_signed_heartbeat(
    *,
    seq: int,
    lease_id: str,
    timestamp: float,
    last_receipt_seq: int,
    last_receipt_hash: str,
    gateway_private_key: Ed25519PrivateKey,
) -> Heartbeat:
    """Create and Ed25519-sign a liveness Heartbeat."""
    draft = Heartbeat(
        seq=seq,
        lease_id=lease_id,
        timestamp=timestamp,
        last_receipt_seq=last_receipt_seq,
        last_receipt_hash=last_receipt_hash,
        gateway_sig="",
    )
    sig = sign_bytes(gateway_private_key, canonical_json(draft.unsigned_dict()))
    return Heartbeat(
        seq=seq,
        lease_id=lease_id,
        timestamp=timestamp,
        last_receipt_seq=last_receipt_seq,
        last_receipt_hash=last_receipt_hash,
        gateway_sig=sig,
    )


def verify_heartbeat_signature(heartbeat: Heartbeat, gateway_pubkey_hex: str) -> bool:
    """Verify the Ed25519 gateway signature on a Heartbeat."""
    return verify_signature(
        gateway_pubkey_hex,
        canonical_json(heartbeat.unsigned_dict()),
        heartbeat.gateway_sig,
    )


# ---------------------------------------------------------------------------
# RFC 6962-style Binary Merkle Tree with Domain Separation
# ---------------------------------------------------------------------------


def merkle_leaf_hash(data: bytes) -> bytes:
    """Domain-separated leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Domain-separated internal node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    """Return largest power of 2 strictly less than n (requires n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _mth(leaf_hashes: list[bytes], start: int, end: int) -> bytes:
    """RFC 6962 Merkle Tree Hash over leaf_hashes[start:end]."""
    n = end - start
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[start]
    k = _largest_power_of_two_less_than(n)
    left = _mth(leaf_hashes, start, start + k)
    right = _mth(leaf_hashes, start + k, end)
    return merkle_node_hash(left, right)


def _audit_path(leaf_hashes: list[bytes], m: int, start: int, end: int) -> list[bytes]:
    """RFC 6962 PATH(m, D[start:end]) for leaf index m relative to start."""
    n = end - start
    if n <= 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if m < k:
        path = _audit_path(leaf_hashes, m, start, start + k)
        path.append(_mth(leaf_hashes, start + k, end))
        return path
    path = _audit_path(leaf_hashes, m - k, start + k, end)
    path.append(_mth(leaf_hashes, start, start + k))
    return path


def _subproof(
    leaf_hashes: list[bytes],
    m: int,
    start: int,
    end: int,
    complete: bool,
) -> list[bytes]:
    """RFC 6962 SUBPROOF(m, D[start:end], b) for consistency proofs."""
    n = end - start
    if m == n:
        if complete:
            return []
        return [_mth(leaf_hashes, start, end)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        proof = _subproof(leaf_hashes, m, start, start + k, complete)
        proof.append(_mth(leaf_hashes, start + k, end))
        return proof
    proof = _subproof(leaf_hashes, m - k, start + k, end, False)
    proof.append(_mth(leaf_hashes, start, start + k))
    return proof


@dataclass(frozen=True)
class MerkleInclusionProof:
    """RFC 6962 Merkle inclusion (audit) proof for a single leaf."""

    leaf_index: int
    tree_size: int
    audit_path: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_path": list(self.audit_path),
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleInclusionProof:
        return cls(
            leaf_index=int(data["leaf_index"]),
            tree_size=int(data["tree_size"]),
            audit_path=tuple(str(h) for h in data["audit_path"]),
        )


@dataclass(frozen=True)
class MerkleConsistencyProof:
    """RFC 6962 Merkle consistency proof between two tree sizes."""

    first_size: int
    second_size: int
    first_root: str
    second_root: str
    proof_hashes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "first_root": self.first_root,
            "first_size": self.first_size,
            "proof_hashes": list(self.proof_hashes),
            "second_root": self.second_root,
            "second_size": self.second_size,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleConsistencyProof:
        return cls(
            first_size=int(data["first_size"]),
            second_size=int(data["second_size"]),
            first_root=str(data["first_root"]),
            second_root=str(data["second_root"]),
            proof_hashes=tuple(str(h) for h in data["proof_hashes"]),
        )


class MerkleTree:
    """Deterministic append-only RFC 6962 Merkle tree."""

    def __init__(self, leaves: list[bytes] | None = None) -> None:
        self._leaf_hashes: list[bytes] = []
        if leaves:
            for leaf in leaves:
                self.append(leaf)

    def append(self, leaf_data: bytes) -> int:
        idx = len(self._leaf_hashes)
        self._leaf_hashes.append(merkle_leaf_hash(leaf_data))
        return idx

    def size(self) -> int:
        return len(self._leaf_hashes)

    def root(self, tree_size: int | None = None) -> str:
        n = len(self._leaf_hashes) if tree_size is None else tree_size
        if n < 0 or n > len(self._leaf_hashes):
            raise ValueError(f"invalid tree_size={n} for tree of size {len(self._leaf_hashes)}")
        return _mth(self._leaf_hashes, 0, n).hex()

    def inclusion_proof(
        self,
        leaf_index: int,
        tree_size: int | None = None,
    ) -> MerkleInclusionProof:
        n = len(self._leaf_hashes) if tree_size is None else tree_size
        if n <= 0 or n > len(self._leaf_hashes):
            raise ValueError(f"invalid tree_size={n}")
        if leaf_index < 0 or leaf_index >= n:
            raise IndexError(f"leaf_index={leaf_index} out of range for tree_size={n}")
        path = _audit_path(self._leaf_hashes, leaf_index, 0, n)
        return MerkleInclusionProof(
            leaf_index=leaf_index,
            tree_size=n,
            audit_path=tuple(h.hex() for h in path),
        )

    def consistency_proof(
        self,
        first_size: int,
        second_size: int | None = None,
    ) -> MerkleConsistencyProof:
        n = len(self._leaf_hashes) if second_size is None else second_size
        if first_size < 0 or first_size > n or n > len(self._leaf_hashes):
            raise ValueError(
                f"invalid consistency range first_size={first_size}, second_size={n}"
            )
        first_root = self.root(first_size)
        second_root = self.root(n)
        if first_size == 0 or first_size == n:
            hashes: tuple[str, ...] = ()
        else:
            raw_proof = _subproof(self._leaf_hashes, first_size, 0, n, True)
            hashes = tuple(h.hex() for h in raw_proof)
        return MerkleConsistencyProof(
            first_size=first_size,
            second_size=n,
            first_root=first_root,
            second_root=second_root,
            proof_hashes=hashes,
        )


def verify_inclusion_proof(
    leaf_data: bytes,
    proof: MerkleInclusionProof,
    expected_root: str,
) -> bool:
    """Verify an RFC 6962 Merkle inclusion proof against expected_root."""
    if proof.tree_size <= 0 or proof.leaf_index < 0 or proof.leaf_index >= proof.tree_size:
        return False

    fn = proof.leaf_index
    sn = proof.tree_size - 1
    r = merkle_leaf_hash(leaf_data)

    for p_hex in proof.audit_path:
        try:
            p = bytes.fromhex(p_hex)
        except ValueError:
            return False
        if len(p) != 32:
            return False
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = merkle_node_hash(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r.hex() == expected_root


def verify_consistency_proof(proof: MerkleConsistencyProof) -> bool:
    """Verify an RFC 6962 Merkle consistency proof between first_size and second_size."""
    first = proof.first_size
    second = proof.second_size
    if first < 0 or second < first:
        return False
    if first == 0:
        return proof.first_root == EMPTY_TREE_ROOT and len(proof.proof_hashes) == 0
    if first == second:
        return proof.first_root == proof.second_root and len(proof.proof_hashes) == 0

    try:
        first_root_bytes = bytes.fromhex(proof.first_root)
        second_root_bytes = bytes.fromhex(proof.second_root)
        nodes = [bytes.fromhex(h) for h in proof.proof_hashes]
    except ValueError:
        return False

    if len(first_root_bytes) != 32 or len(second_root_bytes) != 32:
        return False
    if any(len(n) != 32 for n in nodes) or not nodes:
        return False

    fn = first - 1
    sn = second - 1

    if (first & (first - 1)) == 0:
        # first is an exact power of two: prepend first_root
        nodes = [first_root_bytes, *nodes]

    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]

    for c in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = merkle_node_hash(c, fr)
            sr = merkle_node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node_hash(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == first_root_bytes and sr == second_root_bytes
