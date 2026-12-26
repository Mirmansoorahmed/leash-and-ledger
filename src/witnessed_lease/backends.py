"""Pluggable AnchorBackend interface and Phase 1 baselines (B0, B1, B2).

Phase 2 extends this interface with B3 (EvmLeaseRegistryBackend) without
changing the WitnessGateway or Verifier protocols.
"""

from __future__ import annotations

import hashlib
import json
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnessed_lease.lease import (
    TaskLease,
    canonical_json,
    generate_ed25519_keypair,
    sign_bytes,
    verify_signature,
)
from witnessed_lease.ledger import (
    GENESIS_HASH,
    MerkleConsistencyProof,
    MerkleTree,
    verify_consistency_proof,
)


@dataclass(frozen=True)
class SignedTreeHead:
    """Ed25519-signed tree head for the B2 Merkle Transparency Log backend."""

    tree_size: int
    root_hash: str
    timestamp: float
    log_pubkey: str
    signature: str

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "log_pubkey": self.log_pubkey,
            "root_hash": self.root_hash,
            "timestamp": self.timestamp,
            "tree_size": self.tree_size,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.unsigned_dict()
        data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignedTreeHead:
        return cls(
            tree_size=int(data["tree_size"]),
            root_hash=str(data["root_hash"]),
            timestamp=float(data["timestamp"]),
            log_pubkey=str(data["log_pubkey"]),
            signature=str(data["signature"]),
        )


def verify_signed_tree_head(sth: SignedTreeHead) -> bool:
    """Verify the Ed25519 signature on a SignedTreeHead."""
    return verify_signature(
        sth.log_pubkey,
        canonical_json(sth.unsigned_dict()),
        sth.signature,
    )


@dataclass(frozen=True)
class EpochAnchor:
    """A single anchored epoch commitment for a lease."""

    lease_id: str
    epoch_index: int
    merkle_root: str
    prev_root: str
    receipt_count: int
    heartbeat_seq: int
    timestamp: float
    consistency_proof: MerkleConsistencyProof | None = None
    sth: SignedTreeHead | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "consistency_proof": (
                None if self.consistency_proof is None else self.consistency_proof.to_dict()
            ),
            "epoch_index": self.epoch_index,
            "heartbeat_seq": self.heartbeat_seq,
            "lease_id": self.lease_id,
            "merkle_root": self.merkle_root,
            "prev_root": self.prev_root,
            "receipt_count": self.receipt_count,
            "sth": None if self.sth is None else self.sth.to_dict(),
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EpochAnchor:
        raw_cp = data.get("consistency_proof")
        raw_sth = data.get("sth")
        return cls(
            lease_id=str(data["lease_id"]),
            epoch_index=int(data["epoch_index"]),
            merkle_root=str(data["merkle_root"]),
            prev_root=str(data["prev_root"]),
            receipt_count=int(data["receipt_count"]),
            heartbeat_seq=int(data["heartbeat_seq"]),
            timestamp=float(data["timestamp"]),
            consistency_proof=(
                None if raw_cp is None else MerkleConsistencyProof.from_dict(raw_cp)
            ),
            sth=None if raw_sth is None else SignedTreeHead.from_dict(raw_sth),
        )


@dataclass
class LeaseRecord:
    """Backend state tracked for a registered TaskLease."""

    lease_id: str
    lease_hash: str
    issuer_pubkey: str
    expires_at: float
    heartbeat_interval_s: float
    grace_period_s: float
    registered_at: float
    last_heartbeat_at: float
    revoked: bool = False
    revocation_reason: str = ""
    revoked_at: float | None = None


class AnchorBackend(ABC):
    """Abstract pluggable anchor backend (B0, B1, B2, and Phase 2 B3 EVM)."""

    name: str = "abstract"

    @abstractmethod
    def register_lease(self, lease: TaskLease, now: float | None = None) -> LeaseRecord:
        """Register a signed lease with the backend."""

    @abstractmethod
    def record_heartbeat(self, lease_id: str, heartbeat_seq: int, timestamp: float) -> None:
        """Record a liveness heartbeat timestamp for lease_id."""

    @abstractmethod
    def anchor_epoch(
        self,
        *,
        lease_id: str,
        epoch_index: int,
        merkle_root: str,
        prev_root: str,
        receipt_count: int,
        heartbeat_seq: int,
        timestamp: float,
        consistency_proof: MerkleConsistencyProof | None = None,
    ) -> EpochAnchor:
        """Anchor an epoch Merkle root for lease_id."""

    @abstractmethod
    def revoke_lease(self, lease_id: str, reason: str, timestamp: float | None = None) -> None:
        """Revoke an active lease with an explicit reason."""

    @abstractmethod
    def is_active(self, lease_id: str, now: float | None = None) -> bool:
        """Return True iff lease_id is registered, unrevoked, unexpired, and live."""

    @abstractmethod
    def get_epochs(self, lease_id: str) -> list[EpochAnchor]:
        """Return all anchored epochs for lease_id in order."""

    @abstractmethod
    def get_lease_record(self, lease_id: str) -> LeaseRecord | None:
        """Return the registered LeaseRecord for lease_id, or None."""


class _InMemoryStateMixin:
    """Shared lease state tracking for local backends."""

    def __init__(self) -> None:
        self._leases: dict[str, LeaseRecord] = {}
        self._epochs: dict[str, list[EpochAnchor]] = {}

    def _register(self, lease: TaskLease, now: float | None) -> LeaseRecord:
        if lease.lease_id in self._leases:
            raise ValueError(f"lease_id already registered: {lease.lease_id!r}")
        ts = time.time() if now is None else now
        rec = LeaseRecord(
            lease_id=lease.lease_id,
            lease_hash=lease.lease_hash(),
            issuer_pubkey=lease.issuer_pubkey,
            expires_at=lease.expires_at,
            heartbeat_interval_s=lease.heartbeat_interval_s,
            grace_period_s=lease.grace_period_s,
            registered_at=ts,
            last_heartbeat_at=ts,
        )
        self._leases[lease.lease_id] = rec
        self._epochs[lease.lease_id] = []
        return rec

    def _heartbeat(self, lease_id: str, timestamp: float) -> None:
        rec = self._leases.get(lease_id)
        if rec is None:
            raise KeyError(f"unknown lease_id: {lease_id!r}")
        if timestamp > rec.last_heartbeat_at:
            rec.last_heartbeat_at = timestamp

    def _revoke(self, lease_id: str, reason: str, timestamp: float | None) -> None:
        rec = self._leases.get(lease_id)
        if rec is None:
            raise KeyError(f"unknown lease_id: {lease_id!r}")
        rec.revoked = True
        rec.revocation_reason = reason
        rec.revoked_at = time.time() if timestamp is None else timestamp

    def _is_active(self, lease_id: str, now: float | None) -> bool:
        rec = self._leases.get(lease_id)
        if rec is None or rec.revoked:
            return False
        ts = time.time() if now is None else now
        if ts > rec.expires_at:
            return False
        max_silence = rec.heartbeat_interval_s + rec.grace_period_s
        return (ts - rec.last_heartbeat_at) <= max_silence


class LocalJSONLBackend(_InMemoryStateMixin, AnchorBackend):
    """B0: Unprotected plain JSONL file baseline (deliberately minimal)."""

    name = "B0-LocalJSONL"

    def __init__(self, log_path: Path) -> None:
        super().__init__()
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _append_raw(self, record: Mapping[str, Any]) -> None:
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

    def register_lease(self, lease: TaskLease, now: float | None = None) -> LeaseRecord:
        rec = self._register(lease, now)
        self._append_raw(
            {"event": "register_lease", "lease_id": lease.lease_id, "ts": rec.registered_at}
        )
        return rec

    def record_heartbeat(self, lease_id: str, heartbeat_seq: int, timestamp: float) -> None:
        self._heartbeat(lease_id, timestamp)
        self._append_raw(
            {"event": "heartbeat", "lease_id": lease_id, "seq": heartbeat_seq, "ts": timestamp}
        )

    def anchor_epoch(
        self,
        *,
        lease_id: str,
        epoch_index: int,
        merkle_root: str,
        prev_root: str,
        receipt_count: int,
        heartbeat_seq: int,
        timestamp: float,
        consistency_proof: MerkleConsistencyProof | None = None,
    ) -> EpochAnchor:
        if lease_id not in self._leases:
            raise KeyError(f"unknown lease_id: {lease_id!r}")
        anchor = EpochAnchor(
            lease_id=lease_id,
            epoch_index=epoch_index,
            merkle_root=merkle_root,
            prev_root=prev_root,
            receipt_count=receipt_count,
            heartbeat_seq=heartbeat_seq,
            timestamp=timestamp,
            consistency_proof=consistency_proof,
        )
        self._epochs[lease_id].append(anchor)
        self._append_raw({"event": "anchor_epoch", "anchor": anchor.to_dict()})
        return anchor

    def revoke_lease(self, lease_id: str, reason: str, timestamp: float | None = None) -> None:
        self._revoke(lease_id, reason, timestamp)
        rec = self._leases[lease_id]
        self._append_raw(
            {
                "event": "revoke_lease",
                "lease_id": lease_id,
                "reason": reason,
                "ts": rec.revoked_at,
            }
        )

    def is_active(self, lease_id: str, now: float | None = None) -> bool:
        return self._is_active(lease_id, now)

    def get_epochs(self, lease_id: str) -> list[EpochAnchor]:
        return list(self._epochs.get(lease_id, []))

    def get_lease_record(self, lease_id: str) -> LeaseRecord | None:
        return self._leases.get(lease_id)


class LocalWORMBackend(_InMemoryStateMixin, AnchorBackend):
    """B1: Local append-only hash-chained WORM store (no external non-equivocation)."""

    name = "B1-LocalWORM"

    def __init__(self, worm_path: Path) -> None:
        super().__init__()
        self.worm_path = worm_path
        self.worm_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_entry_hash = GENESIS_HASH
        self._entry_seq = 0

    def _append_worm(self, entry_type: str, payload: Mapping[str, Any]) -> str:
        body = {
            "entry_seq": self._entry_seq,
            "entry_type": entry_type,
            "payload": dict(payload),
            "prev_entry_hash": self._last_entry_hash,
        }
        entry_hash = hashlib.sha256(canonical_json(body)).hexdigest()
        full = {**body, "entry_hash": entry_hash}
        with self.worm_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(full, sort_keys=True) + "\n")
        self._last_entry_hash = entry_hash
        self._entry_seq += 1
        return entry_hash

    def verify_worm_chain(self) -> bool:
        """Verify the on-disk hash chain integrity of the WORM log."""
        if not self.worm_path.exists():
            return self._entry_seq == 0
        expected_prev = GENESIS_HASH
        expected_seq = 0
        for line in self.worm_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if int(entry["entry_seq"]) != expected_seq:
                return False
            if str(entry["prev_entry_hash"]) != expected_prev:
                return False
            body = {
                "entry_seq": entry["entry_seq"],
                "entry_type": entry["entry_type"],
                "payload": entry["payload"],
                "prev_entry_hash": entry["prev_entry_hash"],
            }
            computed = hashlib.sha256(canonical_json(body)).hexdigest()
            if computed != str(entry["entry_hash"]):
                return False
            expected_prev = computed
            expected_seq += 1
        return expected_seq == self._entry_seq

    def register_lease(self, lease: TaskLease, now: float | None = None) -> LeaseRecord:
        rec = self._register(lease, now)
        self._append_worm(
            "register_lease",
            {
                "expires_at": lease.expires_at,
                "lease_hash": rec.lease_hash,
                "lease_id": lease.lease_id,
                "registered_at": rec.registered_at,
            },
        )
        return rec

    def record_heartbeat(self, lease_id: str, heartbeat_seq: int, timestamp: float) -> None:
        self._heartbeat(lease_id, timestamp)
        self._append_worm(
            "heartbeat",
            {"heartbeat_seq": heartbeat_seq, "lease_id": lease_id, "timestamp": timestamp},
        )

    def anchor_epoch(
        self,
        *,
        lease_id: str,
        epoch_index: int,
        merkle_root: str,
        prev_root: str,
        receipt_count: int,
        heartbeat_seq: int,
        timestamp: float,
        consistency_proof: MerkleConsistencyProof | None = None,
    ) -> EpochAnchor:
        if lease_id not in self._leases:
            raise KeyError(f"unknown lease_id: {lease_id!r}")
        existing = self._epochs[lease_id]
        if epoch_index != len(existing):
            raise ValueError(f"expected epoch_index={len(existing)}, got {epoch_index}")
        if existing and prev_root != existing[-1].merkle_root:
            raise ValueError("prev_root does not match previous anchored epoch merkle_root")
        if existing and receipt_count < existing[-1].receipt_count:
            raise ValueError("receipt_count cannot decrease across epochs")

        anchor = EpochAnchor(
            lease_id=lease_id,
            epoch_index=epoch_index,
            merkle_root=merkle_root,
            prev_root=prev_root,
            receipt_count=receipt_count,
            heartbeat_seq=heartbeat_seq,
            timestamp=timestamp,
            consistency_proof=consistency_proof,
        )
        self._epochs[lease_id].append(anchor)
        self._append_worm("anchor_epoch", anchor.to_dict())
        return anchor

    def revoke_lease(self, lease_id: str, reason: str, timestamp: float | None = None) -> None:
        self._revoke(lease_id, reason, timestamp)
        rec = self._leases[lease_id]
        self._append_worm(
            "revoke_lease",
            {"lease_id": lease_id, "reason": reason, "revoked_at": rec.revoked_at},
        )

    def is_active(self, lease_id: str, now: float | None = None) -> bool:
        return self._is_active(lease_id, now)

    def get_epochs(self, lease_id: str) -> list[EpochAnchor]:
        return list(self._epochs.get(lease_id, []))

    def get_lease_record(self, lease_id: str) -> LeaseRecord | None:
        return self._leases.get(lease_id)


class TransparencyLogBackend(_InMemoryStateMixin, AnchorBackend):
    """B2: Append-only Merkle Transparency Log with Signed Tree Heads (STH) & consistency proofs."""

    name = "B2-TransparencyLog"

    def __init__(
        self,
        *,
        log_private_key: Ed25519PrivateKey | None = None,
        storage_path: Path | None = None,
    ) -> None:
        super().__init__()
        if log_private_key is None:
            priv, pub = generate_ed25519_keypair()
            self._priv = priv
            self.log_pubkey = pub
        else:
            from witnessed_lease.lease import pubkey_to_hex

            self._priv = log_private_key
            self.log_pubkey = pubkey_to_hex(log_private_key.public_key())

        self.storage_path = storage_path
        if self.storage_path is not None:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_tree = MerkleTree()
        self._sths: list[SignedTreeHead] = []

    def _sign_sth(self, timestamp: float) -> SignedTreeHead:
        unsigned = {
            "log_pubkey": self.log_pubkey,
            "root_hash": self._log_tree.root(),
            "timestamp": timestamp,
            "tree_size": self._log_tree.size(),
        }
        sig = sign_bytes(self._priv, canonical_json(unsigned))
        sth = SignedTreeHead(
            tree_size=self._log_tree.size(),
            root_hash=self._log_tree.root(),
            timestamp=timestamp,
            log_pubkey=self.log_pubkey,
            signature=sig,
        )
        self._sths.append(sth)
        return sth

    def get_tree_heads(self) -> list[SignedTreeHead]:
        return list(self._sths)

    def get_log_consistency_proof(
        self,
        first_size: int,
        second_size: int | None = None,
    ) -> MerkleConsistencyProof:
        """Return an RFC 6962 consistency proof over the transparency log itself."""
        return self._log_tree.consistency_proof(first_size, second_size)

    def register_lease(self, lease: TaskLease, now: float | None = None) -> LeaseRecord:
        rec = self._register(lease, now)
        leaf = canonical_json(
            {
                "event": "register_lease",
                "lease_hash": rec.lease_hash,
                "lease_id": lease.lease_id,
                "registered_at": rec.registered_at,
            }
        )
        self._log_tree.append(leaf)
        self._sign_sth(rec.registered_at)
        return rec

    def record_heartbeat(self, lease_id: str, heartbeat_seq: int, timestamp: float) -> None:
        self._heartbeat(lease_id, timestamp)

    def anchor_epoch(
        self,
        *,
        lease_id: str,
        epoch_index: int,
        merkle_root: str,
        prev_root: str,
        receipt_count: int,
        heartbeat_seq: int,
        timestamp: float,
        consistency_proof: MerkleConsistencyProof | None = None,
    ) -> EpochAnchor:
        if lease_id not in self._leases:
            raise KeyError(f"unknown lease_id: {lease_id!r}")
        existing = self._epochs[lease_id]
        if epoch_index != len(existing):
            raise ValueError(f"expected epoch_index={len(existing)}, got {epoch_index}")
        if existing:
            prev = existing[-1]
            if prev_root != prev.merkle_root:
                raise ValueError("prev_root does not match previous anchored epoch merkle_root")
            if receipt_count < prev.receipt_count:
                raise ValueError("receipt_count cannot decrease across epochs")
            if consistency_proof is not None and (
                consistency_proof.first_size != prev.receipt_count
                or consistency_proof.second_size != receipt_count
                or consistency_proof.first_root != prev.merkle_root
                or consistency_proof.second_root != merkle_root
                or not verify_consistency_proof(consistency_proof)
            ):
                raise ValueError("invalid MerkleConsistencyProof between epochs")

        leaf = canonical_json(
            {
                "epoch_index": epoch_index,
                "event": "anchor_epoch",
                "heartbeat_seq": heartbeat_seq,
                "lease_id": lease_id,
                "merkle_root": merkle_root,
                "prev_root": prev_root,
                "receipt_count": receipt_count,
                "timestamp": timestamp,
            }
        )
        self._log_tree.append(leaf)
        sth = self._sign_sth(timestamp)

        anchor = EpochAnchor(
            lease_id=lease_id,
            epoch_index=epoch_index,
            merkle_root=merkle_root,
            prev_root=prev_root,
            receipt_count=receipt_count,
            heartbeat_seq=heartbeat_seq,
            timestamp=timestamp,
            consistency_proof=consistency_proof,
            sth=sth,
        )
        self._epochs[lease_id].append(anchor)

        if self.storage_path is not None:
            with self.storage_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(anchor.to_dict(), sort_keys=True) + "\n")

        return anchor

    def revoke_lease(self, lease_id: str, reason: str, timestamp: float | None = None) -> None:
        self._revoke(lease_id, reason, timestamp)
        rec = self._leases[lease_id]
        ts = rec.revoked_at if rec.revoked_at is not None else time.time()
        leaf = canonical_json(
            {
                "event": "revoke_lease",
                "lease_id": lease_id,
                "reason": reason,
                "revoked_at": ts,
            }
        )
        self._log_tree.append(leaf)
        self._sign_sth(ts)

    def is_active(self, lease_id: str, now: float | None = None) -> bool:
        return self._is_active(lease_id, now)

    def get_epochs(self, lease_id: str) -> list[EpochAnchor]:
        return list(self._epochs.get(lease_id, []))

    def get_lease_record(self, lease_id: str) -> LeaseRecord | None:
        return self._leases.get(lease_id)
