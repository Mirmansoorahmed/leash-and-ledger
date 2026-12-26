"""Standalone Independent Verifier and CLI returning PASS, TAMPERED, or GAP."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from witnessed_lease.backends import AnchorBackend, EpochAnchor, verify_signed_tree_head
from witnessed_lease.crypto import (
    CommitmentMismatchError,
    EncryptedPayload,
    KeyErasedError,
    KeyStore,
    decrypt_payload,
)
from witnessed_lease.lease import (
    LeaseVerificationError,
    TaskLease,
    validate_narrowing,
    verify_lease,
)
from witnessed_lease.ledger import (
    GENESIS_HASH,
    Heartbeat,
    MerkleTree,
    Receipt,
    verify_consistency_proof,
    verify_heartbeat_signature,
    verify_inclusion_proof,
    verify_receipt_signature,
)

VerificationVerdict = Literal["PASS", "TAMPERED", "GAP"]


@dataclass(frozen=True)
class VerificationReport:
    """Structured verification result with exact failure codes."""

    verdict: VerificationVerdict
    lease_id: str
    receipt_count: int
    heartbeat_count: int
    epoch_count: int
    erased_events: int
    failure_codes: tuple[str, ...]
    details: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "details": list(self.details),
            "epoch_count": self.epoch_count,
            "erased_events": self.erased_events,
            "failure_codes": list(self.failure_codes),
            "heartbeat_count": self.heartbeat_count,
            "lease_id": self.lease_id,
            "receipt_count": self.receipt_count,
            "verdict": self.verdict,
        }


def verify_run(
    *,
    lease: TaskLease,
    trusted_issuer_pubkeys: Iterable[str],
    gateway_pubkey: str,
    receipts: Sequence[Receipt],
    heartbeats: Sequence[Heartbeat],
    epochs: Sequence[EpochAnchor] | None = None,
    backend: AnchorBackend | None = None,
    parent_lease: TaskLease | None = None,
    encrypted_payloads: Sequence[EncryptedPayload] | None = None,
    key_store: KeyStore | None = None,
    require_heartbeats: bool = True,
    require_close_receipt: bool = False,
) -> VerificationReport:
    """Independently verify lease, receipts, Merkle anchors, heartbeats, and crypto-erasure."""
    tampered_codes: list[str] = []
    gap_codes: list[str] = []
    details: list[str] = []

    def add_tampered(code: str, msg: str) -> None:
        if code not in tampered_codes:
            tampered_codes.append(code)
        details.append(f"[TAMPERED:{code}] {msg}")

    def add_gap(code: str, msg: str) -> None:
        if code not in gap_codes:
            gap_codes.append(code)
        details.append(f"[GAP:{code}] {msg}")

    # (a) Lease signature & optional narrowing chain
    try:
        verify_lease(lease, trusted_issuer_pubkeys, now=lease.issued_at)
    except LeaseVerificationError as exc:
        add_tampered("LEASE_INVALID", str(exc))

    if parent_lease is not None:
        try:
            verify_lease(parent_lease, trusted_issuer_pubkeys, now=parent_lease.issued_at)
            validate_narrowing(parent_lease, lease)
        except LeaseVerificationError as exc:
            add_tampered("NARROWING_INVALID", str(exc))

    # (b) Receipt signatures & hash-chain continuity
    expected_prev = GENESIS_HASH
    receipt_by_seq: dict[int, Receipt] = {}
    tree = MerkleTree()
    for idx, r in enumerate(receipts):
        if r.lease_id != lease.lease_id:
            add_tampered(
                "RECEIPT_LEASE_MISMATCH",
                f"receipt idx={idx} has lease_id={r.lease_id!r}, expected {lease.lease_id!r}",
            )
        if r.seq != idx:
            add_tampered(
                "RECEIPT_SEQ_BREAK",
                f"receipt idx={idx} has seq={r.seq}, expected {idx}",
            )
        if r.prev_receipt_hash != expected_prev:
            add_tampered(
                "RECEIPT_CHAIN_BREAK",
                f"receipt seq={r.seq} prev_receipt_hash mismatch",
            )
        if not verify_receipt_signature(r, gateway_pubkey):
            add_tampered(
                "RECEIPT_SIG_INVALID",
                f"receipt seq={r.seq} failed hash or Ed25519 signature check",
            )
        receipt_by_seq[r.seq] = r
        expected_prev = r.receipt_hash
        tree.append(r.leaf_bytes())

    if require_close_receipt and (not receipts or receipts[-1].tool_name != "run_closed"):
        add_gap("MISSING_RUN_CLOSED", "final receipt is not run_closed")

    if backend is not None:
        lease_rec = backend.get_lease_record(lease.lease_id)
        if lease_rec is not None and lease_rec.revoked:
            add_gap(
                "LEASE_REVOKED",
                f"lease was revoked on backend (reason={lease_rec.revocation_reason!r})",
            )

    # (c) Anchored epochs, Merkle inclusion proofs, consistency proofs, and STH signatures
    resolved_epochs: list[EpochAnchor] = (
        list(epochs)
        if epochs is not None
        else (backend.get_epochs(lease.lease_id) if backend is not None else [])
    )

    if receipts and not resolved_epochs:
        add_gap("NO_ANCHORED_EPOCHS", "receipts exist but no epochs are anchored")

    prev_epoch_root = GENESIS_HASH
    prev_epoch_count = 0
    for ep_idx, ep in enumerate(resolved_epochs):
        if ep.lease_id != lease.lease_id:
            add_tampered("EPOCH_LEASE_MISMATCH", f"epoch {ep_idx} lease_id mismatch")
        if ep.epoch_index != ep_idx:
            add_gap("EPOCH_INDEX_GAP", f"expected epoch_index={ep_idx}, got {ep.epoch_index}")
        if ep.prev_root != prev_epoch_root:
            add_tampered("EPOCH_CHAIN_BREAK", f"epoch {ep_idx} prev_root mismatch")
        if ep.receipt_count < prev_epoch_count:
            add_tampered(
                "EPOCH_COUNT_REGRESSION",
                f"epoch {ep_idx} receipt_count={ep.receipt_count} < {prev_epoch_count}",
            )
        if ep.receipt_count > len(receipts):
            add_gap(
                "TRUNCATED_RECEIPTS",
                f"epoch {ep_idx} commits to {ep.receipt_count} receipts, "
                f"only {len(receipts)} present",
            )
        else:
            computed_root = tree.root(ep.receipt_count)
            if computed_root != ep.merkle_root:
                add_tampered(
                    "MERKLE_ROOT_MISMATCH",
                    f"epoch {ep_idx} root mismatch: computed {computed_root} != {ep.merkle_root}",
                )
            else:
                for leaf_i in range(ep.receipt_count):
                    inc_proof = tree.inclusion_proof(leaf_i, ep.receipt_count)
                    if not verify_inclusion_proof(
                        receipts[leaf_i].leaf_bytes(),
                        inc_proof,
                        ep.merkle_root,
                    ):
                        add_tampered(
                            "MERKLE_INCLUSION_INVALID",
                            f"leaf {leaf_i} failed inclusion proof for epoch {ep_idx}",
                        )
                        break

        if ep_idx > 0 and ep.consistency_proof is not None and (
            ep.consistency_proof.first_size != prev_epoch_count
            or ep.consistency_proof.second_size != ep.receipt_count
            or ep.consistency_proof.first_root != prev_epoch_root
            or ep.consistency_proof.second_root != ep.merkle_root
            or not verify_consistency_proof(ep.consistency_proof)
        ):
            add_tampered(
                "CONSISTENCY_PROOF_INVALID",
                f"epoch {ep_idx} Merkle consistency proof failed",
            )

        if ep.sth is not None and not verify_signed_tree_head(ep.sth):
            add_tampered("STH_SIG_INVALID", f"epoch {ep_idx} SignedTreeHead signature invalid")

        prev_epoch_root = ep.merkle_root
        prev_epoch_count = ep.receipt_count

    if resolved_epochs and len(receipts) > resolved_epochs[-1].receipt_count:
        add_gap(
            "UNANCHORED_RECEIPTS",
            f"{len(receipts) - resolved_epochs[-1].receipt_count} tail receipts are not anchored",
        )

    # (d) Heartbeat signatures, receipt references, and liveness intervals
    if require_heartbeats and not heartbeats:
        add_gap("MISSING_HEARTBEATS", "no heartbeats recorded for run")

    max_allowed_silence = lease.heartbeat_interval_s + lease.grace_period_s
    for hb_idx, hb in enumerate(heartbeats):
        if hb.lease_id != lease.lease_id:
            add_tampered("HEARTBEAT_LEASE_MISMATCH", f"heartbeat {hb_idx} lease_id mismatch")
        if hb.seq != hb_idx:
            add_gap("HEARTBEAT_SEQ_GAP", f"expected heartbeat seq={hb_idx}, got {hb.seq}")
        if not verify_heartbeat_signature(hb, gateway_pubkey):
            add_tampered("HEARTBEAT_SIG_INVALID", f"heartbeat seq={hb.seq} signature invalid")
        if hb.last_receipt_seq >= 0:
            ref = receipt_by_seq.get(hb.last_receipt_seq)
            if ref is None:
                add_gap(
                    "HEARTBEAT_RECEIPT_MISSING",
                    f"heartbeat seq={hb.seq} references missing receipt seq={hb.last_receipt_seq}",
                )
            elif ref.receipt_hash != hb.last_receipt_hash:
                add_tampered(
                    "HEARTBEAT_HASH_MISMATCH",
                    f"heartbeat seq={hb.seq} receipt hash mismatch",
                )
        if hb_idx > 0:
            delta = hb.timestamp - heartbeats[hb_idx - 1].timestamp
            if delta < 0:
                add_tampered("HEARTBEAT_TIMESTAMP_REGRESSION", f"heartbeat {hb_idx} went backwards")
            elif delta > max_allowed_silence:
                add_gap(
                    "HEARTBEAT_LIVENESS_GAP",
                    f"gap of {delta:.2f}s between heartbeats {hb_idx - 1} and {hb_idx} "
                    f"exceeds bound {max_allowed_silence:.2f}s",
                )

    # (e) Encrypted payloads & post-crypto-erasure verification
    erased_events = 0
    if encrypted_payloads is not None and key_store is not None:
        if len(encrypted_payloads) != len(receipts):
            add_gap(
                "PAYLOAD_COUNT_MISMATCH",
                f"expected {len(receipts)} encrypted payloads, found {len(encrypted_payloads)}",
            )
        for receipt, enc in zip(receipts, encrypted_payloads, strict=False):
            if enc.payload_commitment != receipt.payload_commitment:
                add_tampered(
                    "PAYLOAD_COMMITMENT_MISMATCH",
                    f"receipt seq={receipt.seq} commitment does not match encrypted payload",
                )
                continue
            if key_store.is_erased(enc.event_id) or not key_store.has_key(enc.event_id):
                try:
                    decrypt_payload(enc, key_store)
                    add_tampered(
                        "ERASED_KEY_STILL_DECRYPTABLE",
                        f"event {enc.event_id} should be unreadable after erasure",
                    )
                except KeyErasedError:
                    erased_events += 1
            else:
                try:
                    decrypt_payload(enc, key_store)
                except (CommitmentMismatchError, Exception) as exc:
                    add_tampered(
                        "PAYLOAD_DECRYPT_FAILED",
                        f"event {enc.event_id} failed decryption/commitment check: {exc}",
                    )

    all_codes = tuple(tampered_codes + gap_codes)
    verdict: VerificationVerdict
    if tampered_codes:
        verdict = "TAMPERED"
    elif gap_codes:
        verdict = "GAP"
    else:
        verdict = "PASS"

    return VerificationReport(
        verdict=verdict,
        lease_id=lease.lease_id,
        receipt_count=len(receipts),
        heartbeat_count=len(heartbeats),
        epoch_count=len(resolved_epochs),
        erased_events=erased_events,
        failure_codes=all_codes,
        details=tuple(details),
    )


def load_jsonl(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for standalone verification of a Witnessed Lease log directory."""
    parser = argparse.ArgumentParser(
        prog="witnessed-lease-verify",
        description="Verify a Witnessed Lease run directory and anchored epochs.",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        required=True,
        help="Directory with lease.json, receipts.jsonl, heartbeats.jsonl",
    )
    parser.add_argument(
        "--epochs-file",
        type=Path,
        required=True,
        help="JSONL file containing EpochAnchor objects",
    )
    parser.add_argument(
        "--gateway-pubkey",
        type=str,
        required=True,
        help="Hex-encoded Ed25519 gateway public key",
    )
    parser.add_argument(
        "--trusted-issuer",
        type=str,
        action="append",
        required=True,
        help="Hex-encoded trusted issuer public key",
    )
    parser.add_argument(
        "--require-close",
        action="store_true",
        help="Require final receipt to be run_closed",
    )
    args = parser.parse_args(argv)

    lease_raw = json.loads((args.log_dir / "lease.json").read_text(encoding="utf-8"))
    lease = TaskLease.from_dict(lease_raw)
    receipts = [Receipt.from_dict(r) for r in load_jsonl(args.log_dir / "receipts.jsonl")]
    heartbeats = [Heartbeat.from_dict(h) for h in load_jsonl(args.log_dir / "heartbeats.jsonl")]
    epochs = [EpochAnchor.from_dict(e) for e in load_jsonl(args.epochs_file)]

    payloads_file = args.log_dir / "payloads.jsonl"
    keystore_file = args.log_dir / "keystore.json"
    encrypted_payloads = (
        [EncryptedPayload.from_dict(p) for p in load_jsonl(payloads_file)]
        if payloads_file.exists()
        else None
    )
    key_store = KeyStore(keystore_file) if keystore_file.exists() else None

    report = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=args.trusted_issuer,
        gateway_pubkey=args.gateway_pubkey,
        receipts=receipts,
        heartbeats=heartbeats,
        epochs=epochs,
        encrypted_payloads=encrypted_payloads,
        key_store=key_store,
        require_close_receipt=args.require_close,
    )
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0 if report.verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
