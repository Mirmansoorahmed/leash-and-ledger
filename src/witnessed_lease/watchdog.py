"""Out-of-Band Watchdog & Anchor Cron Daemon.

Runs outside the agent sandbox (as a cron job or independent process), reading
receipts and heartbeats from the Witness Gateway ledger directory, anchoring
unanchored epochs to any AnchorBackend (B1, B2, or B3 EVM), and automatically
revoking leases whose heartbeats stall past heartbeat_interval + grace_period.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from witnessed_lease.backends import AnchorBackend, EpochAnchor
from witnessed_lease.lease import TaskLease
from witnessed_lease.ledger import (
    GENESIS_HASH,
    Heartbeat,
    MerkleTree,
    Receipt,
    verify_heartbeat_signature,
    verify_receipt_signature,
)


@runtime_checkable
class ClosableBackend(Protocol):
    """Optional backend capability for explicit clean run closure (e.g., B3 EVM)."""

    def close_lease(
        self,
        lease_id: str,
        final_merkle_root: str,
        final_receipt_count: int,
    ) -> Any: ...


@dataclass(frozen=True)
class WatchdogTick:
    """Result of a single out-of-band watchdog/cron evaluation tick."""

    lease_id: str
    timestamp: float
    new_receipts_anchored: int
    epoch_anchored: EpochAnchor | None
    revoked: bool
    revocation_reason: str
    closed: bool
    last_heartbeat_at: float | None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


class WatchdogDaemon:
    """Out-of-band watchdog & anchor cron working across B1, B2, and B3 backends."""

    def __init__(
        self,
        *,
        ledger_dir: Path,
        backend: AnchorBackend,
        gateway_pubkey: str,
        clock: Callable[[], float] = time.time,
        auto_close: bool = True,
    ) -> None:
        self.ledger_dir = ledger_dir
        self.backend = backend
        self.gateway_pubkey = gateway_pubkey
        self.clock = clock
        self.auto_close = auto_close
        self._closed_leases: set[str] = set()

    def _load_lease(self) -> TaskLease:
        lease_path = self.ledger_dir / "lease.json"
        if not lease_path.exists():
            raise FileNotFoundError(f"lease.json not found in {self.ledger_dir}")
        raw = json.loads(lease_path.read_text(encoding="utf-8"))
        return TaskLease.from_dict(raw)

    def _load_verified_receipts(self, lease_id: str) -> list[Receipt]:
        raw_rows = _load_jsonl(self.ledger_dir / "receipts.jsonl")
        receipts: list[Receipt] = []
        for row in raw_rows:
            r = Receipt.from_dict(row)
            if r.lease_id != lease_id:
                raise ValueError(f"receipt lease_id mismatch: {r.lease_id!r} != {lease_id!r}")
            if not verify_receipt_signature(r, self.gateway_pubkey):
                raise ValueError(f"invalid receipt signature at seq={r.seq}")
            receipts.append(r)
        return receipts

    def _load_verified_heartbeats(self, lease_id: str) -> list[Heartbeat]:
        raw_rows = _load_jsonl(self.ledger_dir / "heartbeats.jsonl")
        heartbeats: list[Heartbeat] = []
        for row in raw_rows:
            hb = Heartbeat.from_dict(row)
            if hb.lease_id != lease_id:
                continue
            if verify_heartbeat_signature(hb, self.gateway_pubkey):
                heartbeats.append(hb)
        return heartbeats

    def tick(self, now: float | None = None) -> WatchdogTick:
        """Execute one out-of-band check: verify liveness, anchor new epochs, or revoke."""
        ts = self.clock() if now is None else now
        lease = self._load_lease()
        lease_id = lease.lease_id

        rec = self.backend.get_lease_record(lease_id)
        if rec is None:
            raise KeyError(f"lease {lease_id!r} is not registered on backend {self.backend.name}")

        heartbeats = self._load_verified_heartbeats(lease_id)
        last_hb_ts: float = (
            max(hb.timestamp for hb in heartbeats) if heartbeats else rec.registered_at
        )
        last_hb_seq: int = heartbeats[-1].seq if heartbeats else 0

        if rec.revoked:
            return WatchdogTick(
                lease_id=lease_id,
                timestamp=ts,
                new_receipts_anchored=0,
                epoch_anchored=None,
                revoked=True,
                revocation_reason=rec.revocation_reason,
                closed=False,
                last_heartbeat_at=last_hb_ts,
            )

        if lease_id in self._closed_leases:
            return WatchdogTick(
                lease_id=lease_id,
                timestamp=ts,
                new_receipts_anchored=0,
                epoch_anchored=None,
                revoked=False,
                revocation_reason="",
                closed=True,
                last_heartbeat_at=last_hb_ts,
            )

        # Check liveness bound: delta_epoch + delta_grace
        max_silence = lease.heartbeat_interval_s + lease.grace_period_s
        if (ts - last_hb_ts) > max_silence:
            self.backend.revoke_lease(lease_id, reason="HEARTBEAT_TIMEOUT", timestamp=ts)
            return WatchdogTick(
                lease_id=lease_id,
                timestamp=ts,
                new_receipts_anchored=0,
                epoch_anchored=None,
                revoked=True,
                revocation_reason="HEARTBEAT_TIMEOUT",
                closed=False,
                last_heartbeat_at=last_hb_ts,
            )

        # Propagate latest heartbeat to local backends
        if heartbeats:
            self.backend.record_heartbeat(lease_id, last_hb_seq, last_hb_ts)

        receipts = self._load_verified_receipts(lease_id)
        existing_epochs = self.backend.get_epochs(lease_id)
        last_anchored_count = existing_epochs[-1].receipt_count if existing_epochs else 0
        prev_root = existing_epochs[-1].merkle_root if existing_epochs else GENESIS_HASH
        next_epoch_index = len(existing_epochs)

        anchored: EpochAnchor | None = None
        new_count = len(receipts) - last_anchored_count

        tree = MerkleTree()
        for r in receipts:
            tree.append(r.leaf_bytes())

        if new_count > 0:
            root = tree.root()
            consistency = (
                tree.consistency_proof(last_anchored_count, len(receipts))
                if next_epoch_index > 0
                else None
            )
            anchored = self.backend.anchor_epoch(
                lease_id=lease_id,
                epoch_index=next_epoch_index,
                merkle_root=root,
                prev_root=prev_root,
                receipt_count=len(receipts),
                heartbeat_seq=last_hb_seq,
                timestamp=ts,
                consistency_proof=consistency,
            )
            prev_root = root
            last_anchored_count = len(receipts)

        closed = False
        if (
            self.auto_close
            and receipts
            and receipts[-1].tool_name == "run_closed"
            and lease_id not in self._closed_leases
        ):
            if isinstance(self.backend, ClosableBackend):
                self.backend.close_lease(
                    lease_id=lease_id,
                    final_merkle_root=prev_root,
                    final_receipt_count=last_anchored_count,
                )
            self._closed_leases.add(lease_id)
            closed = True

        return WatchdogTick(
            lease_id=lease_id,
            timestamp=ts,
            new_receipts_anchored=max(0, new_count),
            epoch_anchored=anchored,
            revoked=False,
            revocation_reason="",
            closed=closed,
            last_heartbeat_at=last_hb_ts,
        )

    def run_loop(
        self,
        *,
        interval_s: float = 1.0,
        max_ticks: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> list[WatchdogTick]:
        """Run periodic watchdog ticks until stopped, closed, revoked, or max_ticks reached."""
        ticks: list[WatchdogTick] = []
        count = 0
        while max_ticks is None or count < max_ticks:
            if stop_event is not None and stop_event.is_set():
                break
            t = self.tick()
            ticks.append(t)
            count += 1
            if t.revoked or t.closed:
                break
            if stop_event is not None:
                if stop_event.wait(timeout=interval_s):
                    break
            else:
                time.sleep(interval_s)
        return ticks
