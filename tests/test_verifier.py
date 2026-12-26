"""Tests for Independent Verifier verdicts: PASS, TAMPERED, GAP, and crypto-erasure."""

from __future__ import annotations

import json
import tempfile
from dataclasses import replace
from pathlib import Path

from witnessed_lease.backends import TransparencyLogBackend
from witnessed_lease.crypto import KeyErasedError, decrypt_payload
from witnessed_lease.gateway import GatewayConfig, WitnessGateway
from witnessed_lease.lease import TaskLease, generate_ed25519_keypair, sign_lease
from witnessed_lease.ledger import create_signed_heartbeat
from witnessed_lease.verifier import main as verifier_cli_main
from witnessed_lease.verifier import verify_run


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _build_clean_run(tmp_path: Path) -> tuple[
    TaskLease,
    str,
    WitnessGateway,
    TransparencyLogBackend,
    FakeClock,
]:
    clock = FakeClock()
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, _ = generate_ed25519_keypair()

    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "a.txt").write_text("alpha", encoding="utf-8")
    (workspace / "b.txt").write_text("beta", encoding="utf-8")

    lease = sign_lease(
        TaskLease(
            lease_id="verify-lease-1",
            issuer_pubkey=issuer_pub,
            goal_hash="a" * 64,
            allowed_tools=("read_file", "write_file"),
            allowed_paths=("",),
            allowed_hosts=(),
            max_calls=10,
            issued_at=clock.now - 1.0,
            expires_at=clock.now + 300.0,
            heartbeat_interval_s=10.0,
            grace_period_s=5.0,
            workspace_template_hash="b" * 64,
        ),
        issuer_priv,
    )
    backend = TransparencyLogBackend()
    backend.register_lease(lease, now=clock.now)

    sock_dir = Path(tempfile.mkdtemp(prefix="wl-ver-"))
    gw = WitnessGateway(
        GatewayConfig(
            socket_path=sock_dir / "gw.sock",
            workspace_dir=workspace,
            log_dir=tmp_path / "logs",
            lease=lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_private_key=gw_priv,
        ),
        backend,
        clock=clock,
    )

    gw.emit_heartbeat()
    gw.handle_request({"tool": "read_file", "args": {"path": "a.txt"}})
    gw.handle_request({"tool": "read_file", "args": {"path": "b.txt"}})
    clock.advance(5.0)
    gw.emit_heartbeat()
    gw.anchor_epoch()

    clock.advance(5.0)
    gw.handle_request({"tool": "write_file", "args": {"path": "c.txt", "content": "gamma"}})
    gw.close_run()
    sock_dir.rmdir()
    return lease, issuer_pub, gw, backend, clock


def test_verifier_clean_run_passes(tmp_path: Path) -> None:
    lease, issuer_pub, gw, backend, _ = _build_clean_run(tmp_path)
    report = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=gw.receipts,
        heartbeats=gw.heartbeats,
        backend=backend,
        encrypted_payloads=gw.encrypted_payloads,
        key_store=gw.key_store,
        require_close_receipt=True,
    )
    assert report.verdict == "PASS"
    assert report.receipt_count == 4
    assert report.epoch_count == 2
    assert report.erased_events == 0
    assert report.failure_codes == ()


def test_verifier_detects_modified_and_deleted_receipt_as_tampered(tmp_path: Path) -> None:
    lease, issuer_pub, gw, backend, _ = _build_clean_run(tmp_path)

    # Modify receipt #1
    modified = list(gw.receipts)
    modified[1] = replace(modified[1], reason="forged-reason")
    rep_mod = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=modified,
        heartbeats=gw.heartbeats,
        backend=backend,
    )
    assert rep_mod.verdict == "TAMPERED"
    assert "RECEIPT_SIG_INVALID" in rep_mod.failure_codes
    assert "MERKLE_ROOT_MISMATCH" in rep_mod.failure_codes

    # Delete receipt #1 from middle of chain
    deleted = [gw.receipts[0], gw.receipts[2], gw.receipts[3]]
    rep_del = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=deleted,
        heartbeats=gw.heartbeats,
        backend=backend,
    )
    assert rep_del.verdict == "TAMPERED"
    assert "RECEIPT_SEQ_BREAK" in rep_del.failure_codes
    assert "RECEIPT_CHAIN_BREAK" in rep_del.failure_codes


def test_verifier_detects_truncated_tail_and_heartbeat_liveness_gap(tmp_path: Path) -> None:
    lease, issuer_pub, gw, backend, _ = _build_clean_run(tmp_path)

    # Truncate last receipt while epoch commits to 4 receipts -> GAP
    truncated = gw.receipts[:-1]
    rep_trunc = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=truncated,
        heartbeats=gw.heartbeats,
        backend=backend,
    )
    assert rep_trunc.verdict == "GAP"
    assert "TRUNCATED_RECEIPTS" in rep_trunc.failure_codes

    # Drop middle heartbeat so gap between hb[0] and hb[2] exceeds interval+grace (or fake gap)
    # Also test missing epoch at tail -> UNANCHORED_RECEIPTS
    rep_unanchored = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=gw.receipts,
        heartbeats=gw.heartbeats,
        epochs=backend.get_epochs(lease.lease_id)[:1],
    )
    assert rep_unanchored.verdict == "GAP"
    assert "UNANCHORED_RECEIPTS" in rep_unanchored.failure_codes

    # Heartbeat liveness gap exceeding heartbeat_interval_s + grace_period_s (15s) -> GAP
    hbs_with_gap = list(gw.heartbeats)
    late_hb = create_signed_heartbeat(
        seq=len(hbs_with_gap),
        lease_id=lease.lease_id,
        timestamp=hbs_with_gap[-1].timestamp + 25.0,
        last_receipt_seq=gw.receipts[-1].seq,
        last_receipt_hash=gw.receipts[-1].receipt_hash,
        gateway_private_key=gw.config.gateway_private_key,
    )
    hbs_with_gap.append(late_hb)
    rep_liveness = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=gw.receipts,
        heartbeats=hbs_with_gap,
        backend=backend,
    )
    assert rep_liveness.verdict == "GAP"
    assert "HEARTBEAT_LIVENESS_GAP" in rep_liveness.failure_codes

    # Missing heartbeats -> GAP
    rep_no_hb = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=gw.receipts,
        heartbeats=[],
        backend=backend,
    )
    assert rep_no_hb.verdict == "GAP"
    assert "MISSING_HEARTBEATS" in rep_no_hb.failure_codes


def test_verifier_passes_after_crypto_erasure(tmp_path: Path) -> None:
    lease, issuer_pub, gw, backend, _ = _build_clean_run(tmp_path)
    target_event = f"{lease.lease_id}:1"

    assert gw.key_store.erase_event_key(target_event) is True

    # Confirm erased payload is unreadable
    try:
        decrypt_payload(gw.encrypted_payloads[1], gw.key_store)
        raise AssertionError("expected KeyErasedError")
    except KeyErasedError:
        pass

    # Independent verifier STILL returns PASS with erased_events == 1 and valid Merkle proofs!
    report = verify_run(
        lease=lease,
        trusted_issuer_pubkeys=[issuer_pub],
        gateway_pubkey=gw.gateway_pubkey,
        receipts=gw.receipts,
        heartbeats=gw.heartbeats,
        backend=backend,
        encrypted_payloads=gw.encrypted_payloads,
        key_store=gw.key_store,
        require_close_receipt=True,
    )
    assert report.verdict == "PASS"
    assert report.erased_events == 1
    assert report.failure_codes == ()


def test_verifier_cli_exit_codes(tmp_path: Path) -> None:
    lease, issuer_pub, gw, backend, _ = _build_clean_run(tmp_path)
    epochs_file = tmp_path / "epochs.jsonl"
    epochs_file.write_text(
        "\n".join(
            json.dumps(ep.to_dict(), sort_keys=True)
            for ep in backend.get_epochs(lease.lease_id)
        )
        + "\n",
        encoding="utf-8",
    )

    rc_pass = verifier_cli_main(
        [
            "--log-dir",
            str(gw.config.log_dir),
            "--epochs-file",
            str(epochs_file),
            "--gateway-pubkey",
            gw.gateway_pubkey,
            "--trusted-issuer",
            issuer_pub,
            "--require-close",
        ]
    )
    assert rc_pass == 0

    # Tamper with on-disk receipt -> CLI returns non-zero
    receipts_file = gw.config.log_dir / "receipts.jsonl"
    receipts_file.write_text(
        receipts_file.read_text(encoding="utf-8").replace(
            '"reason": "ok"', '"reason": "hacked"', 1
        ),
        encoding="utf-8",
    )
    rc_fail = verifier_cli_main(
        [
            "--log-dir",
            str(gw.config.log_dir),
            "--epochs-file",
            str(epochs_file),
            "--gateway-pubkey",
            gw.gateway_pubkey,
            "--trusted-issuer",
            issuer_pub,
        ]
    )
    assert rc_fail == 1
