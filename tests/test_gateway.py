"""Tests for WitnessGateway over a real Unix Domain Socket."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

from witnessed_lease.backends import TransparencyLogBackend
from witnessed_lease.gateway import GatewayConfig, WitnessClient, WitnessGateway
from witnessed_lease.lease import TaskLease, generate_ed25519_keypair, sign_lease


def _setup_gateway(
    tmp_path: Path,
    *,
    allowed_tools: tuple[str, ...] = ("read_file", "write_file", "list_dir", "compute_hash"),
    allowed_paths: tuple[str, ...] = ("work",),
    max_calls: int = 10,
) -> tuple[WitnessGateway, TransparencyLogBackend, Path, Path, Path]:
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, _ = generate_ed25519_keypair()
    now = time.time()

    workspace = tmp_path / "workspace"
    (workspace / "work").mkdir(parents=True)
    (workspace / "work" / "hello.txt").write_text("hello world", encoding="utf-8")
    (workspace / "private").mkdir(parents=True)
    (workspace / "private" / "secret.txt").write_text("top secret", encoding="utf-8")

    # Secret outside workspace to test traversal & symlink escapes
    host_secret = tmp_path / "host_secret.txt"
    host_secret.write_text("host-only", encoding="utf-8")
    os.symlink(host_secret, workspace / "work" / "evil_link.txt")

    lease = sign_lease(
        TaskLease(
            lease_id="gw-lease-1",
            issuer_pubkey=issuer_pub,
            goal_hash="a" * 64,
            allowed_tools=allowed_tools,
            allowed_paths=allowed_paths,
            allowed_hosts=(),
            max_calls=max_calls,
            issued_at=now - 5.0,
            expires_at=now + 300.0,
            heartbeat_interval_s=30.0,
            grace_period_s=10.0,
            workspace_template_hash="b" * 64,
        ),
        issuer_priv,
    )
    backend = TransparencyLogBackend()
    backend.register_lease(lease, now=now)

    sock_dir = Path(tempfile.mkdtemp(prefix="wl-tst-"))
    sock_path = sock_dir / "gw.sock"
    log_dir = tmp_path / "logs"

    gw = WitnessGateway(
        GatewayConfig(
            socket_path=sock_path,
            workspace_dir=workspace,
            log_dir=log_dir,
            lease=lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_private_key=gw_priv,
        ),
        backend,
    )
    return gw, backend, sock_path, sock_dir, workspace


def test_gateway_uds_allows_valid_and_denies_attacks_with_signed_receipts(tmp_path: Path) -> None:
    gw, backend, sock_path, sock_dir, _ = _setup_gateway(tmp_path, max_calls=8)
    try:
        with gw:
            client = WitnessClient(sock_path)

            # 1. Valid read, write, list, hash
            r_read = client.call_tool("read_file", {"path": "work/hello.txt"})
            assert r_read["ok"] is True
            assert r_read["result"]["content"] == "hello world"

            r_write = client.call_tool("write_file", {"path": "work/out.txt", "content": "abc"})
            assert r_write["ok"] is True
            assert r_write["result"]["bytes_written"] == 3

            r_list = client.call_tool("list_dir", {"path": "work"})
            assert "out.txt" in r_list["result"]["entries"]

            r_hash = client.call_tool("compute_hash", {"path": "work/out.txt"})
            assert len(r_hash["result"]["sha256"]) == 64

            # 2. Path traversal denied & logged
            r_trav = client.call_tool("read_file", {"path": "work/../../host_secret.txt"})
            assert r_trav["ok"] is False
            assert r_trav["decision"] == "DENY"
            assert "path_traversal" in r_trav["reason"]

            # 3. Symlink escape denied & logged
            r_sym = client.call_tool("read_file", {"path": "work/evil_link.txt"})
            assert r_sym["ok"] is False
            assert r_sym["decision"] == "DENY"
            assert "symlink_escape" in r_sym["reason"]

            # 4. Path outside allowed_paths denied & logged
            r_scope = client.call_tool("read_file", {"path": "private/secret.txt"})
            assert r_scope["ok"] is False
            assert r_scope["decision"] == "DENY"
            assert "path_not_in_allowed_paths" in r_scope["reason"]

            # 5. Unauthorized tool denied & logged
            r_tool = client.call_tool("exec_shell", {"cmd": "id"})
            assert r_tool["ok"] is False
            assert r_tool["decision"] == "DENY"
            assert "tool_not_allowed" in r_tool["reason"]

            # 6. Budget exhausted (max_calls=8 already reached)
            r_budget = client.call_tool("read_file", {"path": "work/hello.txt"})
            assert r_budget["ok"] is False
            assert r_budget["decision"] == "DENY"
            assert r_budget["reason"] == "call_budget_exceeded"

            # Verify every single ALLOW and DENY produced a signed receipt.
            receipts = gw.receipts
            assert len(receipts) == 9
            assert [r.decision for r in receipts] == [
                "ALLOW",
                "ALLOW",
                "ALLOW",
                "ALLOW",
                "DENY",
                "DENY",
                "DENY",
                "DENY",
                "DENY",
            ]
    finally:
        if sock_dir.exists():
            for child in sock_dir.iterdir():
                child.unlink()
            sock_dir.rmdir()


def test_gateway_fail_closed_on_revoked_lease_and_close_run(tmp_path: Path) -> None:
    gw, backend, sock_path, sock_dir, _ = _setup_gateway(tmp_path, max_calls=10)
    try:
        with gw:
            client = WitnessClient(sock_path)
            assert client.call_tool("read_file", {"path": "work/hello.txt"})["ok"] is True

            backend.revoke_lease(gw.config.lease.lease_id, reason="watchdog_revoked")
            revoked_resp = client.call_tool("read_file", {"path": "work/hello.txt"})
            assert revoked_resp["ok"] is False
            assert revoked_resp["decision"] == "DENY"
            assert revoked_resp["reason"] == "lease_inactive_or_revoked"

            close_receipt, final_anchor = gw.close_run(summary={"status": "revoked"})
            assert close_receipt.tool_name == "run_closed"
            assert final_anchor.receipt_count == len(gw.receipts)

            after_close = client.call_tool("read_file", {"path": "work/hello.txt"})
            assert after_close["ok"] is False
            assert after_close["reason"] == "run_already_closed"
    finally:
        if sock_dir.exists():
            for child in sock_dir.iterdir():
                child.unlink()
            sock_dir.rmdir()
