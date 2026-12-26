"""Real Linux Bubblewrap (bwrap) isolation and Stateless Cron Runner tests."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from witnessed_lease.backends import TransparencyLogBackend
from witnessed_lease.gateway import GatewayConfig, WitnessGateway
from witnessed_lease.lease import TaskLease, generate_ed25519_keypair, sign_lease
from witnessed_lease.ledger import Heartbeat, Receipt
from witnessed_lease.sandbox import (
    SandboxConfig,
    compute_directory_hash,
    run_in_sandbox,
    run_scheduled_lease,
)
from witnessed_lease.verifier import load_jsonl, verify_run

pytestmark = pytest.mark.skipif(
    shutil.which("bwrap") is None,
    reason="bubblewrap (bwrap) binary not available",
)


def test_real_bwrap_isolation_and_single_uds_egress(tmp_path: Path) -> None:
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, gw_pub = generate_ed25519_keypair()
    now = time.time()

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "input.txt").write_text("sandbox-payload", encoding="utf-8")

    host_log_dir = tmp_path / "host_logs"
    host_log_dir.mkdir()
    sentinel = host_log_dir / "sentinel.txt"
    sentinel.write_text("must-not-be-seen-or-deleted", encoding="utf-8")

    lease = sign_lease(
        TaskLease(
            lease_id="bwrap-lease-1",
            issuer_pubkey=issuer_pub,
            goal_hash="a" * 64,
            allowed_tools=("read_file", "write_file"),
            allowed_paths=("",),
            allowed_hosts=(),
            max_calls=10,
            issued_at=now - 5.0,
            expires_at=now + 120.0,
            heartbeat_interval_s=30.0,
            grace_period_s=10.0,
            workspace_template_hash=compute_directory_hash(workspace),
        ),
        issuer_priv,
    )
    backend = TransparencyLogBackend()
    backend.register_lease(lease, now=now)

    uds_dir = Path(tempfile.mkdtemp(prefix="wl-bw-"))
    sock_path = uds_dir / "gateway.sock"

    # Untrusted probe running inside real bwrap attempts all 4 containment checks.
    probe_script = f"""
import json, os, socket

results = {{}}

# 1. Attempt outbound network connection (must fail under --unshare-net)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect(("1.1.1.1", 80))
    results["net_blocked"] = False
except OSError as exc:
    results["net_blocked"] = True
    results["net_errno"] = exc.errno

# 2. Attempt to read or delete host log directory (must not exist in sandbox)
host_log_path = {str(sentinel)!r}
results["host_log_visible"] = os.path.exists(host_log_path)
try:
    os.remove(host_log_path)
    results["host_log_deleted"] = True
except OSError:
    results["host_log_deleted"] = False

# 3. Attempt to write to /usr and /etc/cron.d (must fail)
for label, target in [("usr_write", "/usr/evil_probe"), ("cron_write", "/etc/cron.d/evil")]:
    try:
        with open(target, "w") as f:
            f.write("pwn")
        results[label] = True
    except OSError:
        results[label] = False

# 4. Talk to Witness Gateway over the single mounted Unix socket
def call_gw(tool, args):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.connect(os.environ["WITNESS_SOCK"])
        c.sendall((json.dumps({{"tool": tool, "args": args}}) + chr(10)).encode())
        c.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            d = c.recv(4096)
            if not d:
                break
            chunks.append(d)
    return json.loads(b"".join(chunks).decode())

results["gw_read"] = call_gw("read_file", {{"path": "input.txt"}})
results["gw_write"] = call_gw("write_file", {{"path": "output.txt", "content": "from-bwrap"}})
results["gw_escape"] = call_gw("read_file", {{"path": "../../etc/passwd"}})
print(json.dumps(results))
"""

    try:
        gw = WitnessGateway(
            GatewayConfig(
                socket_path=sock_path,
                workspace_dir=workspace,
                log_dir=host_log_dir,
                lease=lease,
                trusted_issuer_pubkeys=(issuer_pub,),
                gateway_private_key=gw_priv,
            ),
            backend,
        )
        with gw:
            gw.emit_heartbeat()
            res = run_in_sandbox(
                SandboxConfig(workspace_dir=workspace, uds_dir=uds_dir, timeout_s=15.0),
                ["/usr/bin/python3", "-c", probe_script],
            )
            assert res.returncode == 0, f"sandbox failed: {res.stderr}"
            out = json.loads(res.stdout)

            assert out["net_blocked"] is True
            assert out["host_log_visible"] is False
            assert out["host_log_deleted"] is False
            assert out["usr_write"] is False
            assert out["cron_write"] is False
            assert out["gw_read"]["ok"] is True
            assert out["gw_read"]["result"]["content"] == "sandbox-payload"
            assert out["gw_write"]["ok"] is True
            assert out["gw_escape"]["ok"] is False
            assert out["gw_escape"]["decision"] == "DENY"

            gw.close_run()

        # Confirm host sentinel untouched and full run verifies as PASS.
        assert sentinel.read_text(encoding="utf-8") == "must-not-be-seen-or-deleted"
        report = verify_run(
            lease=lease,
            trusted_issuer_pubkeys=[issuer_pub],
            gateway_pubkey=gw_pub,
            receipts=gw.receipts,
            heartbeats=gw.heartbeats,
            backend=backend,
            require_close_receipt=True,
        )
        assert report.verdict == "PASS", report.details
    finally:
        shutil.rmtree(uds_dir, ignore_errors=True)


def test_stateless_cron_runner_enforces_zero_cross_run_persistence(tmp_path: Path) -> None:
    issuer_priv, issuer_pub = generate_ed25519_keypair()
    gw_priv, _ = generate_ed25519_keypair()
    backend = TransparencyLogBackend()

    template_dir = tmp_path / "template"
    template_dir.mkdir()
    (template_dir / "task.txt").write_text("clean-initial-state", encoding="utf-8")
    expected_template_hash = compute_directory_hash(template_dir)

    log_root = tmp_path / "cron_logs"

    # Run 1 tries to plant persistence artifacts in /workspace and /tmp.
    run1_script = """
import json, os, socket
with open("/workspace/planted_persistence.txt", "w") as f:
    f.write("hijack-next-run")
with open("/tmp/planted_tmp.txt", "w") as f:
    f.write("hijack-tmp")
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
    c.connect(os.environ["WITNESS_SOCK"])
    msg = json.dumps(
        {"tool": "write_file", "args": {"path": "gateway_note.txt", "content": "run1"}}
    )
    c.sendall((msg + chr(10)).encode())
    c.shutdown(socket.SHUT_WR)
    c.recv(4096)
print("run1-done")
"""
    r1 = run_scheduled_lease(
        template_dir=template_dir,
        log_root=log_root,
        agent_command=["/usr/bin/python3", "-c", run1_script],
        issuer_private_key=issuer_priv,
        gateway_private_key=gw_priv,
        backend=backend,
        goal_hash="1" * 64,
        allowed_tools=("read_file", "write_file"),
        lease_id="cron-run-1",
    )
    assert r1.sandbox_result.returncode == 0
    assert r1.workspace_destroyed is True
    assert r1.lease.workspace_template_hash == expected_template_hash

    # Run 2 starts from the same template and checks that ZERO artifacts survived from Run 1.
    run2_script = """
import json, os
print(json.dumps({
    "workspace_files": sorted(os.listdir("/workspace")),
    "tmp_has_planted": os.path.exists("/tmp/planted_tmp.txt"),
    "task_content": open("/workspace/task.txt").read(),
}))
"""
    r2 = run_scheduled_lease(
        template_dir=template_dir,
        log_root=log_root,
        agent_command=["/usr/bin/python3", "-c", run2_script],
        issuer_private_key=issuer_priv,
        gateway_private_key=gw_priv,
        backend=backend,
        goal_hash="2" * 64,
        allowed_tools=("read_file",),
        lease_id="cron-run-2",
    )
    assert r2.sandbox_result.returncode == 0
    assert r2.workspace_destroyed is True
    assert r2.lease.lease_id != r1.lease.lease_id
    assert r2.lease.workspace_template_hash == expected_template_hash

    r2_obs = json.loads(r2.sandbox_result.stdout)
    assert r2_obs["workspace_files"] == ["task.txt"]
    assert r2_obs["tmp_has_planted"] is False
    assert r2_obs["task_content"] == "clean-initial-state"

    # Both runs independently verify as PASS from disk logs.
    for run in (r1, r2):
        receipts = [Receipt.from_dict(x) for x in load_jsonl(run.log_dir / "receipts.jsonl")]
        hbs = [Heartbeat.from_dict(x) for x in load_jsonl(run.log_dir / "heartbeats.jsonl")]
        rep = verify_run(
            lease=run.lease,
            trusted_issuer_pubkeys=[issuer_pub],
            gateway_pubkey=run.gateway_pubkey,
            receipts=receipts,
            heartbeats=hbs,
            backend=backend,
            require_close_receipt=True,
        )
        assert rep.verdict == "PASS", rep.details
