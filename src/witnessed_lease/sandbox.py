"""Real Linux Bubblewrap (bwrap) zero-network sandbox and stateless cron runner."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnessed_lease.backends import AnchorBackend, EpochAnchor
from witnessed_lease.gateway import GatewayConfig, WitnessGateway
from witnessed_lease.lease import TaskLease, pubkey_to_hex, sign_lease
from witnessed_lease.ledger import Receipt


def compute_directory_hash(directory: Path) -> str:
    """Compute a deterministic SHA-256 digest over all relative file paths and contents."""
    root = directory.resolve(strict=True)
    hasher = hashlib.sha256()
    entries: list[Path] = sorted(
        (p for p in root.rglob("*") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    for file_path in entries:
        rel = file_path.relative_to(root).as_posix().encode("utf-8")
        hasher.update(b"F:" + rel + b"\x00")
        hasher.update(hashlib.sha256(file_path.read_bytes()).digest())
    return hasher.hexdigest()


@dataclass(frozen=True)
class SandboxConfig:
    """Configuration for a zero-network Bubblewrap (bwrap) sandbox invocation."""

    workspace_dir: Path
    uds_dir: Path
    timeout_s: float = 30.0
    bwrap_bin: str = "bwrap"


@dataclass(frozen=True)
class SandboxResult:
    """Process result from running an untrusted command inside bwrap."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def build_bwrap_command(config: SandboxConfig, command: Sequence[str]) -> list[str]:
    """Construct the unprivileged zero-network bwrap argv.

    Mounts ONLY read-only system libraries/binaries, tmpfs /tmp, /proc, /dev,
    the ephemeral workspace at /workspace, and the Unix socket directory at
    /run/witness. Host logs, /home, /etc/cron*, and gateway keys are never mounted.
    """
    cmd: list[str] = [
        config.bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "WITNESS_SOCK",
        "/run/witness/gateway.sock",
        "--ro-bind",
        "/usr",
        "/usr",
    ]

    for top_dir in ("/bin", "/lib", "/lib64"):
        p = Path(top_dir)
        if p.is_symlink():
            target = os.readlink(top_dir)
            cmd.extend(["--symlink", target, top_dir])
        elif p.exists():
            cmd.extend(["--ro-bind", top_dir, top_dir])

    cmd.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
            str(config.workspace_dir.resolve(strict=True)),
            "/workspace",
            "--bind",
            str(config.uds_dir.resolve(strict=True)),
            "/run/witness",
            "--chdir",
            "/workspace",
            "--",
            *command,
        ]
    )
    return cmd


def run_in_sandbox(config: SandboxConfig, command: Sequence[str]) -> SandboxResult:
    """Execute command inside a real Linux Bubblewrap zero-network sandbox."""
    argv = build_bwrap_command(config, command)
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=config.timeout_s,
            check=False,
        )
        return SandboxResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        err = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        return SandboxResult(
            returncode=-1,
            stdout=out,
            stderr=err,
            timed_out=True,
        )


@dataclass(frozen=True)
class ScheduledRunResult:
    """Outcome of a single stateless cron-triggered Witnessed Lease run."""

    lease: TaskLease
    sandbox_result: SandboxResult
    close_receipt: Receipt
    final_anchor: EpochAnchor
    log_dir: Path
    gateway_pubkey: str
    workspace_destroyed: bool


def run_scheduled_lease(
    *,
    template_dir: Path,
    log_root: Path,
    agent_command: Sequence[str],
    issuer_private_key: Ed25519PrivateKey,
    gateway_private_key: Ed25519PrivateKey,
    backend: AnchorBackend,
    goal_hash: str,
    allowed_tools: Sequence[str],
    allowed_paths: Sequence[str] = ("",),
    allowed_hosts: Sequence[str] = (),
    max_calls: int = 32,
    ttl_s: float = 60.0,
    heartbeat_interval_s: float = 10.0,
    grace_period_s: float = 5.0,
    timeout_s: float = 30.0,
    lease_id: str | None = None,
) -> ScheduledRunResult:
    """Execute one stateless scheduled run with a fresh lease and ephemeral workspace.

    1. Hashes immutable template_dir -> workspace_template_hash.
    2. Copies template_dir to a fresh ephemeral workspace directory.
    3. Mints and registers a fresh short-lived Ed25519 TaskLease.
    4. Starts the out-of-band WitnessGateway on an isolated short-path UDS dir.
    5. Runs agent_command inside real bwrap with zero network and zero host mounts.
    6. Emits run_closed receipt, final heartbeat, and final anchored epoch.
    7. Destroys the ephemeral workspace so zero state or cron artifacts persist.
    """
    template_hash = compute_directory_hash(template_dir)
    now = time.time()
    run_lease_id = lease_id or f"cron-{uuid.uuid4().hex[:12]}"
    issuer_pub = pubkey_to_hex(issuer_private_key.public_key())

    unsigned = TaskLease(
        lease_id=run_lease_id,
        issuer_pubkey=issuer_pub,
        goal_hash=goal_hash,
        allowed_tools=tuple(allowed_tools),
        allowed_paths=tuple(allowed_paths),
        allowed_hosts=tuple(allowed_hosts),
        max_calls=max_calls,
        issued_at=now - 1.0,
        expires_at=now + ttl_s,
        heartbeat_interval_s=heartbeat_interval_s,
        grace_period_s=grace_period_s,
        workspace_template_hash=template_hash,
    )
    signed_lease = sign_lease(unsigned, issuer_private_key)
    backend.register_lease(signed_lease, now=now)

    run_log_dir = log_root / run_lease_id
    run_log_dir.mkdir(parents=True, exist_ok=True)

    # Keep UDS directory under /tmp with short name to stay well below AF_UNIX 108-byte limit.
    ephemeral_root = Path(tempfile.mkdtemp(prefix="wl-run-"))
    ephemeral_workspace = ephemeral_root / "workspace"
    uds_dir = Path(tempfile.mkdtemp(prefix="wl-sock-"))
    socket_path = uds_dir / "gateway.sock"

    try:
        shutil.copytree(template_dir, ephemeral_workspace)
        gw_config = GatewayConfig(
            socket_path=socket_path,
            workspace_dir=ephemeral_workspace,
            log_dir=run_log_dir,
            lease=signed_lease,
            trusted_issuer_pubkeys=(issuer_pub,),
            gateway_private_key=gateway_private_key,
        )
        gateway = WitnessGateway(gw_config, backend)
        with gateway:
            gateway.emit_heartbeat()
            sb_config = SandboxConfig(
                workspace_dir=ephemeral_workspace,
                uds_dir=uds_dir,
                timeout_s=timeout_s,
            )
            sb_result = run_in_sandbox(sb_config, agent_command)
            close_receipt, final_anchor = gateway.close_run(
                summary={"returncode": sb_result.returncode, "timed_out": sb_result.timed_out}
            )
            gw_pub = gateway.gateway_pubkey
    finally:
        shutil.rmtree(ephemeral_root, ignore_errors=True)
        shutil.rmtree(uds_dir, ignore_errors=True)

    return ScheduledRunResult(
        lease=signed_lease,
        sandbox_result=sb_result,
        close_receipt=close_receipt,
        final_anchor=final_anchor,
        log_dir=run_log_dir,
        gateway_pubkey=gw_pub,
        workspace_destroyed=not ephemeral_workspace.exists(),
    )
