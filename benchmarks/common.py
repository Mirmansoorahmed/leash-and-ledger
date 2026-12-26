"""Shared helpers for live Witnessed Lease benchmarks."""

from __future__ import annotations

import csv
import json
import math
import shutil
import socket
import statistics
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from web3 import Web3

from witnessed_lease.evm_backend import EvmLeaseRegistryBackend, deploy_registry
from witnessed_lease.lease import TaskLease, sign_lease

# Standard Anvil deterministic local-dev test accounts (never used on public networks).
ANVIL_OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_OUTSIDER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"


def find_anvil() -> str:
    """Locate the Foundry anvil binary."""
    found = shutil.which("anvil")
    if found:
        return found
    candidate = Path.home() / ".foundry" / "bin" / "anvil"
    if candidate.exists():
        return str(candidate)
    raise FileNotFoundError("anvil binary not found in PATH or ~/.foundry/bin/anvil")


def free_port() -> int:
    """Allocate an available localhost TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class AnvilNode:
    """Context manager running a live local Foundry Anvil EVM node."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen[bytes] | None = None
        self.rpc_url: str = ""
        self.w3: Web3 | None = None

    def __enter__(self) -> AnvilNode:
        anvil_bin = find_anvil()
        port = free_port()
        self.rpc_url = f"http://127.0.0.1:{port}"
        self._proc = subprocess.Popen(
            [anvil_bin, "--host", "127.0.0.1", "--port", str(port), "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        w3 = Web3(Web3.HTTPProvider(self.rpc_url))
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if w3.is_connected():
                self.w3 = w3
                return self
            time.sleep(0.05)
        self.__exit__(None, None, None)
        raise RuntimeError("Anvil failed to start within 15s")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None

    def deploy_backend(self, private_key: str = ANVIL_OWNER_KEY) -> EvmLeaseRegistryBackend:
        """Deploy a fresh LeaseRegistry contract and return its backend."""
        address, _ = deploy_registry(self.rpc_url, private_key)
        return EvmLeaseRegistryBackend(
            rpc_url=self.rpc_url,
            contract_address=address,
            private_key=private_key,
        )

    def advance_time(self, seconds: int) -> int:
        """Advance Anvil block timestamp and mine a block."""
        assert self.w3 is not None
        self.w3.provider.make_request("evm_increaseTime", [seconds])  # type: ignore[arg-type]
        self.w3.provider.make_request("evm_mine", [])  # type: ignore[arg-type]
        block = self.w3.eth.get_block("latest")
        return int(block["timestamp"])


def make_signed_lease(
    *,
    lease_id: str,
    issuer_priv: Ed25519PrivateKey,
    issuer_pub: str,
    now: float,
    workspace_hash: str,
    allowed_tools: tuple[str, ...] = ("read_file", "write_file", "list_dir", "compute_hash"),
    allowed_paths: tuple[str, ...] = ("",),
    allowed_hosts: tuple[str, ...] = (),
    max_calls: int = 50,
    heartbeat_interval_s: float = 30.0,
    grace_period_s: float = 10.0,
    expires_in_s: float = 3600.0,
    goal_hash: str = "a" * 64,
) -> TaskLease:
    """Create and Ed25519-sign a TaskLease."""
    return sign_lease(
        TaskLease(
            lease_id=lease_id,
            issuer_pubkey=issuer_pub,
            goal_hash=goal_hash,
            allowed_tools=allowed_tools,
            allowed_paths=allowed_paths,
            allowed_hosts=allowed_hosts,
            max_calls=max_calls,
            issued_at=now - 5.0,
            expires_at=now + expires_in_s,
            heartbeat_interval_s=heartbeat_interval_s,
            grace_period_s=grace_period_s,
            workspace_template_hash=workspace_hash,
        ),
        issuer_priv,
    )


def percentile(values: Sequence[float], p: float) -> float:
    """Compute linear-interpolated percentile p in [0, 100]."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return ordered[int(k)]
    return ordered[f] * (c - k) + ordered[c] * (k - f)


@dataclass(frozen=True)
class LatencyStats:
    """Summary statistics for a latency distribution in milliseconds."""

    n: int
    mean_ms: float
    std_ms: float
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float

    def to_dict(self) -> dict[str, float | int]:
        return {
            "n": self.n,
            "mean_ms": round(self.mean_ms, 4),
            "std_ms": round(self.std_ms, 4),
            "min_ms": round(self.min_ms, 4),
            "p50_ms": round(self.p50_ms, 4),
            "p95_ms": round(self.p95_ms, 4),
            "p99_ms": round(self.p99_ms, 4),
            "max_ms": round(self.max_ms, 4),
        }


def summarize_ms(samples_ms: Sequence[float]) -> LatencyStats:
    """Compute mean/std/min/p50/p95/p99/max from millisecond samples."""
    return LatencyStats(
        n=len(samples_ms),
        mean_ms=statistics.fmean(samples_ms),
        std_ms=statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0,
        min_ms=min(samples_ms),
        p50_ms=percentile(samples_ms, 50.0),
        p95_ms=percentile(samples_ms, 95.0),
        p99_ms=percentile(samples_ms, 99.0),
        max_ms=max(samples_ms),
    )


def write_csv(path: Path, fieldnames: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> None:
    """Write rows to a UTF-8 CSV file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def write_json(path: Path, payload: Any) -> None:
    """Write formatted JSON to path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


SANDBOX_UDS_HELPER = """
import json, socket

def call_gw(tool, args):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect("/run/witness/gateway.sock")
        s.sendall((json.dumps({"tool": tool, "args": args}) + chr(10)).encode())
        s.shutdown(socket.SHUT_WR)
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf.decode())
"""
