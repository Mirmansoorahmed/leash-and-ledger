"""Out-of-band Witness Gateway over Unix Domain Socket with fail-closed enforcement."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnessed_lease.backends import AnchorBackend, EpochAnchor
from witnessed_lease.crypto import EncryptedPayload, KeyStore, encrypt_payload
from witnessed_lease.lease import (
    LeaseVerificationError,
    TaskLease,
    normalize_allowed_path,
    pubkey_to_hex,
    verify_lease,
)
from witnessed_lease.ledger import (
    GENESIS_HASH,
    Decision,
    Heartbeat,
    MerkleTree,
    Receipt,
    create_signed_heartbeat,
    create_signed_receipt,
)

MAX_MESSAGE_BYTES = 1024 * 1024  # 1 MiB
BUILTIN_TOOLS = frozenset({"read_file", "write_file", "list_dir", "compute_hash"})


@dataclass(frozen=True)
class GatewayConfig:
    """Configuration for an out-of-band WitnessGateway instance."""

    socket_path: Path
    workspace_dir: Path
    log_dir: Path
    lease: TaskLease
    trusted_issuer_pubkeys: tuple[str, ...]
    gateway_private_key: Ed25519PrivateKey
    max_file_bytes: int = 256 * 1024


class WitnessGateway:
    """Out-of-band Witness Gateway mediating every tool call from a sandboxed agent."""

    def __init__(
        self,
        config: GatewayConfig,
        backend: AnchorBackend,
        key_store: KeyStore | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.backend = backend
        self.clock = clock
        self.gateway_pubkey = pubkey_to_hex(config.gateway_private_key.public_key())

        self.config.log_dir.mkdir(parents=True, exist_ok=True)
        self.receipts_path = self.config.log_dir / "receipts.jsonl"
        self.payloads_path = self.config.log_dir / "payloads.jsonl"
        self.heartbeats_path = self.config.log_dir / "heartbeats.jsonl"
        self.lease_path = self.config.log_dir / "lease.json"

        self.key_store = key_store if key_store is not None else KeyStore(
            self.config.log_dir / "keystore.json"
        )

        self._lock = threading.Lock()
        self._receipts: list[Receipt] = []
        self._payloads: list[EncryptedPayload] = []
        self._heartbeats: list[Heartbeat] = []
        self._tree = MerkleTree()
        self._last_receipt_hash = GENESIS_HASH
        self._last_anchored_count = 0
        self._last_anchored_root = GENESIS_HASH
        self._epoch_index = 0
        self._tool_calls = 0
        self._closed = False

        self._sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._server_thread: threading.Thread | None = None

        self.lease_path.write_text(
            json.dumps(self.config.lease.to_dict(), sort_keys=True, indent=2),
            encoding="utf-8",
        )

    @property
    def receipts(self) -> list[Receipt]:
        with self._lock:
            return list(self._receipts)

    @property
    def encrypted_payloads(self) -> list[EncryptedPayload]:
        with self._lock:
            return list(self._payloads)

    @property
    def heartbeats(self) -> list[Heartbeat]:
        with self._lock:
            return list(self._heartbeats)

    def start(self) -> None:
        """Bind the Unix domain socket and start accepting requests in a background thread."""
        sock_path = self.config.socket_path
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists():
            sock_path.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o666)
        srv.listen(16)
        srv.settimeout(0.1)
        self._sock = srv
        self._stop_event.clear()

        self._server_thread = threading.Thread(
            target=self._serve_loop,
            name=f"witness-gateway-{self.config.lease.lease_id}",
            daemon=True,
        )
        self._server_thread.start()

    def stop(self) -> None:
        """Stop the Unix domain socket server and remove the socket file."""
        self._stop_event.set()
        if self._server_thread is not None:
            self._server_thread.join(timeout=3.0)
            self._server_thread = None
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
        if self.config.socket_path.exists():
            self.config.socket_path.unlink()

    def __enter__(self) -> WitnessGateway:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                self._handle_connection(conn)

    def _handle_connection(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        buf = bytearray()
        while len(buf) < MAX_MESSAGE_BYTES:
            chunk = conn.recv(4096)
            if not chunk:
                break
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[:nl])
                break
            buf.extend(chunk)

        try:
            req = json.loads(buf.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("request must be a JSON object")
            resp = self.handle_request(req)
        except Exception as exc:
            resp = {"ok": False, "decision": "DENY", "reason": f"malformed_request:{exc}"}

        wire = (json.dumps(resp, sort_keys=True) + "\n").encode("utf-8")
        conn.sendall(wire)

    def _resolve_workspace_path(self, rel_path: str) -> tuple[Path, str]:
        """Resolve rel_path strictly inside workspace_dir, blocking traversal and symlinks."""
        if "\x00" in rel_path:
            raise ValueError("null_byte_in_path")
        if os.path.isabs(rel_path):
            raise ValueError("absolute_path_denied")

        workspace_root = self.config.workspace_dir.resolve(strict=True)
        raw_parts = Path(rel_path).parts
        if any(part == ".." for part in raw_parts):
            raise ValueError("path_traversal_denied")

        # Walk every component to detect symlinks inside workspace pointing outside.
        cur = workspace_root
        for part in raw_parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if cur.is_symlink():
                target = cur.resolve(strict=False)
                if not target.is_relative_to(workspace_root):
                    raise ValueError("symlink_escape_denied")

        resolved = (workspace_root / rel_path).resolve(strict=False)
        if not resolved.is_relative_to(workspace_root):
            raise ValueError("path_outside_workspace")

        rel_norm = resolved.relative_to(workspace_root).as_posix()
        if rel_norm == ".":
            rel_norm = ""

        if not self._is_path_allowed_by_lease(rel_norm):
            raise ValueError("path_not_in_allowed_paths")

        return resolved, rel_norm

    def _is_path_allowed_by_lease(self, rel_norm: str) -> bool:
        for allowed in self.config.lease.allowed_paths:
            prefix = normalize_allowed_path(allowed)
            if prefix == "":
                return True
            if rel_norm == prefix or rel_norm.startswith(prefix + "/"):
                return True
        return False

    def _record_event_locked(
        self,
        *,
        tool_name: str,
        decision: Decision,
        reason: str,
        payload_data: Mapping[str, Any],
        now: float,
    ) -> Receipt:
        seq = len(self._receipts)
        event_id = f"{self.config.lease.lease_id}:{seq}"
        aad = f"{self.config.lease.lease_id}:{seq}:{tool_name}:{decision}".encode()

        encrypted = encrypt_payload(event_id, payload_data, aad, self.key_store)
        receipt = create_signed_receipt(
            seq=seq,
            lease_id=self.config.lease.lease_id,
            timestamp=now,
            tool_name=tool_name,
            decision=decision,
            reason=reason,
            payload_commitment=encrypted.payload_commitment,
            prev_receipt_hash=self._last_receipt_hash,
            gateway_private_key=self.config.gateway_private_key,
        )

        # Persist fail-closed before updating in-memory state or returning result.
        with self.payloads_path.open("a", encoding="utf-8") as pf:
            pf.write(json.dumps(encrypted.to_dict(), sort_keys=True) + "\n")
            pf.flush()
        with self.receipts_path.open("a", encoding="utf-8") as rf:
            rf.write(json.dumps(receipt.to_dict(), sort_keys=True) + "\n")
            rf.flush()

        self._payloads.append(encrypted)
        self._receipts.append(receipt)
        self._tree.append(receipt.leaf_bytes())
        self._last_receipt_hash = receipt.receipt_hash
        return receipt

    def _execute_builtin_tool(self, tool_name: str, args: Mapping[str, Any]) -> dict[str, Any]:
        rel_path = str(args.get("path", ""))
        resolved, rel_norm = self._resolve_workspace_path(rel_path)

        if tool_name == "read_file":
            if not resolved.is_file():
                raise FileNotFoundError(f"not a file: {rel_norm!r}")
            raw = resolved.read_bytes()
            if len(raw) > self.config.max_file_bytes:
                raise ValueError("file_exceeds_max_file_bytes")
            return {"path": rel_norm, "content": raw.decode("utf-8", errors="replace")}

        if tool_name == "write_file":
            content = str(args.get("content", ""))
            encoded = content.encode("utf-8")
            if len(encoded) > self.config.max_file_bytes:
                raise ValueError("content_exceeds_max_file_bytes")
            resolved.parent.mkdir(parents=True, exist_ok=True)
            resolved.write_bytes(encoded)
            return {"path": rel_norm, "bytes_written": len(encoded)}

        if tool_name == "list_dir":
            if not resolved.is_dir():
                raise NotADirectoryError(f"not a directory: {rel_norm!r}")
            entries = sorted(p.name for p in resolved.iterdir())
            return {"path": rel_norm, "entries": entries}

        if tool_name == "compute_hash":
            if not resolved.is_file():
                raise FileNotFoundError(f"not a file: {rel_norm!r}")
            digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
            return {"path": rel_norm, "sha256": digest}

        raise ValueError(f"unsupported_tool:{tool_name}")

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Evaluate policy fail-closed, log signed receipt, and execute allowed tool."""
        tool_name = str(request.get("tool", ""))
        raw_args = request.get("args", {})
        args: Mapping[str, Any] = raw_args if isinstance(raw_args, Mapping) else {}

        with self._lock:
            now = self.clock()
            deny_reason: str | None = None

            if self._closed:
                deny_reason = "run_already_closed"
            else:
                try:
                    verify_lease(
                        self.config.lease,
                        self.config.trusted_issuer_pubkeys,
                        now=now,
                    )
                except LeaseVerificationError as exc:
                    deny_reason = f"lease_invalid:{exc}"

            if deny_reason is None and not self.backend.is_active(
                self.config.lease.lease_id, now=now
            ):
                deny_reason = "lease_inactive_or_revoked"

            if deny_reason is None and self._tool_calls >= self.config.lease.max_calls:
                deny_reason = "call_budget_exceeded"

            if deny_reason is None and tool_name not in self.config.lease.allowed_tools:
                deny_reason = f"tool_not_allowed:{tool_name}"

            if deny_reason is None and tool_name not in BUILTIN_TOOLS:
                deny_reason = f"unknown_tool:{tool_name}"

            if deny_reason is None:
                # Validate path strictly BEFORE executing tool or incrementing budget.
                rel_path = str(args.get("path", ""))
                try:
                    self._resolve_workspace_path(rel_path)
                except ValueError as exc:
                    deny_reason = str(exc)

            self._tool_calls += 1

            if deny_reason is not None:
                receipt = self._record_event_locked(
                    tool_name=tool_name or "<empty>",
                    decision="DENY",
                    reason=deny_reason,
                    payload_data={"args": dict(args), "error": deny_reason, "tool": tool_name},
                    now=now,
                )
                return {
                    "ok": False,
                    "decision": "DENY",
                    "reason": deny_reason,
                    "receipt_seq": receipt.seq,
                    "receipt_hash": receipt.receipt_hash,
                }

            try:
                result = self._execute_builtin_tool(tool_name, args)
            except Exception as exc:
                err_reason = f"tool_execution_error:{type(exc).__name__}:{exc}"
                receipt = self._record_event_locked(
                    tool_name=tool_name,
                    decision="DENY",
                    reason=err_reason,
                    payload_data={"args": dict(args), "error": err_reason, "tool": tool_name},
                    now=now,
                )
                return {
                    "ok": False,
                    "decision": "DENY",
                    "reason": err_reason,
                    "receipt_seq": receipt.seq,
                    "receipt_hash": receipt.receipt_hash,
                }

            receipt = self._record_event_locked(
                tool_name=tool_name,
                decision="ALLOW",
                reason="ok",
                payload_data={"args": dict(args), "result": result, "tool": tool_name},
                now=now,
            )
            return {
                "ok": True,
                "decision": "ALLOW",
                "reason": "ok",
                "result": result,
                "receipt_seq": receipt.seq,
                "receipt_hash": receipt.receipt_hash,
            }

    def emit_heartbeat(self, now: float | None = None) -> Heartbeat:
        """Emit, persist, and register a signed liveness heartbeat."""
        with self._lock:
            ts = self.clock() if now is None else now
            seq = len(self._heartbeats)
            last_seq = self._receipts[-1].seq if self._receipts else -1
            hb = create_signed_heartbeat(
                seq=seq,
                lease_id=self.config.lease.lease_id,
                timestamp=ts,
                last_receipt_seq=last_seq,
                last_receipt_hash=self._last_receipt_hash,
                gateway_private_key=self.config.gateway_private_key,
            )
            with self.heartbeats_path.open("a", encoding="utf-8") as hf:
                hf.write(json.dumps(hb.to_dict(), sort_keys=True) + "\n")
                hf.flush()
            self._heartbeats.append(hb)
            self.backend.record_heartbeat(self.config.lease.lease_id, hb.seq, ts)
            return hb

    def anchor_epoch(self, now: float | None = None) -> EpochAnchor:
        """Anchor the current Merkle tree root and consistency proof to the backend."""
        with self._lock:
            ts = self.clock() if now is None else now
            count = self._tree.size()
            root = self._tree.root()
            consistency = (
                self._tree.consistency_proof(self._last_anchored_count, count)
                if self._epoch_index > 0
                else None
            )
            hb_seq = self._heartbeats[-1].seq if self._heartbeats else -1
            anchor = self.backend.anchor_epoch(
                lease_id=self.config.lease.lease_id,
                epoch_index=self._epoch_index,
                merkle_root=root,
                prev_root=self._last_anchored_root,
                receipt_count=count,
                heartbeat_seq=hb_seq,
                timestamp=ts,
                consistency_proof=consistency,
            )
            self._last_anchored_count = count
            self._last_anchored_root = root
            self._epoch_index += 1
            return anchor

    def emit_close_receipt(self, summary: Mapping[str, Any] | None = None) -> Receipt:
        """Emit mandatory run_closed receipt and final heartbeat without direct anchoring.

        Used when an out-of-band WatchdogDaemon performs epoch anchoring and lease closure.
        """
        with self._lock:
            now = self.clock()
            receipt = self._record_event_locked(
                tool_name="run_closed",
                decision="ALLOW",
                reason="run_closed",
                payload_data={"summary": dict(summary) if summary else {}, "event": "run_closed"},
                now=now,
            )
            self._closed = True
        self.emit_heartbeat(now=now)
        return receipt

    def close_run(self, summary: Mapping[str, Any] | None = None) -> tuple[Receipt, EpochAnchor]:
        """Emit mandatory run_closed receipt, final heartbeat, and final anchored epoch."""
        with self._lock:
            now = self.clock()
            receipt = self._record_event_locked(
                tool_name="run_closed",
                decision="ALLOW",
                reason="run_closed",
                payload_data={"summary": dict(summary) if summary else {}, "event": "run_closed"},
                now=now,
            )
            self._closed = True
        self.emit_heartbeat(now=now)
        anchor = self.anchor_epoch(now=now)
        return receipt, anchor


class WitnessClient:
    """Minimal Unix-socket client used by sandboxed agents to invoke WitnessGateway."""

    def __init__(self, socket_path: Path | str, timeout_s: float = 5.0) -> None:
        self.socket_path = str(socket_path)
        self.timeout_s = timeout_s

    def call_tool(self, tool: str, args: Mapping[str, Any] | None = None) -> dict[str, Any]:
        payload = {"tool": tool, "args": dict(args) if args else {}}
        wire = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout_s)
            sock.connect(self.socket_path)
            sock.sendall(wire)
            sock.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        resp: dict[str, Any] = json.loads(b"".join(chunks).decode("utf-8"))
        return resp
