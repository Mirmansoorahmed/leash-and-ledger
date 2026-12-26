"""Signed Task Leases with Ed25519 signatures and narrowing-only delegation."""

from __future__ import annotations

import hashlib
import json
import posixpath
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class LeaseVerificationError(ValueError):
    """Raised when a TaskLease fails signature, validity, or narrowing checks."""


def canonical_json(obj: Any) -> bytes:
    """Serialize obj deterministically as UTF-8 JSON with sorted keys and no whitespace."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 keypair, returning (private_key, raw_public_key_hex)."""
    priv = Ed25519PrivateKey.generate()
    return priv, pubkey_to_hex(priv.public_key())


def pubkey_to_hex(pubkey: Ed25519PublicKey) -> str:
    """Encode an Ed25519 public key as 64-character lowercase hex."""
    return pubkey.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def pubkey_from_hex(pubkey_hex: str) -> Ed25519PublicKey:
    """Decode a raw 32-byte Ed25519 public key from hex."""
    try:
        raw = bytes.fromhex(pubkey_hex)
    except ValueError as exc:
        raise LeaseVerificationError(f"invalid public key hex: {exc}") from exc
    if len(raw) != 32:
        raise LeaseVerificationError(f"expected 32-byte Ed25519 public key, got {len(raw)} bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> str:
    """Sign raw bytes with Ed25519 and return hex-encoded 64-byte signature."""
    return private_key.sign(data).hex()


def verify_signature(pubkey_hex: str, data: bytes, signature_hex: str) -> bool:
    """Verify a hex-encoded Ed25519 signature over data."""
    try:
        pub = pubkey_from_hex(pubkey_hex)
        sig = bytes.fromhex(signature_hex)
        if len(sig) != 64:
            return False
        pub.verify(sig, data)
        return True
    except (InvalidSignature, ValueError, LeaseVerificationError):
        return False


def normalize_allowed_path(path: str) -> str:
    """Normalize a workspace-relative path prefix.

    Empty string or '.' represents the entire workspace root.
    Rejects absolute paths and parent-directory traversal ('..').
    """
    stripped = path.strip()
    if stripped in ("", ".", "./"):
        return ""
    if stripped.startswith("/"):
        raise LeaseVerificationError(f"allowed_path must be workspace-relative, got {path!r}")
    norm = posixpath.normpath(stripped)
    if norm == ".":
        return ""
    if norm == ".." or norm.startswith("../"):
        raise LeaseVerificationError(f"allowed_path cannot escape workspace: {path!r}")
    return norm


def _is_path_within(child_path: str, parent_path: str) -> bool:
    """Return True if normalized child_path is equal to or nested inside parent_path."""
    c = normalize_allowed_path(child_path)
    p = normalize_allowed_path(parent_path)
    if p == "":
        return True
    if c == "":
        return False
    return c == p or c.startswith(p + "/")


@dataclass(frozen=True)
class TaskLease:
    """Cryptographically signed, time-bounded capability lease for a single agent run."""

    lease_id: str
    issuer_pubkey: str
    goal_hash: str
    allowed_tools: tuple[str, ...]
    allowed_paths: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    max_calls: int
    issued_at: float
    expires_at: float
    heartbeat_interval_s: float
    grace_period_s: float
    workspace_template_hash: str
    parent_lease_id: str | None = None
    signature: str = ""

    def unsigned_dict(self) -> dict[str, Any]:
        """Return the canonical dictionary of all fields covered by the signature."""
        return {
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_paths": list(self.allowed_paths),
            "allowed_tools": list(self.allowed_tools),
            "expires_at": self.expires_at,
            "goal_hash": self.goal_hash,
            "grace_period_s": self.grace_period_s,
            "heartbeat_interval_s": self.heartbeat_interval_s,
            "issued_at": self.issued_at,
            "issuer_pubkey": self.issuer_pubkey,
            "lease_id": self.lease_id,
            "max_calls": self.max_calls,
            "parent_lease_id": self.parent_lease_id,
            "workspace_template_hash": self.workspace_template_hash,
        }

    def canonical_payload(self) -> bytes:
        """Return deterministic canonical JSON bytes to sign/verify."""
        return canonical_json(self.unsigned_dict())

    def lease_hash(self) -> str:
        """Return SHA-256 hex digest of the canonical unsigned lease payload."""
        return hashlib.sha256(self.canonical_payload()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full signed lease to a JSON-compatible dict."""
        data = self.unsigned_dict()
        data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TaskLease:
        """Deserialize a TaskLease from a JSON-compatible mapping."""
        return cls(
            lease_id=str(data["lease_id"]),
            issuer_pubkey=str(data["issuer_pubkey"]),
            goal_hash=str(data["goal_hash"]),
            allowed_tools=tuple(str(t) for t in data["allowed_tools"]),
            allowed_paths=tuple(str(p) for p in data["allowed_paths"]),
            allowed_hosts=tuple(str(h) for h in data["allowed_hosts"]),
            max_calls=int(data["max_calls"]),
            issued_at=float(data["issued_at"]),
            expires_at=float(data["expires_at"]),
            heartbeat_interval_s=float(data["heartbeat_interval_s"]),
            grace_period_s=float(data["grace_period_s"]),
            workspace_template_hash=str(data["workspace_template_hash"]),
            parent_lease_id=(
                None if data.get("parent_lease_id") is None else str(data["parent_lease_id"])
            ),
            signature=str(data.get("signature", "")),
        )


def sign_lease(lease: TaskLease, private_key: Ed25519PrivateKey) -> TaskLease:
    """Sign a TaskLease using the issuer's Ed25519 private key."""
    expected_pub = pubkey_to_hex(private_key.public_key())
    if lease.issuer_pubkey != expected_pub:
        raise LeaseVerificationError(
            "private key public bytes do not match lease.issuer_pubkey"
        )
    sig = sign_bytes(private_key, lease.canonical_payload())
    return replace(lease, signature=sig)


def verify_lease(
    lease: TaskLease,
    trusted_pubkeys: Iterable[str],
    now: float | None = None,
) -> None:
    """Verify structural invariants, issuer trust, Ed25519 signature, and TTL window."""
    if not lease.lease_id:
        raise LeaseVerificationError("lease_id must be non-empty")
    if lease.max_calls < 0:
        raise LeaseVerificationError("max_calls must be non-negative")
    if lease.expires_at <= lease.issued_at:
        raise LeaseVerificationError("expires_at must be strictly greater than issued_at")
    if lease.heartbeat_interval_s <= 0:
        raise LeaseVerificationError("heartbeat_interval_s must be positive")
    if lease.grace_period_s < 0:
        raise LeaseVerificationError("grace_period_s must be non-negative")

    for p in lease.allowed_paths:
        normalize_allowed_path(p)

    trusted = set(trusted_pubkeys)
    if lease.issuer_pubkey not in trusted:
        raise LeaseVerificationError("lease issuer_pubkey is not in trusted_pubkeys")

    if not lease.signature:
        raise LeaseVerificationError("lease is unsigned")

    if not verify_signature(lease.issuer_pubkey, lease.canonical_payload(), lease.signature):
        raise LeaseVerificationError("invalid Ed25519 lease signature")

    current_time = time.time() if now is None else now
    if current_time < lease.issued_at:
        raise LeaseVerificationError(
            f"lease not yet valid: now={current_time} < issued_at={lease.issued_at}"
        )
    if current_time > lease.expires_at:
        raise LeaseVerificationError(
            f"lease expired: now={current_time} > expires_at={lease.expires_at}"
        )


def validate_narrowing(parent: TaskLease, child: TaskLease) -> None:
    """Enforce strict monotonicity: child lease may only narrow parent capabilities."""
    if child.parent_lease_id != parent.lease_id:
        raise LeaseVerificationError(
            f"child.parent_lease_id ({child.parent_lease_id!r}) != "
            f"parent.lease_id ({parent.lease_id!r})"
        )

    parent_tools = set(parent.allowed_tools)
    child_tools = set(child.allowed_tools)
    if not child_tools.issubset(parent_tools):
        extra = sorted(child_tools - parent_tools)
        raise LeaseVerificationError(f"child lease widens allowed_tools: {extra}")

    parent_hosts = set(parent.allowed_hosts)
    child_hosts = set(child.allowed_hosts)
    if not child_hosts.issubset(parent_hosts):
        extra = sorted(child_hosts - parent_hosts)
        raise LeaseVerificationError(f"child lease widens allowed_hosts: {extra}")

    for c_path in child.allowed_paths:
        if not any(_is_path_within(c_path, p_path) for p_path in parent.allowed_paths):
            raise LeaseVerificationError(
                f"child allowed_path {c_path!r} is not covered by parent allowed_paths"
            )

    if child.max_calls > parent.max_calls:
        raise LeaseVerificationError(
            f"child max_calls ({child.max_calls}) exceeds parent max_calls ({parent.max_calls})"
        )

    if child.issued_at < parent.issued_at:
        raise LeaseVerificationError(
            f"child issued_at ({child.issued_at}) precedes parent issued_at ({parent.issued_at})"
        )

    if child.expires_at > parent.expires_at:
        raise LeaseVerificationError(
            f"child expires_at ({child.expires_at}) exceeds parent expires_at ({parent.expires_at})"
        )

    if child.workspace_template_hash != parent.workspace_template_hash:
        raise LeaseVerificationError("child workspace_template_hash differs from parent")
