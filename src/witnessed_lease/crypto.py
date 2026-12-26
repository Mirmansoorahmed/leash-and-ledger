"""Per-event AES-256-GCM encryption, salted HMAC commitments, and crypto-erasure."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from witnessed_lease.lease import canonical_json


class KeyErasedError(KeyError):
    """Raised when attempting to decrypt an event whose key has been cryptographically erased."""


class CommitmentMismatchError(ValueError):
    """Raised when decrypted payload bytes do not match the receipt's HMAC commitment."""


@dataclass(frozen=True)
class EncryptedPayload:
    """Ciphertext and keyed commitment for a single tool invocation payload."""

    event_id: str
    nonce_hex: str
    ciphertext_hex: str
    aad_hex: str
    commitment_salt_hex: str
    payload_commitment: str

    def to_dict(self) -> dict[str, str]:
        return {
            "aad_hex": self.aad_hex,
            "ciphertext_hex": self.ciphertext_hex,
            "commitment_salt_hex": self.commitment_salt_hex,
            "event_id": self.event_id,
            "nonce_hex": self.nonce_hex,
            "payload_commitment": self.payload_commitment,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EncryptedPayload:
        return cls(
            event_id=str(data["event_id"]),
            nonce_hex=str(data["nonce_hex"]),
            ciphertext_hex=str(data["ciphertext_hex"]),
            aad_hex=str(data["aad_hex"]),
            commitment_salt_hex=str(data["commitment_salt_hex"]),
            payload_commitment=str(data["payload_commitment"]),
        )


class KeyStore:
    """Stores per-event 256-bit keys separately from receipts/ciphertexts to enable erasure."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._keys: dict[str, bytearray] = {}
        self._erased: set[str] = set()
        if self._path is not None and self._path.exists():
            self._load()

    def _load(self) -> None:
        assert self._path is not None
        raw = json.loads(self._path.read_text(encoding="utf-8"))
        for event_id, key_hex in raw.get("keys", {}).items():
            self._keys[str(event_id)] = bytearray(bytes.fromhex(str(key_hex)))
        self._erased = {str(eid) for eid in raw.get("erased", [])}

    def _persist(self) -> None:
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "keys": {eid: bytes(k).hex() for eid, k in sorted(self._keys.items())},
            "erased": sorted(self._erased),
        }
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self._path)

    def create_event_key(self, event_id: str) -> bytes:
        """Generate and store a fresh 256-bit random key for event_id."""
        if event_id in self._keys:
            raise ValueError(f"key already exists for event_id={event_id!r}")
        if event_id in self._erased:
            raise KeyErasedError(f"event_id={event_id!r} was previously erased")
        key = os.urandom(32)
        self._keys[event_id] = bytearray(key)
        self._persist()
        return key

    def get_event_key(self, event_id: str) -> bytes:
        """Retrieve the 256-bit key for event_id, or raise KeyErasedError if erased/absent."""
        if event_id in self._erased:
            raise KeyErasedError(f"key for event_id={event_id!r} has been erased")
        buf = self._keys.get(event_id)
        if buf is None:
            raise KeyErasedError(f"no key found for event_id={event_id!r}")
        return bytes(buf)

    def has_key(self, event_id: str) -> bool:
        return event_id in self._keys

    def is_erased(self, event_id: str) -> bool:
        return event_id in self._erased

    def erased_event_ids(self) -> frozenset[str]:
        return frozenset(self._erased)

    def erase_event_key(self, event_id: str) -> bool:
        """Zeroize and delete the per-event key so ciphertext becomes unreadable (IND-CPA)."""
        buf = self._keys.pop(event_id, None)
        if buf is None:
            return False
        for i in range(len(buf)):
            buf[i] = 0
        self._erased.add(event_id)
        self._persist()
        return True


def _derive_subkey(master_key: bytes, label: bytes) -> bytes:
    """Domain-separated subkey derivation via HMAC-SHA256."""
    return hmac.new(master_key, label, hashlib.sha256).digest()


def compute_payload_commitment(key: bytes, salt: bytes, plaintext_bytes: bytes) -> str:
    """Compute keyed/salted HMAC-SHA256 commitment preventing preimage brute-force."""
    mac_key = _derive_subkey(key, b"witnessed-lease:commitment:v1")
    return hmac.new(mac_key, salt + plaintext_bytes, hashlib.sha256).hexdigest()


def encrypt_payload(
    event_id: str,
    payload: Mapping[str, Any],
    aad: bytes,
    key_store: KeyStore,
) -> EncryptedPayload:
    """Encrypt a tool request/response payload with a fresh per-event AES-256-GCM key."""
    plaintext = canonical_json(payload)
    master_key = key_store.create_event_key(event_id)
    enc_key = _derive_subkey(master_key, b"witnessed-lease:aead:v1")
    nonce = os.urandom(12)
    salt = os.urandom(32)

    ciphertext = AESGCM(enc_key).encrypt(nonce, plaintext, aad)
    commitment = compute_payload_commitment(master_key, salt, plaintext)

    return EncryptedPayload(
        event_id=event_id,
        nonce_hex=nonce.hex(),
        ciphertext_hex=ciphertext.hex(),
        aad_hex=aad.hex(),
        commitment_salt_hex=salt.hex(),
        payload_commitment=commitment,
    )


def decrypt_payload(
    encrypted: EncryptedPayload,
    key_store: KeyStore,
) -> dict[str, Any]:
    """Decrypt an EncryptedPayload and verify its keyed HMAC commitment."""
    master_key = key_store.get_event_key(encrypted.event_id)
    enc_key = _derive_subkey(master_key, b"witnessed-lease:aead:v1")
    nonce = bytes.fromhex(encrypted.nonce_hex)
    ciphertext = bytes.fromhex(encrypted.ciphertext_hex)
    aad = bytes.fromhex(encrypted.aad_hex)
    salt = bytes.fromhex(encrypted.commitment_salt_hex)

    plaintext = AESGCM(enc_key).decrypt(nonce, ciphertext, aad)
    expected = compute_payload_commitment(master_key, salt, plaintext)
    if not hmac.compare_digest(expected, encrypted.payload_commitment):
        raise CommitmentMismatchError(
            f"HMAC commitment mismatch for event_id={encrypted.event_id!r}"
        )
    decoded: dict[str, Any] = json.loads(plaintext.decode("utf-8"))
    return decoded
