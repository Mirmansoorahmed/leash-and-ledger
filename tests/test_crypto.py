"""Tests for per-event AES-256-GCM AEAD, keyed HMAC commitments, and crypto-erasure."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from witnessed_lease.crypto import (
    CommitmentMismatchError,
    KeyErasedError,
    KeyStore,
    decrypt_payload,
    encrypt_payload,
)


def test_encrypt_decrypt_roundtrip_and_persistence(tmp_path: Path) -> None:
    ks_path = tmp_path / "keys.json"
    ks = KeyStore(ks_path)

    payload = {"tool": "read_file", "args": {"path": "patient.txt"}, "pii": "Alice"}
    aad = b"lease-1:0:read_file:ALLOW"
    enc = encrypt_payload("lease-1:0", payload, aad, ks)

    reloaded = KeyStore(ks_path)
    dec = decrypt_payload(enc, reloaded)
    assert dec == payload


def test_tampered_ciphertext_aad_or_commitment_fails() -> None:
    ks = KeyStore()
    enc = encrypt_payload("ev-1", {"msg": "secret"}, b"aad-1", ks)

    bad_aad = replace(enc, aad_hex=b"aad-wrong".hex())
    with pytest.raises(InvalidTag):
        decrypt_payload(bad_aad, ks)

    raw_ct = bytearray(bytes.fromhex(enc.ciphertext_hex))
    raw_ct[0] ^= 0xFF
    bad_ct = replace(enc, ciphertext_hex=bytes(raw_ct).hex())
    with pytest.raises(InvalidTag):
        decrypt_payload(bad_ct, ks)

    bad_commit = replace(enc, payload_commitment="0" * 64)
    with pytest.raises(CommitmentMismatchError):
        decrypt_payload(bad_commit, ks)


def test_crypto_erasure_destroys_single_event_key_only(tmp_path: Path) -> None:
    ks_path = tmp_path / "keys.json"
    ks = KeyStore(ks_path)

    enc0 = encrypt_payload("lease-1:0", {"user": "keep"}, b"aad0", ks)
    enc1 = encrypt_payload("lease-1:1", {"user": "erase-me"}, b"aad1", ks)

    assert ks.erase_event_key("lease-1:1") is True
    assert ks.is_erased("lease-1:1")
    assert not ks.has_key("lease-1:1")

    with pytest.raises(KeyErasedError):
        decrypt_payload(enc1, ks)

    # Reload from disk to confirm erased key is gone from persistent storage too.
    reloaded = KeyStore(ks_path)
    with pytest.raises(KeyErasedError):
        decrypt_payload(enc1, reloaded)
    assert decrypt_payload(enc0, reloaded) == {"user": "keep"}
