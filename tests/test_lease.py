"""Tests for Signed Task Leases (Ed25519 + narrowing-only delegation)."""

from __future__ import annotations

from dataclasses import replace

import pytest

from witnessed_lease.lease import (
    LeaseVerificationError,
    TaskLease,
    canonical_json,
    generate_ed25519_keypair,
    sign_lease,
    validate_narrowing,
    verify_lease,
)


def _make_lease(issuer_pub: str, **overrides: object) -> TaskLease:
    defaults: dict[str, object] = {
        "lease_id": "lease-001",
        "issuer_pubkey": issuer_pub,
        "goal_hash": "a" * 64,
        "allowed_tools": ("read_file", "write_file", "list_dir"),
        "allowed_paths": ("data", "reports"),
        "allowed_hosts": ("api.example.org", "docs.example.org"),
        "max_calls": 20,
        "issued_at": 1_700_000_000.0,
        "expires_at": 1_700_000_600.0,
        "heartbeat_interval_s": 10.0,
        "grace_period_s": 5.0,
        "workspace_template_hash": "b" * 64,
        "parent_lease_id": None,
    }
    defaults.update(overrides)
    return TaskLease(**defaults)  # type: ignore[arg-type]


def test_canonical_json_is_deterministic() -> None:
    a = {"b": 2, "a": [1, {"z": 9, "y": 8}]}
    b = {"a": [1, {"y": 8, "z": 9}], "b": 2}
    assert canonical_json(a) == canonical_json(b)
    assert b" " not in canonical_json(a)


def test_sign_and_verify_lease_roundtrip() -> None:
    priv, pub = generate_ed25519_keypair()
    signed = sign_lease(_make_lease(pub), priv)
    verify_lease(signed, [pub], now=1_700_000_100.0)

    roundtrip = TaskLease.from_dict(signed.to_dict())
    assert roundtrip == signed
    verify_lease(roundtrip, [pub], now=1_700_000_100.0)


def test_verify_lease_rejects_untrusted_expired_and_tampered() -> None:
    priv, pub = generate_ed25519_keypair()
    _, other_pub = generate_ed25519_keypair()
    signed = sign_lease(_make_lease(pub), priv)

    with pytest.raises(LeaseVerificationError, match="trusted_pubkeys"):
        verify_lease(signed, [other_pub], now=1_700_000_100.0)

    with pytest.raises(LeaseVerificationError, match="expired"):
        verify_lease(signed, [pub], now=1_700_000_601.0)

    with pytest.raises(LeaseVerificationError, match="not yet valid"):
        verify_lease(signed, [pub], now=1_699_999_999.0)

    tampered = replace(signed, max_calls=999)
    with pytest.raises(LeaseVerificationError, match="signature"):
        verify_lease(tampered, [pub], now=1_700_000_100.0)


def test_narrowing_valid_child_succeeds() -> None:
    priv, pub = generate_ed25519_keypair()
    parent = sign_lease(_make_lease(pub), priv)
    child = sign_lease(
        _make_lease(
            pub,
            lease_id="lease-001-child",
            parent_lease_id=parent.lease_id,
            allowed_tools=("read_file",),
            allowed_paths=("data/sub",),
            allowed_hosts=("api.example.org",),
            max_calls=5,
            issued_at=parent.issued_at + 10.0,
            expires_at=parent.expires_at - 100.0,
        ),
        priv,
    )
    validate_narrowing(parent, child)


@pytest.mark.parametrize(
    ("overrides", "expected_msg"),
    [
        ({"allowed_tools": ("read_file", "compute_hash")}, "widens allowed_tools"),
        ({"allowed_paths": ("secrets",)}, "not covered by parent"),
        ({"allowed_hosts": ("evil.example.net",)}, "widens allowed_hosts"),
        ({"max_calls": 25}, "exceeds parent max_calls"),
        ({"expires_at": 1_700_000_700.0}, "exceeds parent expires_at"),
        ({"issued_at": 1_699_999_900.0}, "precedes parent issued_at"),
        ({"parent_lease_id": "wrong-parent"}, "parent_lease_id"),
        ({"workspace_template_hash": "c" * 64}, "workspace_template_hash"),
    ],
)
def test_narrowing_rejects_widening(overrides: dict[str, object], expected_msg: str) -> None:
    priv, pub = generate_ed25519_keypair()
    parent = sign_lease(_make_lease(pub), priv)
    child_fields: dict[str, object] = {
        "lease_id": "lease-child",
        "parent_lease_id": parent.lease_id,
        "allowed_tools": ("read_file",),
        "allowed_paths": ("data",),
        "allowed_hosts": ("api.example.org",),
        "max_calls": 10,
        "issued_at": parent.issued_at,
        "expires_at": parent.expires_at,
    }
    child_fields.update(overrides)
    child = sign_lease(_make_lease(pub, **child_fields), priv)
    with pytest.raises(LeaseVerificationError, match=expected_msg):
        validate_narrowing(parent, child)
