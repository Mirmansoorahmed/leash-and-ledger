# Witnessed Lease

Containment-backed out-of-band witnessing, signed capability leases, stateless scheduled execution, and verifiable audit trails for autonomous agents.

## Phase 1 Core Architecture

- `src/witnessed_lease/lease.py` — Ed25519-signed `TaskLease` with deterministic canonical JSON and monotonic narrowing-only sub-lease validation.
- `src/witnessed_lease/crypto.py` — Per-event AES-256-GCM AEAD encryption, keyed/salted HMAC-SHA256 commitments, separate `KeyStore`, and verifiable cryptographic erasure.
- `src/witnessed_lease/ledger.py` — Hash-chained Ed25519 receipts, signed liveness heartbeats, and RFC 6962 binary Merkle trees with domain-separated inclusion and consistency proofs.
- `src/witnessed_lease/backends.py` — Pluggable `AnchorBackend` protocol with Baselines **B0** (`LocalJSONLBackend`), **B1** (`LocalWORMBackend`), and **B2** (`TransparencyLogBackend` with Signed Tree Heads).
- `src/witnessed_lease/gateway.py` — Out-of-band `WitnessGateway` over Unix Domain Socket (`AF_UNIX`) enforcing fail-closed policy invariants before tool execution and logging both `ALLOW` and `DENY` decisions.
- `src/witnessed_lease/sandbox.py` — Real Linux Bubblewrap (`bwrap`) zero-network namespace sandbox and stateless scheduled runner (`run_scheduled_lease`).
- `src/witnessed_lease/verifier.py` — Standalone Independent Verifier & CLI (`witnessed-lease-verify`) returning `PASS`, `TAMPERED`, or `GAP`.

## Running Tests & Static Checks

```bash
.venv/bin/pytest -v
.venv/bin/ruff check .
.venv/bin/mypy src
```

## License

Apache-2.0 — Copyright 2026 Mir Mansoor Ahmed.
