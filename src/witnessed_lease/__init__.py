"""Witnessed Lease: containment-backed out-of-band witnessing for autonomous agents."""

from witnessed_lease.backends import (
    AnchorBackend,
    EpochAnchor,
    LeaseRecord,
    LocalJSONLBackend,
    LocalWORMBackend,
    SignedTreeHead,
    TransparencyLogBackend,
)
from witnessed_lease.crypto import (
    CommitmentMismatchError,
    EncryptedPayload,
    KeyErasedError,
    KeyStore,
    decrypt_payload,
    encrypt_payload,
)
from witnessed_lease.evm_backend import (
    EvmLeaseRegistryBackend,
    GasRecord,
    deploy_registry,
    lease_id_to_bytes32,
)
from witnessed_lease.gateway import GatewayConfig, WitnessClient, WitnessGateway
from witnessed_lease.lease import (
    LeaseVerificationError,
    TaskLease,
    canonical_json,
    generate_ed25519_keypair,
    sign_lease,
    validate_narrowing,
    verify_lease,
)
from witnessed_lease.ledger import (
    GENESIS_HASH,
    Heartbeat,
    MerkleConsistencyProof,
    MerkleInclusionProof,
    MerkleTree,
    Receipt,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from witnessed_lease.sandbox import (
    SandboxConfig,
    SandboxResult,
    ScheduledRunResult,
    compute_directory_hash,
    run_in_sandbox,
    run_scheduled_lease,
)
from witnessed_lease.verifier import (
    VerificationReport,
    VerificationVerdict,
    verify_run,
)
from witnessed_lease.watchdog import WatchdogDaemon, WatchdogTick

__all__ = [
    "AnchorBackend",
    "CommitmentMismatchError",
    "EncryptedPayload",
    "EpochAnchor",
    "EvmLeaseRegistryBackend",
    "GENESIS_HASH",
    "GasRecord",
    "GatewayConfig",
    "Heartbeat",
    "KeyErasedError",
    "KeyStore",
    "LeaseRecord",
    "LeaseVerificationError",
    "LocalJSONLBackend",
    "LocalWORMBackend",
    "MerkleConsistencyProof",
    "MerkleInclusionProof",
    "MerkleTree",
    "Receipt",
    "SandboxConfig",
    "SandboxResult",
    "ScheduledRunResult",
    "SignedTreeHead",
    "TaskLease",
    "TransparencyLogBackend",
    "VerificationReport",
    "VerificationVerdict",
    "WatchdogDaemon",
    "WatchdogTick",
    "WitnessClient",
    "WitnessGateway",
    "canonical_json",
    "compute_directory_hash",
    "decrypt_payload",
    "deploy_registry",
    "encrypt_payload",
    "generate_ed25519_keypair",
    "lease_id_to_bytes32",
    "run_in_sandbox",
    "run_scheduled_lease",
    "sign_lease",
    "validate_narrowing",
    "verify_consistency_proof",
    "verify_inclusion_proof",
    "verify_lease",
    "verify_run",
]
