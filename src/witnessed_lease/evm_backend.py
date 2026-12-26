"""B3: EVM LeaseRegistry AnchorBackend (Anvil local chain & L2 compatible).

Stores ONLY hashes, counters, timestamps, and revocation/close state on-chain --
zero raw logs or PII. Implements the exact same AnchorBackend protocol as B0-B2.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.contract import Contract

from witnessed_lease.backends import AnchorBackend, EpochAnchor, LeaseRecord
from witnessed_lease.lease import TaskLease
from witnessed_lease.ledger import GENESIS_HASH, MerkleConsistencyProof

DEFAULT_ARTIFACT_PATH = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "artifacts"
    / "LeaseRegistry.sol"
    / "LeaseRegistry.json"
)


@dataclass(frozen=True)
class GasRecord:
    """Measured gas consumption for a single on-chain transaction."""

    function: str
    tx_hash: str
    gas_used: int
    block_number: int
    lease_id: str = ""


def lease_id_to_bytes32(lease_id: str) -> bytes:
    """Deterministically map an arbitrary lease_id string to a 32-byte EVM key."""
    return hashlib.sha256(lease_id.encode("utf-8")).digest()


def hex_or_hash_to_bytes32(value: str) -> bytes:
    """Convert a 64-char hex digest (or empty/arbitrary string) to 32 bytes."""
    cleaned = value.removeprefix("0x").strip()
    if not cleaned:
        return b"\x00" * 32
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    return hashlib.sha256(value.encode("utf-8")).digest()


def load_contract_artifact(
    artifact_path: Path | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Load compiled LeaseRegistry ABI and bytecode, building with forge if missing."""
    path = DEFAULT_ARTIFACT_PATH if artifact_path is None else artifact_path
    if not path.exists():
        contracts_dir = path.parents[2]
        env = os.environ.copy()
        foundry_bin = str(Path.home() / ".foundry" / "bin")
        if foundry_bin not in env.get("PATH", ""):
            env["PATH"] = f"{foundry_bin}:{env.get('PATH', '')}"
        subprocess.run(
            ["forge", "build"],
            cwd=str(contracts_dir),
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

    raw = json.loads(path.read_text(encoding="utf-8"))
    abi: list[dict[str, Any]] = raw["abi"]
    bytecode_obj = raw["bytecode"]
    bytecode: str = (
        bytecode_obj["object"] if isinstance(bytecode_obj, dict) else str(bytecode_obj)
    )
    return abi, bytecode


def _send_signed_tx(
    w3: Web3,
    private_key: str,
    tx_dict: dict[str, Any],
) -> tuple[str, int, int, str | None]:
    """Sign and broadcast a transaction, returning (tx_hash, gas_used, block_num, contract_addr)."""
    acct = Account.from_key(private_key)
    tx: dict[str, Any] = dict(tx_dict)
    tx.setdefault("from", acct.address)
    tx.setdefault("nonce", w3.eth.get_transaction_count(acct.address, "pending"))
    tx.setdefault("chainId", w3.eth.chain_id)
    if "gasPrice" not in tx and "maxFeePerGas" not in tx:
        tx["gasPrice"] = w3.eth.gas_price
    if "gas" not in tx:
        estimated = w3.eth.estimate_gas(tx)  # type: ignore[arg-type]
        tx["gas"] = int(estimated * 1.25) + 10_000

    signed = acct.sign_transaction(tx)
    tx_hash_bytes = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash_bytes, timeout=30)
    if int(receipt["status"]) != 1:
        raise RuntimeError(f"EVM transaction reverted: {tx_hash_bytes.hex()}")

    contract_addr = receipt.get("contractAddress")
    return (
        tx_hash_bytes.hex(),
        int(receipt["gasUsed"]),
        int(receipt["blockNumber"]),
        str(contract_addr) if contract_addr is not None else None,
    )


def deploy_registry(
    rpc_url: str,
    private_key: str,
    artifact_path: Path | None = None,
) -> tuple[str, GasRecord]:
    """Deploy LeaseRegistry.sol to rpc_url and return (contract_address, GasRecord)."""
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    if not w3.is_connected():
        raise ConnectionError(f"Cannot connect to EVM RPC at {rpc_url}")

    abi, bytecode = load_contract_artifact(artifact_path)
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    acct = Account.from_key(private_key)
    tx = factory.constructor().build_transaction(
        {
            "from": acct.address,
            "nonce": w3.eth.get_transaction_count(acct.address),
            "chainId": w3.eth.chain_id,
            "gasPrice": w3.eth.gas_price,
        }
    )
    tx_hash, gas_used, block_num, contract_addr = _send_signed_tx(
        w3, private_key, dict(tx)
    )
    if contract_addr is None:
        raise RuntimeError("LeaseRegistry deployment returned no contractAddress")
    return contract_addr, GasRecord(
        function="deploy",
        tx_hash=tx_hash,
        gas_used=gas_used,
        block_number=block_num,
    )


class EvmLeaseRegistryBackend(AnchorBackend):
    """B3: On-chain EVM LeaseRegistry backend implementing AnchorBackend."""

    name: str = "evm_lease_registry"

    def __init__(
        self,
        *,
        rpc_url: str,
        contract_address: str,
        private_key: str,
        artifact_path: Path | None = None,
    ) -> None:
        self.rpc_url = rpc_url
        self.private_key = private_key
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError(f"Cannot connect to EVM RPC at {rpc_url}")

        abi, _ = load_contract_artifact(artifact_path)
        self.contract_address = Web3.to_checksum_address(contract_address)
        self.contract: Contract = self.w3.eth.contract(
            address=self.contract_address,
            abi=abi,
        )
        self.account_address: str = Account.from_key(private_key).address
        self._gas_log: list[GasRecord] = []
        self._issuer_pubkeys: dict[str, str] = {}
        self._revocation_reasons: dict[str, str] = {}
        self._consistency_proofs: dict[tuple[str, int], MerkleConsistencyProof] = {}
        self._tx_lock = threading.Lock()

    @property
    def gas_log(self) -> list[GasRecord]:
        return list(self._gas_log)

    def _call_tx(
        self,
        fn_name: str,
        fn_call: Any,
        *,
        lease_id: str = "",
        signer_key: str | None = None,
    ) -> GasRecord:
        key = self.private_key if signer_key is None else signer_key
        acct = Account.from_key(key)
        with self._tx_lock:
            tx = fn_call.build_transaction(
                {
                    "from": acct.address,
                    "nonce": self.w3.eth.get_transaction_count(acct.address, "pending"),
                    "chainId": self.w3.eth.chain_id,
                    "gasPrice": self.w3.eth.gas_price,
                }
            )
            tx_hash, gas_used, block_num, _ = _send_signed_tx(self.w3, key, dict(tx))
        rec = GasRecord(
            function=fn_name,
            tx_hash=tx_hash,
            gas_used=gas_used,
            block_number=block_num,
            lease_id=lease_id,
        )
        self._gas_log.append(rec)
        return rec

    def set_watchdog(self, watchdog_address: str, authorized: bool = True) -> GasRecord:
        """Authorize or deauthorize a watchdog address on-chain."""
        addr = Web3.to_checksum_address(watchdog_address)
        return self._call_tx(
            "setWatchdog",
            self.contract.functions.setWatchdog(addr, authorized),
        )

    def register_lease(self, lease: TaskLease, now: float | None = None) -> LeaseRecord:
        lease_key = lease_id_to_bytes32(lease.lease_id)
        lease_hash = hex_or_hash_to_bytes32(lease.lease_hash())
        template_hash = hex_or_hash_to_bytes32(lease.workspace_template_hash)
        expires_at = int(lease.expires_at)
        hb_interval = max(1, int(lease.heartbeat_interval_s))
        grace_period = max(0, int(lease.grace_period_s))

        self._call_tx(
            "registerLease",
            self.contract.functions.registerLease(
                lease_key,
                lease_hash,
                template_hash,
                expires_at,
                hb_interval,
                grace_period,
            ),
            lease_id=lease.lease_id,
        )
        self._issuer_pubkeys[lease.lease_id] = lease.issuer_pubkey
        rec = self.get_lease_record(lease.lease_id)
        if rec is None:
            raise RuntimeError(f"Lease {lease.lease_id!r} not found after registerLease")
        return rec

    def record_heartbeat(self, lease_id: str, heartbeat_seq: int, timestamp: float) -> None:
        """Heartbeats are batched into epoch anchors on-chain to avoid per-tick gas."""
        _ = (lease_id, heartbeat_seq, timestamp)

    def ping_heartbeat(self, lease_id: str, heartbeat_seq: int) -> GasRecord:
        """Lightweight on-chain liveness refresh for idle agents with zero new receipts."""
        lease_key = lease_id_to_bytes32(lease_id)
        return self._call_tx(
            "pingHeartbeat",
            self.contract.functions.pingHeartbeat(lease_key, max(1, int(heartbeat_seq))),
            lease_id=lease_id,
        )

    def anchor_epoch(
        self,
        *,
        lease_id: str,
        epoch_index: int,
        merkle_root: str,
        prev_root: str,
        receipt_count: int,
        heartbeat_seq: int,
        timestamp: float,
        consistency_proof: MerkleConsistencyProof | None = None,
    ) -> EpochAnchor:
        lease_key = lease_id_to_bytes32(lease_id)
        root_b32 = hex_or_hash_to_bytes32(merkle_root)
        prev_b32 = (
            b"\x00" * 32
            if prev_root == GENESIS_HASH
            else hex_or_hash_to_bytes32(prev_root)
        )
        hb_seq_u64 = max(1, int(heartbeat_seq))

        self._call_tx(
            "anchorEpoch",
            self.contract.functions.anchorEpoch(
                lease_key,
                int(epoch_index),
                root_b32,
                prev_b32,
                int(receipt_count),
                hb_seq_u64,
            ),
            lease_id=lease_id,
        )

        if consistency_proof is not None:
            self._consistency_proofs[(lease_id, epoch_index)] = consistency_proof

        ep_raw = self.contract.functions.getEpoch(lease_key, int(epoch_index)).call()
        anchored_at = float(ep_raw[5])
        return EpochAnchor(
            lease_id=lease_id,
            epoch_index=int(ep_raw[0]),
            merkle_root=bytes(ep_raw[1]).hex(),
            prev_root=bytes(ep_raw[2]).hex(),
            receipt_count=int(ep_raw[3]),
            heartbeat_seq=int(ep_raw[4]),
            timestamp=anchored_at if anchored_at > 0 else timestamp,
            consistency_proof=consistency_proof,
        )

    def revoke_lease(
        self,
        lease_id: str,
        reason: str,
        timestamp: float | None = None,
    ) -> None:
        _ = timestamp
        lease_key = lease_id_to_bytes32(lease_id)
        reason_hash = hashlib.sha256(reason.encode("utf-8")).digest()
        self._call_tx(
            "revokeLease",
            self.contract.functions.revokeLease(lease_key, reason_hash),
            lease_id=lease_id,
        )
        self._revocation_reasons[lease_id] = reason

    def permissionless_revoke(
        self,
        lease_id: str,
        reason: str,
        caller_private_key: str,
    ) -> GasRecord:
        """Allow any third-party account to revoke a lease after liveness window expiry."""
        lease_key = lease_id_to_bytes32(lease_id)
        reason_hash = hashlib.sha256(reason.encode("utf-8")).digest()
        rec = self._call_tx(
            "revokeLease",
            self.contract.functions.revokeLease(lease_key, reason_hash),
            lease_id=lease_id,
            signer_key=caller_private_key,
        )
        self._revocation_reasons[lease_id] = reason
        return rec

    def close_revoked_epoch(
        self,
        *,
        lease_id: str,
        merkle_root: str,
        receipt_count: int,
        last_receipt_hash: str,
    ) -> GasRecord:
        """Seal the final tail of receipts for a revoked lease (at most once)."""
        lease_key = lease_id_to_bytes32(lease_id)
        return self._call_tx(
            "closeRevokedEpoch",
            self.contract.functions.closeRevokedEpoch(
                lease_key,
                hex_or_hash_to_bytes32(merkle_root),
                int(receipt_count),
                hex_or_hash_to_bytes32(last_receipt_hash),
            ),
            lease_id=lease_id,
        )

    def close_lease(
        self,
        lease_id: str,
        final_merkle_root: str,
        final_receipt_count: int,
    ) -> GasRecord:
        """Gracefully close a lease on-chain with its final Merkle root and count."""
        lease_key = lease_id_to_bytes32(lease_id)
        root_b32 = hex_or_hash_to_bytes32(final_merkle_root)
        return self._call_tx(
            "closeLease",
            self.contract.functions.closeLease(
                lease_key,
                root_b32,
                int(final_receipt_count),
            ),
            lease_id=lease_id,
        )

    def is_active(self, lease_id: str, now: float | None = None) -> bool:
        _ = now
        lease_key = lease_id_to_bytes32(lease_id)
        return bool(self.contract.functions.isActive(lease_key).call())

    def get_epochs(self, lease_id: str) -> list[EpochAnchor]:
        lease_key = lease_id_to_bytes32(lease_id)
        total = int(self.contract.functions.getEpochCount(lease_key).call())
        raw_epochs: list[Any] = []
        page_size = 256
        offset = 0
        while offset < total:
            page = self.contract.functions.getEpochs(lease_key, offset, page_size).call()
            if not page:
                break
            raw_epochs.extend(page)
            offset += len(page)
        result: list[EpochAnchor] = []
        for ep in raw_epochs:
            idx = int(ep[0])
            result.append(
                EpochAnchor(
                    lease_id=lease_id,
                    epoch_index=idx,
                    merkle_root=bytes(ep[1]).hex(),
                    prev_root=bytes(ep[2]).hex(),
                    receipt_count=int(ep[3]),
                    heartbeat_seq=int(ep[4]),
                    timestamp=float(ep[5]),
                    consistency_proof=self._consistency_proofs.get((lease_id, idx)),
                )
            )
        return result

    def get_lease_record(self, lease_id: str) -> LeaseRecord | None:
        lease_key = lease_id_to_bytes32(lease_id)
        st = self.contract.functions.getLease(lease_key).call()
        exists = bool(st[11])
        if not exists:
            return None
        revoked = bool(st[12])
        reason_hash_hex = bytes(st[14]).hex()
        reason = self._revocation_reasons.get(
            lease_id,
            reason_hash_hex if revoked else "",
        )
        revoked_at_raw = int(st[15])
        return LeaseRecord(
            lease_id=lease_id,
            lease_hash=bytes(st[0]).hex(),
            issuer_pubkey=self._issuer_pubkeys.get(lease_id, ""),
            expires_at=float(st[4]),
            heartbeat_interval_s=float(st[5]),
            grace_period_s=float(st[6]),
            registered_at=float(st[3]),
            last_heartbeat_at=float(st[7]),
            revoked=revoked,
            revocation_reason=reason,
            revoked_at=float(revoked_at_raw) if revoked_at_raw > 0 else None,
        )

    def chain_timestamp(self) -> int:
        """Return latest block timestamp from the connected EVM node."""
        block = self.w3.eth.get_block("latest")
        return int(block["timestamp"])

    def is_closed(self, lease_id: str) -> bool:
        """Return True iff the lease is closed on-chain."""
        lease_key = lease_id_to_bytes32(lease_id)
        st = self.contract.functions.getLease(lease_key).call()
        return bool(st[13])

    def now_seconds(self) -> float:
        return float(time.time())
