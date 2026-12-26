// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title LeaseRegistry
/// @notice Minimal on-chain anchor and liveness-coupled revocation registry for Witnessed Lease.
/// @dev Stores ONLY hashes, counters, timestamps, and revocation/close state -- zero raw logs or PII.
contract LeaseRegistry {
    struct LeaseState {
        bytes32 leaseHash;
        bytes32 workspaceTemplateHash;
        bytes32 latestMerkleRoot;
        uint64 registeredAt;
        uint64 expiresAt;
        uint64 heartbeatInterval;
        uint64 gracePeriod;
        uint64 lastHeartbeatAt;
        uint64 lastHeartbeatSeq;
        uint64 epochCount;
        uint64 latestReceiptCount;
        bool exists;
        bool revoked;
        bool closed;
        bytes32 revocationReasonHash;
        uint64 revokedAt;
        uint64 closedAt;
    }

    struct EpochRecord {
        uint64 epochIndex;
        bytes32 merkleRoot;
        bytes32 prevRoot;
        uint64 receiptCount;
        uint64 heartbeatSeq;
        uint64 anchoredAt;
    }

    address public immutable owner;
    mapping(address => bool) public watchdogs;
    mapping(bytes32 => LeaseState) private _leases;
    mapping(bytes32 => EpochRecord[]) private _epochs;

    event WatchdogUpdated(address indexed watchdog, bool authorized);
    event LeaseRegistered(
        bytes32 indexed leaseId,
        bytes32 indexed leaseHash,
        bytes32 workspaceTemplateHash,
        uint64 expiresAt,
        uint64 heartbeatInterval,
        uint64 gracePeriod,
        uint64 registeredAt
    );
    event EpochAnchored(
        bytes32 indexed leaseId,
        uint64 indexed epochIndex,
        bytes32 merkleRoot,
        bytes32 prevRoot,
        uint64 receiptCount,
        uint64 heartbeatSeq,
        uint64 anchoredAt
    );
    event LeaseRevoked(
        bytes32 indexed leaseId,
        bytes32 reasonHash,
        address indexed revokedBy,
        uint64 revokedAt
    );
    event LeaseClosed(
        bytes32 indexed leaseId,
        bytes32 finalMerkleRoot,
        uint64 finalReceiptCount,
        uint64 closedAt
    );

    error Unauthorized();
    error InvalidLeaseParameters();
    error LeaseAlreadyExists();
    error LeaseNotFound();
    error LeaseNotActive();
    error LeaseAlreadyFinalized();
    error NonMonotonicEpochIndex(uint64 expected, uint64 provided);
    error PrevRootMismatch(bytes32 expected, bytes32 provided);
    error ReceiptCountRegression(uint64 previous, uint64 provided);
    error HeartbeatSeqRegression(uint64 previous, uint64 provided);
    error LivenessWindowNotExpired();
    error FinalRootMismatch();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyAuthorized() {
        if (msg.sender != owner && !watchdogs[msg.sender]) revert Unauthorized();
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setWatchdog(address watchdog, bool authorized) external onlyOwner {
        watchdogs[watchdog] = authorized;
        emit WatchdogUpdated(watchdog, authorized);
    }

    function registerLease(
        bytes32 leaseId,
        bytes32 leaseHash,
        bytes32 workspaceTemplateHash,
        uint64 expiresAt,
        uint64 heartbeatInterval,
        uint64 gracePeriod
    ) external onlyAuthorized {
        if (
            leaseId == bytes32(0) ||
            leaseHash == bytes32(0) ||
            heartbeatInterval == 0 ||
            expiresAt <= block.timestamp
        ) {
            revert InvalidLeaseParameters();
        }
        if (_leases[leaseId].exists) revert LeaseAlreadyExists();

        uint64 nowTs = uint64(block.timestamp);
        _leases[leaseId] = LeaseState({
            leaseHash: leaseHash,
            workspaceTemplateHash: workspaceTemplateHash,
            latestMerkleRoot: bytes32(0),
            registeredAt: nowTs,
            expiresAt: expiresAt,
            heartbeatInterval: heartbeatInterval,
            gracePeriod: gracePeriod,
            lastHeartbeatAt: nowTs,
            lastHeartbeatSeq: 0,
            epochCount: 0,
            latestReceiptCount: 0,
            exists: true,
            revoked: false,
            closed: false,
            revocationReasonHash: bytes32(0),
            revokedAt: 0,
            closedAt: 0
        });

        emit LeaseRegistered(
            leaseId,
            leaseHash,
            workspaceTemplateHash,
            expiresAt,
            heartbeatInterval,
            gracePeriod,
            nowTs
        );
    }

    function anchorEpoch(
        bytes32 leaseId,
        uint64 epochIndex,
        bytes32 merkleRoot,
        bytes32 prevRoot,
        uint64 receiptCount,
        uint64 heartbeatSeq
    ) external onlyAuthorized {
        LeaseState storage st = _leases[leaseId];
        if (!st.exists) revert LeaseNotFound();
        if (!isActive(leaseId)) revert LeaseNotActive();

        if (epochIndex != st.epochCount) {
            revert NonMonotonicEpochIndex(st.epochCount, epochIndex);
        }
        if (prevRoot != st.latestMerkleRoot) {
            revert PrevRootMismatch(st.latestMerkleRoot, prevRoot);
        }
        if (receiptCount < st.latestReceiptCount) {
            revert ReceiptCountRegression(st.latestReceiptCount, receiptCount);
        }
        if (heartbeatSeq < st.lastHeartbeatSeq) {
            revert HeartbeatSeqRegression(st.lastHeartbeatSeq, heartbeatSeq);
        }

        uint64 nowTs = uint64(block.timestamp);
        st.latestMerkleRoot = merkleRoot;
        st.latestReceiptCount = receiptCount;
        st.epochCount = epochIndex + 1;
        st.lastHeartbeatAt = nowTs;
        st.lastHeartbeatSeq = heartbeatSeq;

        _epochs[leaseId].push(
            EpochRecord({
                epochIndex: epochIndex,
                merkleRoot: merkleRoot,
                prevRoot: prevRoot,
                receiptCount: receiptCount,
                heartbeatSeq: heartbeatSeq,
                anchoredAt: nowTs
            })
        );

        emit EpochAnchored(
            leaseId,
            epochIndex,
            merkleRoot,
            prevRoot,
            receiptCount,
            heartbeatSeq,
            nowTs
        );
    }

    /// @notice Revoke a lease immediately (owner/watchdog) or permissionlessly after liveness timeout.
    function revokeLease(bytes32 leaseId, bytes32 reasonHash) external {
        LeaseState storage st = _leases[leaseId];
        if (!st.exists) revert LeaseNotFound();
        if (st.revoked || st.closed) revert LeaseAlreadyFinalized();

        bool authorized = (msg.sender == owner || watchdogs[msg.sender]);
        if (!authorized) {
            uint256 deadline = uint256(st.lastHeartbeatAt) +
                uint256(st.heartbeatInterval) +
                uint256(st.gracePeriod);
            if (block.timestamp <= deadline) {
                revert LivenessWindowNotExpired();
            }
        }

        uint64 nowTs = uint64(block.timestamp);
        st.revoked = true;
        st.revocationReasonHash = reasonHash;
        st.revokedAt = nowTs;

        emit LeaseRevoked(leaseId, reasonHash, msg.sender, nowTs);
    }

    function closeLease(
        bytes32 leaseId,
        bytes32 finalMerkleRoot,
        uint64 finalReceiptCount
    ) external onlyAuthorized {
        LeaseState storage st = _leases[leaseId];
        if (!st.exists) revert LeaseNotFound();
        if (st.revoked || st.closed) revert LeaseAlreadyFinalized();
        if (finalReceiptCount < st.latestReceiptCount) {
            revert ReceiptCountRegression(st.latestReceiptCount, finalReceiptCount);
        }
        if (
            st.epochCount > 0 &&
            finalReceiptCount == st.latestReceiptCount &&
            finalMerkleRoot != st.latestMerkleRoot
        ) {
            revert FinalRootMismatch();
        }

        uint64 nowTs = uint64(block.timestamp);
        st.closed = true;
        st.closedAt = nowTs;
        st.latestMerkleRoot = finalMerkleRoot;
        st.latestReceiptCount = finalReceiptCount;

        emit LeaseClosed(leaseId, finalMerkleRoot, finalReceiptCount, nowTs);
    }

    /// @notice Returns true iff lease is registered, unrevoked, unclosed, unexpired, and within liveness bound.
    function isActive(bytes32 leaseId) public view returns (bool) {
        LeaseState storage st = _leases[leaseId];
        if (!st.exists || st.revoked || st.closed) {
            return false;
        }
        if (block.timestamp > st.expiresAt) {
            return false;
        }
        uint256 deadline = uint256(st.lastHeartbeatAt) +
            uint256(st.heartbeatInterval) +
            uint256(st.gracePeriod);
        return block.timestamp <= deadline;
    }

    function getLease(bytes32 leaseId) external view returns (LeaseState memory) {
        return _leases[leaseId];
    }

    function getEpochCount(bytes32 leaseId) external view returns (uint256) {
        return _epochs[leaseId].length;
    }

    function getEpoch(bytes32 leaseId, uint256 index) external view returns (EpochRecord memory) {
        return _epochs[leaseId][index];
    }

    function getEpochs(bytes32 leaseId) external view returns (EpochRecord[] memory) {
        return _epochs[leaseId];
    }
}
