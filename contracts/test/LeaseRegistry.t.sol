// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import "../src/LeaseRegistry.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
}

contract LeaseRegistryTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    LeaseRegistry internal registry;

    bytes32 constant LEASE_ID = keccak256("lease-001");
    bytes32 constant LEASE_HASH = keccak256("lease-canonical-json");
    bytes32 constant TEMPLATE_HASH = keccak256("workspace-template-v1");
    bytes32 constant ROOT_0 = keccak256("epoch-0-root");
    bytes32 constant ROOT_1 = keccak256("epoch-1-root");
    bytes32 constant ROOT_2 = keccak256("epoch-2-root");
    bytes32 constant REASON_TIMEOUT = keccak256("HEARTBEAT_TIMEOUT");
    bytes32 constant REASON_SPOOF = keccak256("SPOOFED_REASON");

    function setUp() public {
        vm.warp(1_700_000_000);
        registry = new LeaseRegistry();
    }

    function _registerDefault() internal {
        registry.registerLease(
            LEASE_ID,
            LEASE_HASH,
            TEMPLATE_HASH,
            uint64(block.timestamp + 3600),
            60,
            15
        );
    }

    function testRegisterAndActive() public {
        _registerDefault();
        assert(registry.isActive(LEASE_ID));
        LeaseRegistry.LeaseState memory st = registry.getLease(LEASE_ID);
        assert(st.exists);
        assert(st.leaseHash == LEASE_HASH);
        assert(st.workspaceTemplateHash == TEMPLATE_HASH);
        assert(st.heartbeatInterval == 60);
        assert(st.gracePeriod == 15);
    }

    function testRejectDuplicateRegistration() public {
        _registerDefault();
        vm.expectRevert(LeaseRegistry.LeaseAlreadyExists.selector);
        _registerDefault();
    }

    function testRejectInvalidRegistrationParams() public {
        vm.expectRevert(LeaseRegistry.InvalidLeaseParameters.selector);
        registry.registerLease(bytes32(0), LEASE_HASH, TEMPLATE_HASH, uint64(block.timestamp + 60), 10, 5);

        vm.expectRevert(LeaseRegistry.InvalidLeaseParameters.selector);
        registry.registerLease(LEASE_ID, bytes32(0), TEMPLATE_HASH, uint64(block.timestamp + 60), 10, 5);

        vm.expectRevert(LeaseRegistry.InvalidLeaseParameters.selector);
        registry.registerLease(LEASE_ID, LEASE_HASH, TEMPLATE_HASH, uint64(block.timestamp + 60), 0, 5);

        vm.expectRevert(LeaseRegistry.InvalidLeaseParameters.selector);
        registry.registerLease(LEASE_ID, LEASE_HASH, TEMPLATE_HASH, uint64(block.timestamp), 10, 5);
    }

    function testAnchorEpochMonotonicity() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 5, 1);
        vm.warp(block.timestamp + 30);
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 12, 2);

        assert(registry.getEpochCount(LEASE_ID) == 2);
        LeaseRegistry.EpochRecord memory e1 = registry.getEpoch(LEASE_ID, 1);
        assert(e1.merkleRoot == ROOT_1);
        assert(e1.prevRoot == ROOT_0);
        assert(e1.receiptCount == 12);
        assert(e1.heartbeatSeq == 2);
    }

    function testAnchorRejectsPrevRootFork() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 5, 1);

        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.PrevRootMismatch.selector, ROOT_0, ROOT_1)
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_2, ROOT_1, 8, 2);
    }

    function testAnchorRejectsReceiptCountRegression() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 10, 1);

        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.ReceiptCountRegression.selector, uint64(10), uint64(7))
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 7, 2);
    }

    // H-07 regression: reject bytes32(0) merkleRoot and non-strictly-monotonic heartbeatSeq replay
    function testH07AnchorRejectsZeroRootAndHeartbeatReplay() public {
        _registerDefault();

        vm.expectRevert(LeaseRegistry.InvalidMerkleRoot.selector);
        registry.anchorEpoch(LEASE_ID, 0, bytes32(0), bytes32(0), 1, 1);

        // Epoch 0 must have heartbeatSeq > 0
        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.HeartbeatSeqNotMonotonic.selector, uint64(0), uint64(0))
        );
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 1, 0);

        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 5, 3);

        // Replaying heartbeatSeq == 3 must revert
        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.HeartbeatSeqNotMonotonic.selector, uint64(3), uint64(3))
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 5, 3);

        // Regressing heartbeatSeq < 3 must revert
        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.HeartbeatSeqNotMonotonic.selector, uint64(3), uint64(2))
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 6, 2);
    }

    // M-03 regression: pingHeartbeat refreshes liveness for idle agents without anchoring an epoch
    function testM03PingHeartbeatRefreshesLiveness() public {
        _registerDefault();

        vm.warp(block.timestamp + 50);
        registry.pingHeartbeat(LEASE_ID, 1);
        assert(registry.isActive(LEASE_ID));

        // 50s after ping is still within 60+15=75s window (100s after registration)
        vm.warp(block.timestamp + 50);
        assert(registry.isActive(LEASE_ID));

        // Replay of heartbeatSeq 1 must revert
        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.HeartbeatSeqNotMonotonic.selector, uint64(1), uint64(1))
        );
        registry.pingHeartbeat(LEASE_ID, 1);

        // Ping after liveness window expires must revert
        vm.warp(block.timestamp + 30);
        assert(!registry.isActive(LEASE_ID));
        vm.expectRevert(LeaseRegistry.LeaseNotActive.selector);
        registry.pingHeartbeat(LEASE_ID, 2);
    }

    function testPermissionlessRevokeBlockedWhileAlive() public {
        _registerDefault();
        address outsider = address(0xBEEF);

        vm.warp(block.timestamp + 70);
        assert(registry.isActive(LEASE_ID));

        vm.prank(outsider);
        vm.expectRevert(LeaseRegistry.LivenessWindowNotExpired.selector);
        registry.revokeLease(LEASE_ID, REASON_SPOOF);
    }

    // M-02 regression: permissionless revoke ignores spoofed reasonHash and supports expiry
    function testM02PermissionlessRevokeForcesCanonicalReason() public {
        _registerDefault();
        address outsider = address(0xBEEF);

        vm.warp(block.timestamp + 76);
        assert(!registry.isActive(LEASE_ID));

        vm.prank(outsider);
        registry.revokeLease(LEASE_ID, REASON_SPOOF);

        LeaseRegistry.LeaseState memory st = registry.getLease(LEASE_ID);
        assert(st.revoked);
        assert(st.revocationReasonHash == registry.REASON_HEARTBEAT_TIMEOUT());
        assert(st.revocationReasonHash != REASON_SPOOF);
    }

    function testM02PermissionlessRevokeOnExpiryBeforeHeartbeatTimeout() public {
        bytes32 expLease = keccak256("lease-exp-only");
        // expires in 30s, heartbeatInterval=120s so lease expires before heartbeat window
        registry.registerLease(expLease, LEASE_HASH, TEMPLATE_HASH, uint64(block.timestamp + 30), 120, 15);
        address outsider = address(0xBEEF);

        vm.warp(block.timestamp + 31);
        assert(!registry.isActive(expLease));

        vm.prank(outsider);
        registry.revokeLease(expLease, REASON_SPOOF);

        LeaseRegistry.LeaseState memory st = registry.getLease(expLease);
        assert(st.revoked);
        assert(st.revocationReasonHash == registry.REASON_LEASE_EXPIRED());
    }

    function testAuthorizedRevokeRejectsZeroReason() public {
        _registerDefault();
        vm.expectRevert(LeaseRegistry.InvalidReasonHash.selector);
        registry.revokeLease(LEASE_ID, bytes32(0));
    }

    function testIsActiveReturnsFalseAfterExpiry() public {
        _registerDefault();
        vm.warp(block.timestamp + 3601);
        assert(!registry.isActive(LEASE_ID));
    }

    // C-02 regression: closeLease rejects timed-out/expired leases and unanchored final roots
    function testC02CloseLeaseRequiresActiveAndAnchoredState() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 4, 1);

        // Unanchored finalMerkleRoot / count must revert
        vm.expectRevert(LeaseRegistry.FinalStateMismatch.selector);
        registry.closeLease(LEASE_ID, ROOT_1, 5);

        vm.expectRevert(LeaseRegistry.FinalStateMismatch.selector);
        registry.closeLease(LEASE_ID, ROOT_1, 4);

        // After heartbeat timeout, closeLease must revert with LeaseNotActive
        vm.warp(block.timestamp + 76);
        assert(!registry.isActive(LEASE_ID));
        vm.expectRevert(LeaseRegistry.LeaseNotActive.selector);
        registry.closeLease(LEASE_ID, ROOT_0, 4);
    }

    function testCloseLeaseBlocksFurtherAnchors() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 4, 1);
        registry.closeLease(LEASE_ID, ROOT_0, 4);

        assert(!registry.isActive(LEASE_ID));
        LeaseRegistry.LeaseState memory st = registry.getLease(LEASE_ID);
        assert(st.closed);

        vm.expectRevert(LeaseRegistry.LeaseNotActive.selector);
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 5, 2);
    }

    // M-06 regression: paginated getEpochs
    function testM06PaginatedGetEpochs() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 2, 1);
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 5, 2);
        registry.anchorEpoch(LEASE_ID, 2, ROOT_2, ROOT_1, 9, 3);

        LeaseRegistry.EpochRecord[] memory p1 = registry.getEpochs(LEASE_ID, 0, 2);
        assert(p1.length == 2);
        assert(p1[0].epochIndex == 0);
        assert(p1[1].epochIndex == 1);

        LeaseRegistry.EpochRecord[] memory p2 = registry.getEpochs(LEASE_ID, 2, 10);
        assert(p2.length == 1);
        assert(p2[0].epochIndex == 2);

        LeaseRegistry.EpochRecord[] memory empty = registry.getEpochs(LEASE_ID, 5, 10);
        assert(empty.length == 0);
    }

    // L-01 regression: transferOwnership & zero-address checks
    function testL01TransferOwnershipAndZeroAddressGuards() public {
        vm.expectRevert(LeaseRegistry.ZeroAddress.selector);
        registry.transferOwnership(address(0));

        vm.expectRevert(LeaseRegistry.ZeroAddress.selector);
        registry.setWatchdog(address(0), true);

        address newOwner = address(0x1234);
        registry.transferOwnership(newOwner);
        assert(registry.owner() == newOwner);

        // Old owner is no longer authorized
        vm.expectRevert(LeaseRegistry.Unauthorized.selector);
        registry.setWatchdog(address(0xCAFE), true);

        vm.prank(newOwner);
        registry.setWatchdog(address(0xCAFE), true);
        assert(registry.watchdogs(address(0xCAFE)));
    }

    function testWatchdogAuthorization() public {
        address wd = address(0xCAFE);
        registry.setWatchdog(wd, true);

        _registerDefault();
        vm.prank(wd);
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 2, 1);
        assert(registry.getEpochCount(LEASE_ID) == 1);

        vm.prank(wd);
        registry.revokeLease(LEASE_ID, REASON_TIMEOUT);
        assert(!registry.isActive(LEASE_ID));
    }

    function testCloseRevokedEpochSealsTailOnce() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 2, 1);
        registry.revokeLease(LEASE_ID, keccak256("EMERGENCY_STOP"));
        assert(!registry.isActive(LEASE_ID));

        bytes32 lastHash = keccak256("receipt-5");
        registry.closeRevokedEpoch(LEASE_ID, ROOT_1, 5, lastHash);

        assert(registry.finalRevokedEpochAnchored(LEASE_ID));
        assert(registry.getEpochCount(LEASE_ID) == 2);
        LeaseRegistry.EpochRecord memory ep = registry.getEpoch(LEASE_ID, 1);
        assert(ep.epochIndex == 1);
        assert(ep.merkleRoot == ROOT_1);
        assert(ep.prevRoot == ROOT_0);
        assert(ep.receiptCount == 5);

        // Second call must revert
        vm.expectRevert(LeaseRegistry.RevokedEpochAlreadyAnchored.selector);
        registry.closeRevokedEpoch(LEASE_ID, ROOT_2, 6, keccak256("receipt-6"));
    }

    function testCloseRevokedEpochRevertsWhenNotRevoked() public {
        _registerDefault();
        vm.expectRevert(LeaseRegistry.LeaseNotRevoked.selector);
        registry.closeRevokedEpoch(LEASE_ID, ROOT_0, 3, keccak256("receipt-3"));
    }

    function testCloseRevokedEpochRevertsForUnauthorizedCaller() public {
        _registerDefault();
        registry.revokeLease(LEASE_ID, keccak256("EMERGENCY_STOP"));
        vm.prank(address(0xDEAD));
        vm.expectRevert(LeaseRegistry.Unauthorized.selector);
        registry.closeRevokedEpoch(LEASE_ID, ROOT_0, 3, keccak256("receipt-3"));
    }
}
