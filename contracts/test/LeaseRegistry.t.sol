// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {LeaseRegistry} from "../src/LeaseRegistry.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
}

contract LeaseRegistryTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    LeaseRegistry private registry;

    bytes32 private constant LEASE_ID = keccak256("lease-001");
    bytes32 private constant LEASE_HASH = keccak256("lease-canonical-json");
    bytes32 private constant TEMPLATE_HASH = keccak256("workspace-template-v1");
    bytes32 private constant ROOT_0 = keccak256("merkle-root-epoch-0");
    bytes32 private constant ROOT_1 = keccak256("merkle-root-epoch-1");
    bytes32 private constant REASON_TIMEOUT = keccak256("HEARTBEAT_TIMEOUT");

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

    function testRegisterAndIsActive() public {
        assert(!registry.isActive(LEASE_ID));
        _registerDefault();
        assert(registry.isActive(LEASE_ID));

        LeaseRegistry.LeaseState memory st = registry.getLease(LEASE_ID);
        assert(st.exists);
        assert(st.leaseHash == LEASE_HASH);
        assert(st.workspaceTemplateHash == TEMPLATE_HASH);
        assert(st.heartbeatInterval == 60);
        assert(st.gracePeriod == 15);
        assert(st.epochCount == 0);
    }

    function testAnchorEpochMonotonicAndPrevRoot() public {
        _registerDefault();

        vm.warp(block.timestamp + 30);
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 5, 1);

        vm.warp(block.timestamp + 45);
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 12, 2);

        assert(registry.getEpochCount(LEASE_ID) == 2);
        LeaseRegistry.EpochRecord memory ep1 = registry.getEpoch(LEASE_ID, 1);
        assert(ep1.epochIndex == 1);
        assert(ep1.merkleRoot == ROOT_1);
        assert(ep1.prevRoot == ROOT_0);
        assert(ep1.receiptCount == 12);
        assert(ep1.heartbeatSeq == 2);
        assert(registry.isActive(LEASE_ID));
    }

    function testAnchorEpochRevertsOnBadIndex() public {
        _registerDefault();
        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.NonMonotonicEpochIndex.selector, uint64(0), uint64(1))
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_0, bytes32(0), 3, 0);
    }

    function testAnchorEpochRevertsOnBadPrevRoot() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 3, 0);

        bytes32 wrongPrev = keccak256("wrong-prev");
        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.PrevRootMismatch.selector, ROOT_0, wrongPrev)
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, wrongPrev, 5, 1);
    }

    function testAnchorEpochRevertsOnReceiptCountRegression() public {
        _registerDefault();
        registry.anchorEpoch(LEASE_ID, 0, ROOT_0, bytes32(0), 10, 1);

        vm.expectRevert(
            abi.encodeWithSelector(LeaseRegistry.ReceiptCountRegression.selector, uint64(10), uint64(9))
        );
        registry.anchorEpoch(LEASE_ID, 1, ROOT_1, ROOT_0, 9, 2);
    }

    function testOwnerCanRevokeImmediately() public {
        _registerDefault();
        assert(registry.isActive(LEASE_ID));

        registry.revokeLease(LEASE_ID, keccak256("MANUAL_REVOKE"));
        assert(!registry.isActive(LEASE_ID));

        LeaseRegistry.LeaseState memory st = registry.getLease(LEASE_ID);
        assert(st.revoked);
        assert(st.revocationReasonHash == keccak256("MANUAL_REVOKE"));
    }

    function testNonOwnerCannotRevokeWhileLive() public {
        _registerDefault();
        address outsider = address(0xBEEF);

        vm.warp(block.timestamp + 75); // exactly at boundary: still live
        assert(registry.isActive(LEASE_ID));

        vm.prank(outsider);
        vm.expectRevert(LeaseRegistry.LivenessWindowNotExpired.selector);
        registry.revokeLease(LEASE_ID, REASON_TIMEOUT);
    }

    function testPermissionlessRevokeAfterLivenessWindow() public {
        _registerDefault();
        address outsider = address(0xBEEF);

        // Exceed heartbeatInterval (60) + gracePeriod (15) = 75s
        vm.warp(block.timestamp + 76);
        assert(!registry.isActive(LEASE_ID));

        // Anyone can finalize revocation on-chain once liveness window expires
        vm.prank(outsider);
        registry.revokeLease(LEASE_ID, REASON_TIMEOUT);

        LeaseRegistry.LeaseState memory st = registry.getLease(LEASE_ID);
        assert(st.revoked);
        assert(st.revocationReasonHash == REASON_TIMEOUT);
        assert(!registry.isActive(LEASE_ID));
    }

    function testIsActiveReturnsFalseAfterExpiry() public {
        _registerDefault();
        vm.warp(block.timestamp + 3601);
        assert(!registry.isActive(LEASE_ID));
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
}
