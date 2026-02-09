// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Provable} from "../src/Provable.sol";
import {IProvable} from "../src/interfaces/IProvable.sol";

contract ProvableTest is Test {
    Provable public provable;

    address owner;
    uint256 ownerPrivateKey;

    address signer1;
    uint256 signer1PrivateKey;

    address signer2;
    uint256 signer2PrivateKey;

    address unauthorizedSigner;
    uint256 unauthorizedPrivateKey;

    address user;

    bytes32 constant MOCK_CODEHASH = keccak256("MOCK_CONTRACT_BYTECODE");
    string constant MOCK_IPFS_CID = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

    bytes32 constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 constant REPORT_TYPEHASH =
        keccak256("Report(bytes32 codehash,address verifier,uint64 timestamp,uint8 securityRating,string ipfsCid)");

    function setUp() public {
        // Setup accounts
        ownerPrivateKey = 0xA11CE;
        owner = vm.addr(ownerPrivateKey);

        signer1PrivateKey = 0xB0B;
        signer1 = vm.addr(signer1PrivateKey);

        signer2PrivateKey = 0xCA7;
        signer2 = vm.addr(signer2PrivateKey);

        unauthorizedPrivateKey = 0xBAD;
        unauthorizedSigner = vm.addr(unauthorizedPrivateKey);

        user = makeAddr("user");

        // Deploy contract
        vm.prank(owner);
        provable = new Provable(owner, "Provable", "1");

        // Add authorized signers
        vm.startPrank(owner);
        provable.addSigner(signer1);
        provable.addSigner(signer2);
        vm.stopPrank();
    }

    /*//////////////////////////////////////////////////////////////
                            DEPLOYMENT TESTS
    //////////////////////////////////////////////////////////////*/

    function test_Deployment() public view {
        assertEq(provable.owner(), owner);
        assertTrue(provable.isSigner(signer1));
        assertTrue(provable.isSigner(signer2));
        assertFalse(provable.isSigner(unauthorizedSigner));
    }

    function test_DomainSeparator() public view {
        bytes32 expectedDomain = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("Provable")),
                keccak256(bytes("1")),
                block.chainid,
                address(provable)
            )
        );

        assertEq(provable.DOMAIN_SEPARATOR(), expectedDomain);
    }

    /*//////////////////////////////////////////////////////////////
                        SIGNER MANAGEMENT TESTS
    //////////////////////////////////////////////////////////////*/

    function test_AddSigner() public {
        address newSigner = makeAddr("newSigner");
        assertFalse(provable.isSigner(newSigner));

        vm.prank(owner);
        vm.expectEmit(true, false, false, false);
        emit SignerAdded(newSigner);
        provable.addSigner(newSigner);

        assertTrue(provable.isSigner(newSigner));
    }

    function test_AddSigner_RevertIfNotOwner() public {
        address newSigner = makeAddr("newSigner");

        vm.prank(user);
        vm.expectRevert("UNAUTHORIZED");
        provable.addSigner(newSigner);
    }

    function test_AddSigner_SilentIfAlreadyExists() public {
        vm.prank(owner);
        provable.addSigner(signer1); // Already exists, should not emit

        assertTrue(provable.isSigner(signer1));
    }

    function test_AddSigner_SilentIfZeroAddress() public {
        vm.prank(owner);
        provable.addSigner(address(0)); // Should silently return

        assertFalse(provable.isSigner(address(0)));
    }

    function test_RemoveSigner() public {
        assertTrue(provable.isSigner(signer1));

        vm.prank(owner);
        vm.expectEmit(true, false, false, false);
        emit SignerRemoved(signer1);
        provable.rmSigner(signer1);

        assertFalse(provable.isSigner(signer1));
    }

    function test_RemoveSigner_RevertIfNotOwner() public {
        vm.prank(user);
        vm.expectRevert("UNAUTHORIZED");
        provable.rmSigner(signer1);
    }

    function test_RemoveSigner_SilentIfNotExists() public {
        address nonSigner = makeAddr("nonSigner");

        vm.prank(owner);
        provable.rmSigner(nonSigner); // Should silently return

        assertFalse(provable.isSigner(nonSigner));
    }

    function test_RemoveSigner_SilentIfZeroAddress() public {
        vm.prank(owner);
        provable.rmSigner(address(0)); // Should silently return

        assertFalse(provable.isSigner(address(0)));
    }

    /*//////////////////////////////////////////////////////////////
                        SIGNATURE CREATION HELPERS
    //////////////////////////////////////////////////////////////*/

    function _createReport(
        bytes32 codehash,
        address verifier,
        uint64 timestamp,
        uint8 securityRating,
        string memory ipfsCid
    ) internal pure returns (IProvable.Report memory) {
        return IProvable.Report({
            codehash: codehash,
            verifier: verifier,
            timestamp: timestamp,
            securityRating: securityRating,
            ipfsCid: ipfsCid
        });
    }

    function _hashReport(IProvable.Report memory report) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                REPORT_TYPEHASH,
                report.codehash,
                report.verifier,
                report.timestamp,
                report.securityRating,
                keccak256(bytes(report.ipfsCid))
            )
        );
    }

    function _signReport(IProvable.Report memory report, uint256 privateKey) internal view returns (bytes memory) {
        bytes32 structHash = _hashReport(report);
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", provable.DOMAIN_SEPARATOR(), structHash));

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    /*//////////////////////////////////////////////////////////////
                        SUBMIT REPORT TESTS
    //////////////////////////////////////////////////////////////*/

    function test_SubmitReport_Success() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        assertFalse(provable.isVerified(MOCK_CODEHASH));

        vm.expectEmit(true, true, false, false);
        emit ReportSubmitted(MOCK_CODEHASH, uint64(block.timestamp));

        vm.prank(user);
        provable.submitReport(report, signature);

        assertTrue(provable.isVerified(MOCK_CODEHASH));

        IProvable.Report memory storedReport = provable.getReport(MOCK_CODEHASH);
        assertEq(storedReport.codehash, report.codehash);
        assertEq(storedReport.verifier, report.verifier);
        assertEq(storedReport.timestamp, report.timestamp);
        assertEq(storedReport.securityRating, report.securityRating);
        assertEq(storedReport.ipfsCid, report.ipfsCid);
    }

    function test_SubmitReport_WithDifferentSigner() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer2, uint64(block.timestamp), 75, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer2PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        assertTrue(provable.isVerified(MOCK_CODEHASH));
    }

    function test_SubmitReport_RevertIfAlreadyVerified() public {
        IProvable.Report memory report1 =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature1 = _signReport(report1, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report1, signature1);

        // Try to submit again
        IProvable.Report memory report2 =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp + 100), 90, "QmDifferentHash");

        bytes memory signature2 = _signReport(report2, signer1PrivateKey);

        vm.prank(user);
        vm.expectRevert("Provable: Already verified");
        provable.submitReport(report2, signature2);
    }

    function test_SubmitReport_RevertIfInvalidSignature() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, unauthorizedSigner, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, unauthorizedPrivateKey);

        vm.prank(user);
        vm.expectRevert("Provable: Invalid signature");
        provable.submitReport(report, signature);
    }

    function test_SubmitReport_RevertIfSignatureMismatch() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        // Sign with signer2 but claim it's from signer1
        bytes memory signature = _signReport(report, signer2PrivateKey);

        // Modify report after signing
        report.securityRating = 90;

        vm.prank(user);
        vm.expectRevert("Provable: Invalid signature");
        provable.submitReport(report, signature);
    }

    function test_SubmitReport_DifferentCodehashes() public {
        bytes32 codehash1 = keccak256("CONTRACT_1");
        bytes32 codehash2 = keccak256("CONTRACT_2");

        IProvable.Report memory report1 = _createReport(codehash1, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        IProvable.Report memory report2 =
            _createReport(codehash2, signer1, uint64(block.timestamp + 10), 70, "QmDifferentReport");

        bytes memory sig1 = _signReport(report1, signer1PrivateKey);
        bytes memory sig2 = _signReport(report2, signer1PrivateKey);

        vm.startPrank(user);
        provable.submitReport(report1, sig1);
        provable.submitReport(report2, sig2);
        vm.stopPrank();

        assertTrue(provable.isVerified(codehash1));
        assertTrue(provable.isVerified(codehash2));

        assertEq(provable.getReport(codehash1).securityRating, 85);
        assertEq(provable.getReport(codehash2).securityRating, 70);
    }

    /*//////////////////////////////////////////////////////////////
                    SIGNATURE EDGE CASE TESTS
    //////////////////////////////////////////////////////////////*/

    function test_Signature_DifferentTimestamps() public {
        uint64 timestamp1 = uint64(block.timestamp);
        uint64 timestamp2 = uint64(block.timestamp + 1000);

        IProvable.Report memory report1 = _createReport(keccak256("CONTRACT_1"), signer1, timestamp1, 85, MOCK_IPFS_CID);

        IProvable.Report memory report2 = _createReport(keccak256("CONTRACT_2"), signer1, timestamp2, 85, MOCK_IPFS_CID);

        bytes memory sig1 = _signReport(report1, signer1PrivateKey);
        bytes memory sig2 = _signReport(report2, signer1PrivateKey);

        // Signatures should be different
        assertFalse(keccak256(sig1) == keccak256(sig2));

        vm.startPrank(user);
        provable.submitReport(report1, sig1);
        provable.submitReport(report2, sig2);
        vm.stopPrank();
    }

    function test_Signature_DifferentIPFSCids() public {
        IProvable.Report memory report1 =
            _createReport(keccak256("CONTRACT_1"), signer1, uint64(block.timestamp), 85, "QmHash1");

        IProvable.Report memory report2 =
            _createReport(keccak256("CONTRACT_2"), signer1, uint64(block.timestamp), 85, "QmHash2");

        bytes memory sig1 = _signReport(report1, signer1PrivateKey);
        bytes memory sig2 = _signReport(report2, signer1PrivateKey);

        // Signatures should be different
        assertFalse(keccak256(sig1) == keccak256(sig2));

        vm.startPrank(user);
        provable.submitReport(report1, sig1);
        provable.submitReport(report2, sig2);
        vm.stopPrank();

        assertEq(provable.getReport(keccak256("CONTRACT_1")).ipfsCid, "QmHash1");
        assertEq(provable.getReport(keccak256("CONTRACT_2")).ipfsCid, "QmHash2");
    }

    function test_Signature_DifferentSecurityRatings() public {
        IProvable.Report memory report1 =
            _createReport(keccak256("CONTRACT_1"), signer1, uint64(block.timestamp), 100, MOCK_IPFS_CID);

        IProvable.Report memory report2 =
            _createReport(keccak256("CONTRACT_2"), signer1, uint64(block.timestamp), 0, MOCK_IPFS_CID);

        bytes memory sig1 = _signReport(report1, signer1PrivateKey);
        bytes memory sig2 = _signReport(report2, signer1PrivateKey);

        vm.startPrank(user);
        provable.submitReport(report1, sig1);
        provable.submitReport(report2, sig2);
        vm.stopPrank();

        assertEq(provable.getReport(keccak256("CONTRACT_1")).securityRating, 100);
        assertEq(provable.getReport(keccak256("CONTRACT_2")).securityRating, 0);
    }

    function test_Signature_ReplayProtection_CrossChain() public {
        // This test verifies that the domain separator includes chainId
        // preventing cross-chain replay attacks

        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        // Submit on current chain
        vm.prank(user);
        provable.submitReport(report, signature);

        // Simulate different chain by changing chainid
        vm.chainId(999);

        // Deploy new contract on different chain
        vm.prank(owner);
        Provable provable2 = new Provable(owner, "Provable", "1");
        vm.prank(owner);
        provable2.addSigner(signer1);

        // Domain separator should be different
        assertFalse(provable.DOMAIN_SEPARATOR() == provable2.DOMAIN_SEPARATOR());

        // Old signature should fail on new chain
        vm.prank(user);
        vm.expectRevert("Provable: Invalid signature");
        provable2.submitReport(report, signature);
    }

    function test_Signature_MalformedSignature_TooShort() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory badSignature = new bytes(32); // Too short (should be 65)

        vm.prank(user);
        vm.expectRevert();
        provable.submitReport(report, badSignature);
    }

    function test_Signature_WrongSigner() public {
        IProvable.Report memory report = _createReport(
            MOCK_CODEHASH,
            signer1, // Claim it's from signer1
            uint64(block.timestamp),
            85,
            MOCK_IPFS_CID
        );

        // But sign with unauthorized key
        bytes memory signature = _signReport(report, unauthorizedPrivateKey);

        vm.prank(user);
        vm.expectRevert("Provable: Invalid signature");
        provable.submitReport(report, signature);
    }

    /*//////////////////////////////////////////////////////////////
                        IS VERIFIED TESTS
    //////////////////////////////////////////////////////////////*/

    function test_IsVerified_ByCodehash_False() public view {
        assertFalse(provable.isVerified(MOCK_CODEHASH));
    }

    function test_IsVerified_ByCodehash_True() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        assertTrue(provable.isVerified(MOCK_CODEHASH));
    }

    function test_IsVerified_ByAddress() public {
        // Deploy a mock contract to get real codehash
        MockContract mock = new MockContract();
        bytes32 codehash = address(mock).codehash;

        assertFalse(provable.isVerified(address(mock)));

        IProvable.Report memory report = _createReport(codehash, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        assertTrue(provable.isVerified(address(mock)));
    }

    /*//////////////////////////////////////////////////////////////
                        GET REPORT TESTS
    //////////////////////////////////////////////////////////////*/

    function test_GetReport_ByCodehash_Success() public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        IProvable.Report memory retrieved = provable.getReport(MOCK_CODEHASH);

        assertEq(retrieved.codehash, MOCK_CODEHASH);
        assertEq(retrieved.verifier, signer1);
        assertEq(retrieved.timestamp, uint64(block.timestamp));
        assertEq(retrieved.securityRating, 85);
        assertEq(retrieved.ipfsCid, MOCK_IPFS_CID);
    }

    function test_GetReport_ByCodehash_RevertIfNotFound() public {
        vm.expectRevert();
        provable.getReport(MOCK_CODEHASH);
    }

    function test_GetReport_ByAddress_Success() public {
        MockContract mock = new MockContract();
        bytes32 codehash = address(mock).codehash;

        IProvable.Report memory report = _createReport(codehash, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        IProvable.Report memory retrieved = provable.getReport(address(mock));

        assertEq(retrieved.codehash, codehash);
        assertEq(retrieved.verifier, signer1);
    }

    function test_GetReport_ByAddress_RevertIfNotFound() public {
        MockContract mock = new MockContract();

        vm.expectRevert();
        provable.getReport(address(mock));
    }

    /*//////////////////////////////////////////////////////////////
                        FUZZ TESTS
    //////////////////////////////////////////////////////////////*/

    function testFuzz_SubmitReport_DifferentRatings(uint8 rating) public {
        IProvable.Report memory report =
            _createReport(MOCK_CODEHASH, signer1, uint64(block.timestamp), rating, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        assertEq(provable.getReport(MOCK_CODEHASH).securityRating, rating);
    }

    function testFuzz_SubmitReport_DifferentTimestamps(uint64 timestamp) public {
        vm.assume(timestamp != 0); // Avoid collision with uninitialized check

        IProvable.Report memory report = _createReport(MOCK_CODEHASH, signer1, timestamp, 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        assertEq(provable.getReport(MOCK_CODEHASH).timestamp, timestamp);
    }

    function testFuzz_SubmitReport_DifferentCodehashes(bytes32 codehash) public {
        vm.assume(codehash != bytes32(0));

        IProvable.Report memory report = _createReport(codehash, signer1, uint64(block.timestamp), 85, MOCK_IPFS_CID);

        bytes memory signature = _signReport(report, signer1PrivateKey);

        vm.prank(user);
        provable.submitReport(report, signature);

        assertTrue(provable.isVerified(codehash));
        assertEq(provable.getReport(codehash).codehash, codehash);
    }

    // Events
    event ReportSubmitted(bytes32 indexed codehash, uint64 indexed timestamp);
    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);
}

// Mock contract for testing address-based functions
contract MockContract {
    uint256 public value = 42;

    function setValue(uint256 _value) external {
        value = _value;
    }
}
