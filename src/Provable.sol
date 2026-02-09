// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Verifier} from "./abstracts/Verifier.sol";
import {IProvable} from "./interfaces/IProvable.sol";

/// @title Provable
/// @author Athen Traverne <athen@aetherionresearch.com>
/// @dev Stores security reports indexed by contract codehash with IPFS references
/// @notice On-chain registry for smart contract security audits with EIP-712 signed attestations
contract Provable is IProvable, Verifier {
    bytes32 constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 constant REPORT_TYPEHASH =
        keccak256("Report(bytes32 codehash,address verifier,uint64 timestamp,uint8 securityRating,string ipfsCid)");

    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(bytes32 codehash => Report report) private reports;

    constructor(address _owner, string memory name, string memory version) Verifier(_owner) {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)
            )
        );
    }

    /// @inheritdoc IProvable
    function submitReport(Report calldata report, bytes calldata signature) external {
        require(!isVerified(report.codehash), "Provable: Already verified");
        _verifySignature(report, signature);

        reports[report.codehash] = report;

        emit ReportSubmitted(report.codehash, report.timestamp);
    }

    /// @inheritdoc IProvable
    function isVerified(bytes32 codehash) public view returns (bool) {
        return reports[codehash].timestamp != 0;
    }

    /// @inheritdoc IProvable
    function isVerified(address target) external view returns (bool) {
        bytes32 codehash = target.codehash;
        return isVerified(codehash);
    }

    /// @inheritdoc IProvable
    function getReport(bytes32 codehash) public view returns (Report memory) {
        Report memory report = reports[codehash];
        require(report.timestamp != 0);

        return report;
    }

    /// @inheritdoc IProvable
    function getReport(address target) external view returns (Report memory) {
        bytes32 codehash = target.codehash;
        return getReport(codehash);
    }

    /// @dev inline yul-asm used for gas optimization
    function _verifySignature(Report calldata report, bytes memory signature) internal view {
        bytes32 structHash = _structKeccak(report);
        bytes32 domainSep = DOMAIN_SEPARATOR;
        bytes32 digest;

        assembly ("memory-safe") {
            // get pointer to free memory
            let ptr := mload(0x40)

            // 0x1901 is the standard EIP-712 prefix: "\x19\x01"
            // Store it left-aligned in the word
            mstore(ptr, 0x1901000000000000000000000000000000000000000000000000000000000000)

            // store the domain separator immediately after the prefix (at offset 0x02)
            mstore(add(ptr, 0x02), domainSep)

            // store the struct hash of `report` after the domain separator (at offset 0x22)
            mstore(add(ptr, 0x22), structHash)

            // compute keccak256 over the full concatenation:
            // 2 bytes prefix + 32 bytes domain separator + 32 bytes struct hash = 66 bytes (0x42)
            digest := keccak256(ptr, 0x42)
        }

        uint8 v;
        bytes32 r;
        bytes32 s;

        assembly ("memory-safe") {
            // signatures are 65 bytes: r (32) | s (32) | v (1)
            // calldata layout for memory:
            // signature: pointer to length, then 65 bytes data
            r := mload(add(signature, 0x20)) // bytes 0x20..0x40 -> r
            s := mload(add(signature, 0x40)) // bytes 0x40..0x60 -> s
            v := byte(0, mload(add(signature, 0x60))) // first byte of last 32 -> v
        }

        if (v < 27) v += 27;

        address signer = ecrecover(digest, v, r, s);
        require(isSigner(signer), "Provable: Invalid signature");
    }

    /// @dev inline yul-asm used for gas optimization
    function _structKeccak(Report calldata report) internal pure returns (bytes32 hash) {
        bytes32 typeHash = REPORT_TYPEHASH;

        assembly ("memory-safe") {
            // ptr points to free memory
            let ptr := mload(0x40)

            // store REPORT_TYPEHASH at 0x00
            mstore(ptr, typeHash)

            // Load report fields from calldata
            // Struct layout in calldata:
            // offset 0x00: codehash (bytes32)
            // offset 0x20: verifier (address - right-aligned in 32 bytes)
            // offset 0x40: timestamp (uint64 - right-aligned in 32 bytes)
            // offset 0x60: securityRating (uint8 - right-aligned in 32 bytes)
            // offset 0x80: ipfsCid offset pointer (uint256)

            // report.codehash (bytes32) - offset 0x00
            calldatacopy(add(ptr, 0x20), report, 0x20)

            // report.verifier (address) - offset 0x20
            calldatacopy(add(ptr, 0x40), add(report, 0x20), 0x20)

            // report.timestamp (uint64) - offset 0x40
            calldatacopy(add(ptr, 0x60), add(report, 0x40), 0x20)

            // report.securityRating (uint8) - offset 0x60
            calldatacopy(add(ptr, 0x80), add(report, 0x60), 0x20)

            // Hash the ipfsCid string inline
            // ipfsCid offset pointer is at offset 0x80 in the Report struct
            let ipfsCidOffset := calldataload(add(report, 0x80))
            // The actual string data starts at report + ipfsCidOffset
            // First 32 bytes at that location contain the length
            let ipfsCidPtr := add(report, ipfsCidOffset)
            let ipfsCidLen := calldataload(ipfsCidPtr)

            // Copy ipfsCid string to memory for hashing
            let hashPtr := add(ptr, 0xc0)
            calldatacopy(hashPtr, add(ipfsCidPtr, 0x20), ipfsCidLen)

            // Hash the ipfsCid string
            let ipfsHash := keccak256(hashPtr, ipfsCidLen)

            // Store the hash at offset 0xa0
            mstore(add(ptr, 0xa0), ipfsHash)

            // compute keccak256 over 6 slots = 6 * 32 = 0xc0 bytes
            hash := keccak256(ptr, 0xc0)
        }
    }
}
