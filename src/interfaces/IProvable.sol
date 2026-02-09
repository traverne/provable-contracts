// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title IProvable
/// @author Athen Traverne <athen@aetherionresearch.com>
/// @notice Interface for on-chain smart contract security verification with cryptographically signed reports
/// @dev Reports are indexed by bytecode hash (codehash) and signed using EIP-712
interface IProvable {
    struct Report {
        bytes32 codehash; // slot 0: 32 bytes, fully fills slot
        address verifier; // slot 1: 20 bytes
        uint64 timestamp; // slot 1: 8 bytes → packed with address
        uint8 securityRating; // slot 1: 1 byte → packed with previous
        // 3 bytes left unused in slot 1 (minor unavoidable padding)
        string ipfsCid; // slot 2: pointer to dynamic data, actual string stored separately
    }

    /// @notice The EIP-712 domain separator for this contract
    function DOMAIN_SEPARATOR() external view returns (bytes32);

    /// @notice Submit a security audit report for a contract
    /// @param report The audit report containing codehash, verifier, timestamp, rating, and IPFS CID
    /// @param signature The EIP-712 signature from an authorized verifier
    function submitReport(Report calldata report, bytes calldata signature) external;

    /// @notice Check if a contract codehash has been verified
    /// @param codehash The keccak256 hash of the contract's bytecode
    /// @return True if a report exists for this codehash
    function isVerified(bytes32 codehash) external view returns (bool);

    /// @notice Check if a contract address has been verified
    /// @param target The address of the contract to check
    /// @return True if a report exists for this contract's codehash
    function isVerified(address target) external view returns (bool);

    /// @notice Get the report for a contract codehash
    /// @param codehash The keccak256 hash of the contract's bytecode
    /// @return The complete  report
    function getReport(bytes32 codehash) external view returns (Report memory);

    /// @notice Get the report for a contract address
    /// @param target The address of the contract
    /// @return The complete report
    function getReport(address target) external view returns (Report memory);

    /// @notice Emitted when a new audit report is submitted
    /// @param codehash The codehash that was verified
    /// @param timestamp The timestamp of the scan
    event ReportSubmitted(bytes32 indexed codehash, uint64 indexed timestamp);
}
