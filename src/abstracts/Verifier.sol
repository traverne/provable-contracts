// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Owned} from "solmate/auth/Owned.sol";

/// @title Verifier
/// @author Athen Traverne <athen@aetherionresearch.com>
/// @notice Abstract contract for managing public keys used for report submission
abstract contract Verifier is Owned {
    mapping(address => bool) private signers;

    constructor(address _owner) Owned(_owner) {}

    /// @notice Adds a new authorized signer
    /// @dev Only callable by the contract owner. Silently returns if signer already exists or is zero address
    /// @param _signer The address to authorize as a signer
    function addSigner(address _signer) external onlyOwner {
        if (signers[_signer] || _signer == address(0x00)) return;
        signers[_signer] = true;
        emit SignerAdded(_signer);
    }

    /// @notice Removes an authorized signer
    /// @dev Only callable by the contract owner. Silently returns if signer doesn't exist or is zero address
    /// @param _signer The address to revoke signing authorization from
    function rmSigner(address _signer) external onlyOwner {
        if (!signers[_signer] || _signer == address(0x00)) return;
        signers[_signer] = false;
        emit SignerRemoved(_signer);
    }

    /// @notice Check if an address is an authorized signer
    /// @param _signer The address to check
    /// @return True if the address is authorized to sign reports
    function isSigner(address _signer) public view returns (bool) {
        return signers[_signer];
    }

    /// @notice Emitted when a new signer is added
    /// @param signer The address that was authorized
    event SignerAdded(address indexed signer);

    /// @notice Emitted when a signer is removed
    /// @param signer The address that was deauthorized
    event SignerRemoved(address indexed signer);
}
