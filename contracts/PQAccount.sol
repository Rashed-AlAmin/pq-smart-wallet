// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IPQVerifier, PQVerifierResult} from "../bench/src/IPQVerifier.sol";

/// Minimal ERC-4337 v0.7 account. It is identical for every scheme except the verifier address and key.
/// BENCH ACCOUNT ONLY: no verifier allow-list or codehash pin, key in plain storage slot 0; NOT a 7702 delegate.
/// RESEARCH DEMO, NOT AUDITED.
/// The signature covers userOpHash, which already binds the chainId and the EntryPoint (gate case A5).
/// Any verifier failure, false result or revert, becomes SIG_VALIDATION_FAILED and never a revert (gate case A3).
contract PQAccount is BaseAccount {
    IEntryPoint private immutable _entryPoint;
    IPQVerifier public immutable verifier;
    bytes public publicKey;

    constructor(IEntryPoint ep, IPQVerifier v, bytes memory pk) {
        _entryPoint = ep;
        verifier = v;
        publicKey = pk;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256)
    {
        // Low-level staticcall: a revert, a wrong-length return or a non-magic value all become a failure, never a revert.
        (bool success, bytes memory ret) = address(verifier).staticcall(
            abi.encodeCall(IPQVerifier.verify, (publicKey, userOpHash, userOp.signature))
        );
        return PQVerifierResult.isValid(success, ret) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    function execute(address dest, uint256 value, bytes calldata data) external {
        _requireFromEntryPoint();
        (bool ok, bytes memory ret) = dest.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    receive() external payable {}
}
