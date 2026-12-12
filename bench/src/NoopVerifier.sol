// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./IPQVerifier.sol";

/// Overhead baseline: same call shape as a real verifier, does nothing.
/// PQ-Bench subtracts its measured cost from every verify_exec number.
contract NoopVerifier is IPQVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return IPQVerifier.verify.selector;
    }
}
