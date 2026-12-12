// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// ERC-7913-shaped verifier interface used by every adapter in PQ-Bench.
/// Adapters decode inputs only; they contain no cryptography.
interface IPQVerifier {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external view returns (bool);
}
