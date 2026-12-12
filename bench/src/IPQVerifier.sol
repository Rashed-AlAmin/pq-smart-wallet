// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// ERC-7913 signature verifier interface, used by every scheme in PQ-Bench.
/// It has the same selector and return convention as ZKNox's ISigVerifier.verify, so their verifiers plug in
/// directly with no adapter hop, keeping the per-scheme call overhead identical to the ECDSA baseline.
/// MUST return IPQVerifier.verify.selector if valid. Returns 0xffffffff, or reverts, otherwise.
interface IPQVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

library PQVerifierResult {
    bytes4 internal constant MAGIC = IPQVerifier.verify.selector;

    /// True only if the call succeeded and returned exactly the ABI-encoded magic value.
    function isValid(bool success, bytes memory ret) internal pure returns (bool) {
        return success && ret.length == 32 && bytes32(ret) == bytes32(MAGIC);
    }
}
