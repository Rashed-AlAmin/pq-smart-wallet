// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "../IPQVerifier.sol";

/// Baseline: secp256k1 ECDSA via the ecrecover precompile (0x01).
/// pk  = 64-byte uncompressed public key (x || y), so it is comparable to PQ public keys.
/// sig = 65 bytes r || s || v, v in {27, 28}. High-s is rejected (EIP-2 style, gate case G9).
contract ECDSAk1Adapter is IPQVerifier {
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external pure returns (bytes4) {
        return _verify(pk, digest, sig) ? IPQVerifier.verify.selector : bytes4(0xffffffff);
    }

    function _verify(bytes calldata pk, bytes32 digest, bytes calldata sig) private pure returns (bool) {
        if (pk.length != 64 || sig.length != 65) return false;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v != 27 && v != 28) return false;
        if (uint256(s) > HALF_N) return false;
        address expected = address(uint160(uint256(keccak256(pk))));
        if (expected == address(0)) return false;
        address got = ecrecover(digest, v, r, s);
        return got != address(0) && got == expected;
    }
}
