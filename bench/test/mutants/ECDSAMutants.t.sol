// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

// Mutation ledger for the gate. Every contract here is a deliberately BROKEN verifier.
// Expected: each one FAILS at least the gate cases listed. Run with:
//   forge test --match-path 'bench/test/mutants/*'
// A mutant whose expected cases PASS means the gate has a hole.

import {ECDSAk1Bench} from "../ECDSAk1.t.sol";
import {IPQVerifier} from "../../src/IPQVerifier.sol";

/// M1 accept-all. Expect: G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 fail.
contract M1AcceptAll is IPQVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) { return IPQVerifier.verify.selector; }
}

/// M2 drops the high-s check. Expect: G9 fails.
contract M2NoLowS is IPQVerifier {
    function verify(bytes calldata pk, bytes32 d, bytes calldata sig) external pure returns (bytes4) {
        if (pk.length != 64 || sig.length != 65) return 0xffffffff;
        address got = ecrecover(d, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64]));
        return got != address(0) && got == address(uint160(uint256(keccak256(pk)))) ? IPQVerifier.verify.selector : bytes4(0xffffffff);
    }
}

/// M3 ignores which key: accepts any recoverable sig. Expect: G4 fails (and G7 zero-pk).
contract M3AnyKey is IPQVerifier {
    function verify(bytes calldata pk, bytes32 d, bytes calldata sig) external pure returns (bytes4) {
        if (pk.length != 64 || sig.length != 65) return 0xffffffff;
        return ecrecover(d, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64])) != address(0) ? IPQVerifier.verify.selector : bytes4(0xffffffff);
    }
}

contract Mutant_M1_AcceptAll is ECDSAk1Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return new M1AcceptAll(); }
}
contract Mutant_M2_NoLowS is ECDSAk1Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return new M2NoLowS(); }
}
/// M4 returns bool true (0x..01) instead of the magic value. Expect: G1 fails (a non-7913 verifier is rejected, not trusted).
contract M4BoolTrue {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) { return true; }
}

contract Mutant_M3_AnyKey is ECDSAk1Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return new M3AnyKey(); }
}
contract Mutant_M4_BoolTrue is ECDSAk1Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new M4BoolTrue())); }
}
