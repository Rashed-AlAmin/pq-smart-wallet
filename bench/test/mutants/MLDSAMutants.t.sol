// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

// Mutation ledger, ML-DSA-44. Wrappers around the REAL ZKNox verifier (so setKey works) with a broken verify.

import {MLDSA44Bench} from "../MLDSA44.t.sol";
import {IPQVerifier} from "../../src/IPQVerifier.sol";
import {ZKNOX_dilithium} from "ETHDILITHIUM/ZKNOX_dilithium.sol";

contract D1AcceptAll {
    ZKNOX_dilithium internal immutable real = new ZKNOX_dilithium();
    function setKey(bytes memory pk) external returns (bytes memory) { return real.setKey(pk); }
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) { return IPQVerifier.verify.selector; }
}

contract D2FixedKey {
    ZKNOX_dilithium internal immutable real = new ZKNOX_dilithium();
    bytes internal first;
    function setKey(bytes memory pk) external returns (bytes memory p) { p = real.setKey(pk); if (first.length == 0) first = p; }
    function verify(bytes calldata, bytes32 d, bytes calldata s) external view returns (bytes4) { return real.verify(first, d, s); }
}

contract Mutant_D1_AcceptAll is MLDSA44Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new D1AcceptAll())); }
}

contract Mutant_D2_FixedKey is MLDSA44Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new D2FixedKey())); }
}
