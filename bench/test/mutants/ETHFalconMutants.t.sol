// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

// Mutation ledger, ETHFALCON. Wrappers around the REAL ZKNox verifier (so setKey works) with a broken verify.
// Run: FOUNDRY_PROFILE=bench forge test --match-path 'bench/test/mutants/ETHFalconMutants.t.sol' --no-match-test gas_report -j 1

import {ETHFalconBench} from "../ETHFalcon.t.sol";
import {IPQVerifier} from "../../src/IPQVerifier.sol";
import {ZKNOX_ethfalcon} from "ETHFALCON/ZKNOX_ethfalcon.sol";

abstract contract Wrapped {
    ZKNOX_ethfalcon internal immutable real = new ZKNOX_ethfalcon();
    function setKey(bytes memory pk) external returns (bytes memory) { return real.setKey(pk); }
}

/// EF1 accept-all.
contract EF1AcceptAll is Wrapped {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) { return IPQVerifier.verify.selector; }
}

/// EF2 ignores the given key: always checks against the first key ever registered.
contract EF2FixedKey is Wrapped {
    bytes internal first;
    function setKey2(bytes memory pk) external returns (bytes memory p) { p = real.setKey(pk); if (first.length == 0) first = p; }
    function verify(bytes calldata, bytes32 d, bytes calldata s) external view returns (bytes4) { return real.verify(first, d, s); }
}

/// EF3 swallows reverts as success: any input that makes the real verifier revert is accepted.
contract EF3RevertIsValid is Wrapped {
    function verify(bytes calldata k, bytes32 d, bytes calldata s) external view returns (bytes4) {
        try real.verify(k, d, s) returns (bytes4 r) { return r; } catch { return IPQVerifier.verify.selector; }
    }
}

contract Mutant_EF1_AcceptAll is ETHFalconBench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new EF1AcceptAll())); }
}

contract Mutant_EF2_FixedKey is ETHFalconBench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new EF2FixedKey())); }
    function _loadFixtures() internal override {
        // register key 0 first via setKey2 so it becomes the fixed key, then load normally
        EF2FixedKey(address(verifier)).setKey2(_ffi("pk", 0, 0, false));
        super._loadFixtures();
    }
}

contract Mutant_EF3_RevertIsValid is ETHFalconBench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new EF3RevertIsValid())); }
}

// ---- NIST Falcon-512: same mutants around the real ZKNOX_falcon ----
import {Falcon512Bench} from "../Falcon512.t.sol";
import {ZKNOX_falcon} from "ETHFALCON/ZKNOX_falcon.sol";

contract F1AcceptAll {
    ZKNOX_falcon internal immutable real = new ZKNOX_falcon();
    function setKey(bytes memory pk) external returns (bytes memory) { return real.setKey(pk); }
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) { return IPQVerifier.verify.selector; }
}

contract F2FixedKey {
    ZKNOX_falcon internal immutable real = new ZKNOX_falcon();
    bytes internal first;
    function setKey(bytes memory pk) external returns (bytes memory p) { p = real.setKey(pk); if (first.length == 0) first = p; }
    function verify(bytes calldata, bytes32 d, bytes calldata s) external view returns (bytes4) { return real.verify(first, d, s); }
}

contract Mutant_F1_AcceptAll is Falcon512Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new F1AcceptAll())); }
}

contract Mutant_F2_FixedKey is Falcon512Bench {
    function _deployVerifier() internal override returns (IPQVerifier) { return IPQVerifier(address(new F2FixedKey())); }
}
