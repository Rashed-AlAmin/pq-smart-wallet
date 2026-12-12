// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {MLDSA44Bench} from "./MLDSA44.t.sol";
import {IPQVerifier} from "../src/IPQVerifier.sol";
import {ZKNOX_ethdilithium} from "ETHDILITHIUM/ZKNOX_ethdilithium.sol";

/// ETHDilithium: ML-DSA-44 with Keccak-PRNG in place of SHAKE (not FIPS 204), ZKNox, MIT. Same key and signature
/// shape as ML-DSA-44, so it reuses that bench. Its KAT is weaker: one upstream-generated vector, because no
/// independent implementation of this variant exists.
contract ETHDilithiumBench is MLDSA44Bench {
    function scheme() internal pure override returns (string memory) {
        return "ethdilithium";
    }

    function _version() internal pure override returns (string memory) {
        return "ethdilithium";
    }

    function _deployVerifier() internal virtual override returns (IPQVerifier) {
        return IPQVerifier(address(new ZKNOX_ethdilithium()));
    }

    function _runKAT() internal override returns (bool) {
        _assertKat("lib/ETHDILITHIUM", 1, 1);
        return true;
    }
}
