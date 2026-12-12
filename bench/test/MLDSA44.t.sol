// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {SchemeBench} from "./SchemeBench.sol";
import {IPQVerifier} from "../src/IPQVerifier.sol";
import {ZKNOX_dilithium} from "ETHDILITHIUM/ZKNOX_dilithium.sol";

/// ML-DSA-44 (FIPS 204), ZKNox ETHDILITHIUM, MIT, pinned at lib/ETHDILITHIUM. Used as-is through ERC-7913.
/// Key = EXPANDED public key (A-hat in NTT form, tr, t1 in NTT form), 22,400 B, stored once via SSTORE2 setKey.
/// The account stores the 20-byte pointer. Every verify reads and ABI-decodes the whole expanded key, which is
/// included in the verify gas. Signatures come from the pinned upstream Python reference via ffi
/// (bench/vectors/mldsa_signer.py), deterministic, empty context.
/// Run with: FOUNDRY_PROFILE=bench forge test --match-contract '^MLDSA44Bench$' -j 1
contract MLDSA44Bench is SchemeBench {
    uint256 internal setupGas;
    uint256 internal pkMaterial;

    function scheme() internal pure virtual override returns (string memory) {
        return "mldsa-44";
    }

    function _version() internal pure virtual returns (string memory) {
        return "mldsa44";
    }

    function _deployVerifier() internal virtual override returns (IPQVerifier) {
        return IPQVerifier(address(new ZKNOX_dilithium()));
    }

    function _ffi(string memory cmd, uint256 i, bytes32 digest, bool withDigest) internal returns (bytes memory) {
        return _signer("bench/vectors/mldsa_signer.py", _version(), cmd, i, digest, withDigest);
    }

    function _loadFixtures() internal virtual override {
        for (uint256 i; i < N; i++) {
            bytes memory pkExpanded = _ffi("pk", i, 0, false);
            pkMaterial = pkExpanded.length;
            uint256 g0 = gasleft();
            bytes memory pointer = ZKNOX_dilithium(address(verifier)).setKey(pkExpanded);
            if (i == 0) setupGas = g0 - gasleft();
            pks.push(pointer);
            sig0.push(_signDigest(i, D0));
            sig1.push(_signDigest(i, D1));
        }
    }

    function _signDigest(uint256 i, bytes32 digest) internal override returns (bytes memory) {
        return _ffi("sign", i, digest, true);
    }

    function _setupGasPerKey() internal view override returns (uint256) {
        return setupGas;
    }

    function _pkMaterialBytes() internal view override returns (uint256) {
        return pkMaterial;
    }

    function _runKAT() internal virtual override returns (bool) {
        _assertKat("lib/ETHDILITHIUM", 3, 24);
        return true;
    }

    /// G9: FIPS 204 hint encoding is canonical. The index bytes past the last used hint position (h[count..omega-1])
    /// MUST be zero (HintBitUnpack). Set the last unused index byte to non-zero. The resulting encoding is not
    /// canonical and must be rejected; accepting it would make signatures malleable.
    function _runMalleability() internal view override returns (bool) {
        uint256 hOff = 2336; // c~ (32) || z (2304) || h (omega 80 + k 4 = 84)
        for (uint256 i; i < N; i++) {
            bytes memory alt = bytes.concat(sig0[i]);
            uint256 count = uint8(alt[hOff + 80 + 3]); // cumulative hint count after the last row
            assertLt(count, 80, "G9 setup: no unused hint slot");
            alt[hOff + 79] = 0x01;
            assertFalse(_check(pks[i], D0, alt), "G9 non-canonical hint padding accepted");
        }
        return true;
    }
}
