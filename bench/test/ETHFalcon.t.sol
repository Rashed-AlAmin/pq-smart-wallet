// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {SchemeBench} from "./SchemeBench.sol";
import {IPQVerifier} from "../src/IPQVerifier.sol";
import {ZKNOX_ethfalcon} from "ETHFALCON/ZKNOX_ethfalcon.sol";

/// ETHFALCON (Falcon-512 with Keccak-CTR hash-to-point), ZKNox, MIT, pinned at lib/ETHFALCON.
/// The verifier is used as-is (it is ERC-7913, so there is no adapter). The public key lives in an SSTORE2 pointer
/// created by setKey. The account stores the 20-byte pointer, and the verifier reads 1,089 bytes of code
/// from it on each verify, which is part of the measured cost.
/// Signatures come from the pinned upstream Python signer via ffi (bench/vectors/falcon_signer.py).
/// Run with: FOUNDRY_PROFILE=bench forge test --match-contract ETHFalconBench
contract ETHFalconBench is SchemeBench {
    uint256 internal constant Q = 12289;
    uint256 internal setupGas;
    uint256 internal pkMaterial;

    function scheme() internal pure virtual override returns (string memory) {
        return "ethfalcon";
    }

    function _version() internal pure virtual returns (string memory) {
        return "ethfalcon";
    }

    function _deployVerifier() internal virtual override returns (IPQVerifier) {
        return IPQVerifier(address(new ZKNOX_ethfalcon()));
    }

    function _ffi(string memory cmd, uint256 i, bytes32 digest, bool withDigest) internal returns (bytes memory) {
        string[] memory a = new string[](withDigest ? 7 : 6);
        a[0] = ".venv/bin/python";
        a[1] = "-I";
        a[2] = "bench/vectors/falcon_signer.py";
        a[3] = cmd;
        a[4] = _version();
        a[5] = vm.toString(i);
        if (withDigest) a[6] = vm.toString(digest);
        return vm.ffi(a);
    }

    function _loadFixtures() internal virtual override {
        for (uint256 i; i < N; i++) {
            bytes memory pkAbi = _ffi("pk", i, 0, false);
            pkMaterial = pkAbi.length;
            uint256 g0 = gasleft();
            bytes memory pointer = ZKNOX_ethfalcon(address(verifier)).setKey(pkAbi);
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

    /// G5: upstream's own KAT test, run unmodified by bench/kat.sh under our compiler pins.
    /// Its result file must exist and say pass for THIS submodule commit, otherwise G5 fails (not skipped).
    function _runKAT() internal override returns (bool) {
        string memory path = string.concat("./bench/report/raw/", scheme(), "-kat.json");
        assertTrue(vm.exists(path), "G5 KAT result missing: run bench/kat.sh first");
        string memory j = vm.readFile(path);
        assertEq(vm.parseJsonString(j, ".result"), "pass", "G5 upstream KAT did not pass");
        assertGe(vm.parseJsonUint(j, ".vectors_passed"), 100, "G5 fewer than 100 KAT vectors");
        string[] memory cmd = new string[](3);
        cmd[0] = "bash";
        cmd[1] = "-c";
        cmd[2] = "printf 'commit:%s' \"$(git -C lib/ETHFALCON rev-parse HEAD)\"";
        string memory head = string(vm.ffi(cmd));
        assertEq(
            string.concat("commit:", vm.parseJsonString(j, ".upstream_commit")), head, "G5 KAT result is for another commit"
        );
        return true;
    }

    /// G9: s2 coefficients must be canonical (< q). Replace coefficient 0 (low 16 bits of the first s2 word)
    /// c with c + q, which is the same value mod q. Upstream claims to range-check this, so it must be rejected.
    function _runMalleability() internal view override returns (bool) {
        for (uint256 i; i < N; i++) {
            bytes memory alt = bytes.concat(sig0[i]);
            uint256 w;
            assembly {
                w := mload(add(alt, add(32, 40)))
            }
            uint256 c = w & 0xffff;
            assertLt(c + Q, 1 << 16, "G9 setup: c+q does not fit 16 bits");
            w = (w & ~uint256(0xffff)) | (c + Q);
            assembly {
                mstore(add(alt, add(32, 40)), w)
            }
            assertFalse(_check(pks[i], D0, alt), "G9 non-canonical s2 (c+q) accepted");
        }
        return true;
    }
}
