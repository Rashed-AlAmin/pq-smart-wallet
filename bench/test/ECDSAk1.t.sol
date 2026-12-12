// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {SchemeBench} from "./SchemeBench.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IPQVerifier} from "../src/IPQVerifier.sol";
import {ECDSAk1Adapter} from "../src/adapters/ECDSAk1Adapter.sol";

/// Baseline row. Keys come from fixed seeds and are signed with forge's vm.sign (k256, RFC 6979, low-s).
contract ECDSAk1Bench is SchemeBench {
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256[] internal sks;

    function scheme() internal pure override returns (string memory) {
        return "ecdsa-k1";
    }

    function _deployVerifier() internal virtual override returns (IPQVerifier) {
        return new ECDSAk1Adapter();
    }

    function _loadFixtures() internal override {
        for (uint256 i; i < N; i++) {
            uint256 sk = uint256(keccak256(abi.encodePacked("PQ-BENCH/v1/ecdsa-k1/key-", i))) % SECP256K1_N;
            require(sk != 0, "zero key");
            sks.push(sk);
            VmSafe.Wallet memory w = vm.createWallet(sk);
            pks.push(abi.encodePacked(w.publicKeyX, w.publicKeyY));
            sig0.push(_signDigest(i, D0));
            sig1.push(_signDigest(i, D1));
        }
    }

    function _signDigest(uint256 i, bytes32 digest) internal view override returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sks[i], digest);
        return abi.encodePacked(r, s, v);
    }

    /// No upstream KAT applies: ecrecover is a consensus precompile tested by every client.
    function _runKAT() internal pure override returns (bool) {
        return false;
    }

    /// G9: high-s twin (n - s, flipped v). Positive control: raw ecrecover DOES accept it,
    /// so the adapter's rejection is a real check, not a vacuous one.
    function _runMalleability() internal view override returns (bool) {
        for (uint256 i; i < N; i++) {
            bytes memory sig = sig0[i];
            bytes32 r;
            bytes32 s;
            uint8 v = uint8(sig[64]);
            assembly {
                r := mload(add(sig, 32))
                s := mload(add(sig, 64))
            }
            bytes32 sHigh = bytes32(SECP256K1_N - uint256(s));
            uint8 vAlt = v == 27 ? 28 : 27;
            address expected = address(uint160(uint256(keccak256(pks[i]))));
            assertEq(ecrecover(D0, vAlt, r, sHigh), expected, "G9 control: high-s twin should recover");
            assertFalse(_check(pks[i], D0, abi.encodePacked(r, sHigh, vAlt)), "G9 high-s accepted by adapter");
        }
        return true;
    }
}
