// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {Falcon512Bench} from "../Falcon512.t.sol";

/// Probe: per-signature cold verify gas for falcon-512, written with each signature's salt so that
/// bench/probes/falcon_blocks.py can count the SHAKE256 blocks hash-to-point needs for that salt.
/// FOUNDRY_PROFILE=bench forge test --match-contract Falcon512VarianceProbe --match-test probe -j 1
contract Falcon512VarianceProbe is Falcon512Bench {
    uint256 internal constant M = 30; // more signatures than the bench's 10: same key 0, different digests

    function test_probe_variance() public {
        string memory k = "variance";
        string memory out;
        uint256[] memory gasCold = new uint256[](M);
        bytes[] memory salts = new bytes[](M);
        bytes32[] memory digests = new bytes32[](M);
        for (uint256 m; m < M; m++) {
            bytes32 d = keccak256(abi.encodePacked("PQ-BENCH/v1/variance-", m));
            bytes memory sig = _signDigest(0, d);
            (bool ok,, uint256 c,) = harness.measureColdWarm(address(verifier), pks[0], d, sig);
            require(ok, "probe: valid sig rejected");
            gasCold[m] = c;
            digests[m] = d;
            bytes memory salt = new bytes(40);
            for (uint256 b; b < 40; b++) salt[b] = sig[b];
            salts[m] = salt;
        }
        vm.serializeUint(k, "gas_cold", gasCold);
        vm.serializeBytes32(k, "digest", digests);
        out = vm.serializeBytes(k, "salt", salts);
        vm.writeJson(out, "./bench/report/raw/falcon-512-variance.json");
    }
}
