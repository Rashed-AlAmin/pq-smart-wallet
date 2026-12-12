// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {ETHFalconBench} from "./ETHFalcon.t.sol";
import {IPQVerifier} from "../src/IPQVerifier.sol";
import {ZKNOX_falcon} from "ETHFALCON/ZKNOX_falcon.sol";

/// NIST Falcon-512 (SHAKE256 hash-to-point), ZKNox, MIT, same pinned submodule as ETHFALCON.
/// Same ERC-7913 + SSTORE2 key shape, so it reuses the ETHFALCON bench. Only the verifier and the signer variant change.
/// Run with: FOUNDRY_PROFILE=bench forge test --match-contract '^Falcon512Bench$' -j 1
contract Falcon512Bench is ETHFalconBench {
    function scheme() internal pure override returns (string memory) {
        return "falcon-512";
    }

    function _version() internal pure override returns (string memory) {
        return "falcon";
    }

    function _deployVerifier() internal virtual override returns (IPQVerifier) {
        return IPQVerifier(address(new ZKNOX_falcon()));
    }
}
