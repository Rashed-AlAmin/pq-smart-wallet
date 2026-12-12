// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./IPQVerifier.sol";

/// Thin caller that measures gas around verifier calls.
/// The calldata is encoded BEFORE the first gasleft(), so encoding cost is not counted.
///
/// Warm and cold: in forge 1.10.1 every top-level call from a test contract starts with an EMPTY
/// EIP-2929 access set, and vm.cool() has no further effect (pinned by bench/test/AccessProbe.t.sol).
/// So the first call inside measure() is cold, and a second call to the same verifier in the SAME
/// measure() is warm. Both are returned.
contract Harness {
    function _once(address verifier, bytes memory cd) private view returns (bool ok, bool reverted, uint256 used) {
        uint256 g0 = gasleft();
        (bool success, bytes memory ret) = verifier.staticcall(cd);
        used = g0 - gasleft();
        if (!success || ret.length != 32) return (false, true, used);
        ok = abi.decode(ret, (bool));
    }

    /// One cold call. Used by the correctness gate.
    function measure(address verifier, bytes calldata pk, bytes32 digest, bytes calldata sig)
        external
        view
        returns (bool ok, bool reverted, uint256 gasUsed)
    {
        bytes memory cd = abi.encodeCall(IPQVerifier.verify, (pk, digest, sig));
        return _once(verifier, cd);
    }

    /// A cold call, then a warm call to the same verifier, with the same input.
    function measureColdWarm(address verifier, bytes calldata pk, bytes32 digest, bytes calldata sig)
        external
        view
        returns (bool okCold, bool okWarm, uint256 cold, uint256 warm)
    {
        bytes memory cd = abi.encodeCall(IPQVerifier.verify, (pk, digest, sig));
        (okCold,, cold) = _once(verifier, cd);
        (okWarm,, warm) = _once(verifier, cd);
    }
}
