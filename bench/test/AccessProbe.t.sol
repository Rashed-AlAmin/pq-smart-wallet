// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";

contract BalanceProbe {
    function once(address a) external view returns (uint256 used) {
        uint256 g0 = gasleft();
        uint256 b = a.balance;
        used = g0 - gasleft();
        b;
    }

    function twice(address a) external view returns (uint256 first, uint256 second) {
        uint256 g0 = gasleft();
        uint256 b = a.balance;
        first = g0 - gasleft();
        g0 = gasleft();
        b += a.balance;
        second = g0 - gasleft();
    }
}

contract Target {}

/// Pins the forge access-list behaviour that Harness.sol relies on (EIP-2929: cold BALANCE = 2600, warm = 100).
/// If a forge upgrade changes it, this fails and the cold/warm columns must be re-validated.
contract AccessProbe is Test {
    function test_eachTopLevelCallStartsCold() public {
        BalanceProbe p = new BalanceProbe();
        Target t = new Target();
        assertGe(p.once(address(t)), 2600, "deployed address not cold on 1st top-level call");
        assertGe(p.once(address(t)), 2600, "address not cold on 2nd top-level call");
    }

    function test_secondAccessInSameCallIsWarm() public {
        BalanceProbe p = new BalanceProbe();
        (uint256 first, uint256 second) = p.twice(address(0x1234567));
        assertGe(first, 2600, "first access not cold");
        assertLt(second + 2000, first, "second access in same call not warm (expected ~2500 cheaper)");
    }
}
