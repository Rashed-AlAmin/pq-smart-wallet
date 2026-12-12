// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {IPQVerifier, PQVerifierResult} from "../src/IPQVerifier.sol";
import {Harness} from "../src/Harness.sol";
import {NoopVerifier} from "../src/NoopVerifier.sol";
import {PQAccount} from "../../contracts/PQAccount.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

/// Shared correctness gate (bench/GATE.md) and gas measurement (METHOD.md §3) for one scheme.
/// A scheme test inherits this and provides: name, verifier, N keys, sigs over D0/D1, and a live signer
/// for arbitrary digests (needed for the UserOp cases).
abstract contract SchemeBench is Test {
    bytes32 internal constant D0 = keccak256("PQ-BENCH/v1/digest-0");
    bytes32 internal constant D1 = keccak256("PQ-BENCH/v1/digest-1");
    uint256 internal constant N = 10;

    Harness internal harness;
    NoopVerifier internal noop;
    IPQVerifier internal verifier;
    EntryPoint internal ep;

    bytes[] internal pks;
    bytes[] internal sig0; // over D0
    bytes[] internal sig1; // over D1

    // ---- per-scheme hooks ----
    function scheme() internal pure virtual returns (string memory);
    function _deployVerifier() internal virtual returns (IPQVerifier);
    /// Fill pks, sig0, sig1 with N entries each.
    function _loadFixtures() internal virtual;
    /// Sign an arbitrary digest with key i (used for UserOp cases).
    function _signDigest(uint256 i, bytes32 digest) internal virtual returns (bytes memory);
    /// G5: run upstream KATs. Return false if the scheme has none (reported as N/A).
    function _runKAT() internal virtual returns (bool hasKAT);
    /// G9: scheme-specific alternate encoding. Return false if none is known.
    function _runMalleability() internal virtual returns (bool hasCase);
    /// One-off per-key setup gas (e.g. storing a PQ public key on-chain). Reported separately, never per-tx.
    function _setupGasPerKey() internal virtual returns (uint256) {
        return 0;
    }
    /// Size of the actual public key material (may differ from pks[i], e.g. a 20-byte pointer to a 1 KB key).
    function _pkMaterialBytes() internal view virtual returns (uint256) {
        return pks[0].length;
    }

    function setUp() public virtual {
        harness = new Harness();
        noop = new NoopVerifier();
        verifier = _deployVerifier();
        ep = new EntryPoint();
        _loadFixtures();
        require(pks.length == N && sig0.length == N && sig1.length == N, "fixtures: need N of each");
    }

    // ---- helpers ----
    function _check(bytes memory pk, bytes32 d, bytes memory sig) internal view returns (bool ok) {
        (ok,,) = harness.measure(address(verifier), pk, d, sig);
    }

    function _flipBit(bytes memory b, uint256 pos, uint8 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b); // copy
        c[pos] = bytes1(uint8(c[pos]) ^ uint8(1 << bit));
    }

    function _truncate(bytes memory b, uint256 len) internal pure returns (bytes memory c) {
        c = new bytes(len);
        for (uint256 i; i < len; i++) c[i] = b[i];
    }

    // ---- ffi signer + KAT helpers (used by PQ schemes; ffi only works in FOUNDRY_PROFILE=bench) ----
    function _signer(string memory script, string memory version, string memory cmd, uint256 i, bytes32 digest, bool withDigest)
        internal
        returns (bytes memory)
    {
        string[] memory a = new string[](withDigest ? 7 : 6);
        a[0] = ".venv/bin/python";
        a[1] = "-I";
        a[2] = script;
        a[3] = cmd;
        a[4] = version;
        a[5] = vm.toString(i);
        if (withDigest) a[6] = vm.toString(digest);
        return vm.ffi(a);
    }

    /// G5 helper: bench/kat.sh must have run upstream's KAT tests for THIS submodule commit, and they must have passed.
    function _assertKat(string memory submodule, uint256 minTests, uint256 minVectors) internal {
        string memory path = string.concat("./bench/report/raw/", scheme(), "-kat.json");
        assertTrue(vm.exists(path), "G5 KAT result missing: run bench/kat.sh first");
        string memory j = vm.readFile(path);
        assertEq(vm.parseJsonString(j, ".result"), "pass", "G5 upstream KAT did not pass");
        assertGe(vm.parseJsonUint(j, ".tests_passed"), minTests, "G5 too few upstream KAT tests");
        assertGe(vm.parseJsonUint(j, ".vectors_passed"), minVectors, "G5 too few KAT vectors");
        string[] memory cmd = new string[](3);
        cmd[0] = "bash";
        cmd[1] = "-c";
        cmd[2] = string.concat("printf 'commit:%s' \"$(git -C ", submodule, " rev-parse HEAD)\"");
        assertEq(
            string.concat("commit:", vm.parseJsonString(j, ".upstream_commit")),
            string(vm.ffi(cmd)),
            "G5 KAT result is for another commit"
        );
    }

    // =====================  GATE: verifier cases  =====================

    function test_G1_valid() public view {
        for (uint256 i; i < N; i++) assertTrue(_check(pks[i], D0, sig0[i]), "G1 valid sig rejected");
    }

    function test_G2_bitflip() public view {
        for (uint256 i; i < N; i++) {
            uint256 L = sig0[i].length;
            for (uint256 k; k < 16; k++) {
                uint256 pos = (k * (L - 1)) / 15;
                assertFalse(_check(pks[i], D0, _flipBit(sig0[i], pos, uint8(k % 8))), "G2 bit-flipped sig accepted");
            }
        }
    }

    function test_G3_wrongDigest() public view {
        for (uint256 i; i < N; i++) assertFalse(_check(pks[i], D1, sig0[i]), "G3 sig accepted for other digest");
    }

    function test_G4_wrongKey() public view {
        for (uint256 i; i < N; i++) {
            assertFalse(_check(pks[(i + 1) % N], D0, sig0[i]), "G4 sig accepted under other key");
        }
    }

    function test_G5_KAT() public {
        bool has = _runKAT();
        if (!has) vm.skip(true);
    }

    function test_G6_truncated() public view {
        for (uint256 i; i < N; i++) {
            assertFalse(_check(pks[i], D0, _truncate(sig0[i], sig0[i].length - 1)), "G6 truncated sig accepted");
            assertFalse(_check(pks[i], D0, ""), "G6 empty sig accepted");
        }
    }

    function test_G7_malformedPk() public view {
        for (uint256 i; i < N; i++) {
            assertFalse(_check(_truncate(pks[i], pks[i].length - 1), D0, sig0[i]), "G7 short pk accepted");
            assertFalse(_check(new bytes(pks[i].length), D0, sig0[i]), "G7 zero pk accepted");
            // Deterministic non-canonical encodings: the key with trailing bytes appended. A truncated key is only
            // rejected by chance when a verifier ignores the length (ABI zero-padding restores a key ending in 0x00).
            assertFalse(_check(bytes.concat(pks[i], hex"00"), D0, sig0[i]), "G7 extended pk (+0x00) accepted");
            assertFalse(_check(bytes.concat(pks[i], hex"ff"), D0, sig0[i]), "G7 extended pk (+0xff) accepted");
        }
    }

    function test_G8_zeroDigest() public view {
        for (uint256 i; i < N; i++) assertFalse(_check(pks[i], bytes32(0), sig0[i]), "G8 accepted for zero digest");
    }

    function test_G9_malleability() public {
        bool has = _runMalleability();
        if (!has) vm.skip(true);
    }

    function test_G10_determinism() public {
        for (uint256 i; i < N; i++) {
            (bool a,, uint256 g1) = harness.measure(address(verifier), pks[i], D0, sig0[i]);
            (bool b,, uint256 g2) = harness.measure(address(verifier), pks[i], D0, sig0[i]);
            vm.roll(block.number + 1);
            (bool c,, uint256 g3) = harness.measure(address(verifier), pks[i], D0, sig0[i]);
            assertTrue(a && b && c, "G10 result changed");
            assertEq(g2, g3, "G10 warm gas changed across blocks");
            assertGe(g1, g2, "G10 first call cheaper than warm");
        }
    }

    function test_G11_staticcall() public view {
        for (uint256 i; i < N; i++) {
            (bool ok, bytes memory ret) =
                address(verifier).staticcall(abi.encodeCall(IPQVerifier.verify, (pks[i], D0, sig0[i])));
            assertTrue(ok, "G11 verify reverted under staticcall");
            assertTrue(PQVerifierResult.isValid(ok, ret), "G11 valid sig not magic under staticcall");
        }
    }

    // =====================  GATE: account cases  =====================

    address internal constant RECIPIENT = address(0xBEEF);
    address payable internal constant BUNDLER = payable(address(0xB0B));

    function _newAccount(bytes memory pk) internal returns (PQAccount a) {
        a = new PQAccount(IEntryPoint(address(ep)), verifier, pk);
        vm.deal(address(a), 10 ether);
    }

    function _op(PQAccount a) internal view returns (PackedUserOperation memory op) {
        op.sender = address(a);
        op.nonce = ep.getNonce(address(a), 0);
        op.initCode = "";
        op.callData = abi.encodeCall(PQAccount.execute, (RECIPIENT, 1, ""));
        // verificationGasLimit (high, PQ verifiers are expensive) | callGasLimit
        op.accountGasLimits = bytes32((uint256(20_000_000) << 128) | uint256(100_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
        op.paymasterAndData = "";
    }

    function _signOp(PackedUserOperation memory op, uint256 i) internal returns (PackedUserOperation memory) {
        op.signature = _signDigest(i, ep.getUserOpHash(op));
        return op;
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        ep.handleOps(ops, BUNDLER);
    }

    function _validateAsEP(PQAccount a, PackedUserOperation memory op) internal returns (uint256 vd) {
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vd = a.validateUserOp(op, h, 0);
    }

    function test_A1_validUserOp() public {
        PQAccount a = _newAccount(pks[0]);
        uint256 before = RECIPIENT.balance;
        _handle(_signOp(_op(a), 0));
        assertEq(RECIPIENT.balance, before + 1, "A1 op did not execute");
    }

    function test_A2_tamperedCallData() public {
        PQAccount a = _newAccount(pks[0]);
        PackedUserOperation memory op = _signOp(_op(a), 0);
        op.callData = abi.encodeCall(PQAccount.execute, (RECIPIENT, 2, ""));
        assertEq(_validateAsEP(a, op), 1, "A2 tampered op validated");
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
    }

    function test_A3_badSigsReturnOneNotRevert() public {
        PQAccount a = _newAccount(pks[0]);
        PackedUserOperation memory op = _signOp(_op(a), 0);
        bytes memory good = op.signature;
        bytes[] memory bad = new bytes[](5);
        bad[0] = _flipBit(good, good.length / 2, 3); // G2
        bad[1] = sig0[0]; // G3: valid sig, wrong digest
        bad[2] = _truncate(good, good.length - 1); // G6
        bad[3] = ""; // G6
        bad[4] = new bytes(good.length); // all zeros
        for (uint256 k; k < bad.length; k++) {
            op.signature = bad[k];
            assertEq(_validateAsEP(a, op), 1, "A3 bad sig not SIG_VALIDATION_FAILED");
        }
        // G7 at account level: malformed stored key, valid-looking sig
        PQAccount b = _newAccount(_truncate(pks[0], pks[0].length - 1));
        PackedUserOperation memory opb = _signOp(_op(b), 0);
        assertEq(_validateAsEP(b, opb), 1, "A3 malformed key validated");
    }

    function test_A4_replay() public {
        PQAccount a = _newAccount(pks[0]);
        PackedUserOperation memory op = _signOp(_op(a), 0);
        _handle(op);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handle(op);
    }

    function test_A5_otherChainOrEntryPoint() public {
        PQAccount a = _newAccount(pks[0]);
        PackedUserOperation memory op = _op(a);
        uint256 realChain = block.chainid;
        vm.chainId(realChain + 1);
        op.signature = _signDigest(0, ep.getUserOpHash(op));
        vm.chainId(realChain);
        assertEq(_validateAsEP(a, op), 1, "A5 other-chain sig validated");

        EntryPoint ep2 = new EntryPoint();
        op.signature = _signDigest(0, ep2.getUserOpHash(op));
        assertEq(_validateAsEP(a, op), 1, "A5 other-EntryPoint sig validated");
    }

    // =====================  GAS (METHOD.md §3)  =====================

    function _median(uint256[] memory xs) internal returns (uint256 med, uint256 mn, uint256 mx) {
        uint256[] memory s = vm.sort(xs);
        uint256 n = s.length;
        med = n % 2 == 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2;
        mn = s[0];
        mx = s[n - 1];
    }

    /// EIP-2028 standard cost and EIP-7623 floor cost of these bytes as calldata.
    function _calldataGas(bytes memory b) internal pure returns (uint256 standard, uint256 floor) {
        uint256 z;
        uint256 nz;
        for (uint256 i; i < b.length; i++) b[i] == 0 ? z++ : nz++;
        standard = 4 * z + 16 * nz;
        floor = 10 * (z + 4 * nz);
    }

    function test_gas_report() public {
        // Correctness precondition: never measure a verifier that fails G1.
        for (uint256 i; i < N; i++) require(_check(pks[i], D0, sig0[i]), "gas: G1 fails, not measuring");

        uint256[] memory noopCold = new uint256[](N);
        uint256[] memory noopWarm = new uint256[](N);
        uint256[] memory cold = new uint256[](N);
        uint256[] memory warm = new uint256[](N);
        uint256[] memory vuo = new uint256[](N);

        for (uint256 i; i < N; i++) {
            (,, noopCold[i], noopWarm[i]) = harness.measureColdWarm(address(noop), pks[i], D0, sig0[i]);
            (bool okC, bool okW, uint256 c, uint256 w) =
                harness.measureColdWarm(address(verifier), pks[i], D0, sig0[i]);
            require(okC && okW, "gas: valid sig rejected during measurement");
            cold[i] = c;
            warm[i] = w;
        }
        (uint256 noopColdMed,,) = _median(noopCold);
        (uint256 noopWarmMed,,) = _median(noopWarm);
        for (uint256 i; i < N; i++) {
            cold[i] -= noopColdMed;
            warm[i] -= noopWarmMed;
        }

        for (uint256 i; i < N; i++) {
            PQAccount a = _newAccount(pks[i]);
            PackedUserOperation memory op = _signOp(_op(a), i);
            bytes32 h = ep.getUserOpHash(op);
            // Top-level call from the test: account, verifier and key storage all start cold
            // (pinned by AccessProbe), which matches a real single-op bundle.
            vm.prank(address(ep));
            uint256 g0 = gasleft();
            uint256 vd = a.validateUserOp(op, h, 0);
            vuo[i] = g0 - gasleft();
            require(vd == 0, "gas: validateUserOp failed on valid op");
        }

        string memory k = scheme();
        (uint256 cMed, uint256 cMin, uint256 cMax) = _median(cold);
        (uint256 wMed,,) = _median(warm);
        (uint256 vMed, uint256 vMin, uint256 vMax) = _median(vuo);
        (uint256 cdStd, uint256 cdFloor) = _calldataGas(sig0[0]);

        vm.serializeString(k, "scheme", k);
        vm.serializeUint(k, "n_samples", N);
        vm.serializeUint(k, "noop_overhead_cold", noopColdMed);
        vm.serializeUint(k, "noop_overhead_warm", noopWarmMed);
        vm.serializeUint(k, "verify_exec_cold_median", cMed);
        vm.serializeUint(k, "verify_exec_cold_min", cMin);
        vm.serializeUint(k, "verify_exec_cold_max", cMax);
        vm.serializeUint(k, "verify_exec_warm_median", wMed);
        vm.serializeUint(k, "validate_userop_cold_median", vMed);
        vm.serializeUint(k, "validate_userop_cold_min", vMin);
        vm.serializeUint(k, "validate_userop_cold_max", vMax);
        vm.serializeUint(k, "calldata_sig_eip2028", cdStd);
        vm.serializeUint(k, "calldata_sig_eip7623_floor", cdFloor);
        vm.serializeUint(k, "pk_bytes_in_account", pks[0].length);
        vm.serializeUint(k, "pk_material_bytes", _pkMaterialBytes());
        vm.serializeUint(k, "setup_gas_per_key", _setupGasPerKey());
        string memory json = vm.serializeUint(k, "sig_bytes", sig0[0].length);
        vm.writeJson(json, string.concat("./bench/report/raw/", k, ".json"));
    }
}
