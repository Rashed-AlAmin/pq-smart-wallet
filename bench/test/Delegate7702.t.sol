// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {PQDelegate7702} from "../../contracts/PQDelegate7702.sol";
import {IPQVerifier} from "../src/IPQVerifier.sol";
import {ZKNOX_ethfalcon} from "ETHFALCON/ZKNOX_ethfalcon.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PermitToken, NFT721, Multi1155, AcceptAllVerifier} from "./mocks/Tokens.sol";
import {ZKNOX_falcon} from "ETHFALCON/ZKNOX_falcon.sol";

contract Dummy {
    function hello() external pure returns (uint256) {
        return 42;
    }
}

/// Gate cases D1-D7 (bench/GATE.md) for PQDelegate7702, with ETHFALCON as the PQ scheme (gate-clean row).
/// FOUNDRY_PROFILE=bench forge test --match-contract Delegate7702Test -j 1
contract Delegate7702Test is Test {
    uint256 internal constant EOA_SK = uint256(keccak256("PQ-BENCH/v1/delegate/eoa"));
    address payable internal constant RECIPIENT = payable(address(0xBEEF));
    address payable internal constant BUNDLER = payable(address(0xB0B));

    EntryPoint internal ep;
    ZKNOX_ethfalcon internal v;
    PQDelegate7702 internal impl;
    address payable internal eoa;
    PQDelegate7702 internal acct; // the EOA, viewed through the delegate ABI
    bytes internal pqKey; // SSTORE2 pointer for ETHFALCON test key 0
    bytes internal otherPqKey; // key 1

    function _ffi(string memory cmd, uint256 i, bytes32 d, bool withDigest) internal returns (bytes memory) {
        string[] memory a = new string[](withDigest ? 7 : 6);
        a[0] = ".venv/bin/python";
        a[1] = "-I";
        a[2] = "bench/vectors/falcon_signer.py";
        a[3] = cmd;
        a[4] = "ethfalcon";
        a[5] = vm.toString(i);
        if (withDigest) a[6] = vm.toString(d);
        return vm.ffi(a);
    }

    function _pq(uint256 i, bytes32 d) internal returns (bytes memory) {
        return _ffi("sign", i, d, true);
    }

    function _ecdsa(bytes32 d) internal pure returns (bytes memory) {
        (uint8 vv, bytes32 r, bytes32 s) = vm.sign(EOA_SK, d);
        return abi.encodePacked(r, s, vv);
    }

    function setUp() public {
        ep = new EntryPoint();
        v = new ZKNOX_ethfalcon();
        impl = new PQDelegate7702(IEntryPoint(address(ep)), [address(v).codehash, bytes32(0), bytes32(0), bytes32(0)]);
        eoa = payable(vm.addr(EOA_SK));
        vm.signAndAttachDelegation(address(impl), EOA_SK);
        acct = PQDelegate7702(eoa);
        vm.deal(eoa, 10 ether);
        pqKey = v.setKey(_ffi("pk", 0, 0, false));
        otherPqKey = v.setKey(_ffi("pk", 1, 0, false));
    }

    function _bind() internal {
        bytes memory proof = _pq(0, acct.proofDigest(false, IPQVerifier(address(v)), pqKey));
        vm.prank(eoa);
        acct.setPQKey(IPQVerifier(address(v)), pqKey, proof);
    }

    function _op(bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = eoa;
        op.nonce = ep.getNonce(eoa, 0);
        op.callData = callData;
        // callGasLimit 3M: rotateKey verifies a PQ proof (~1.4M) inside the execution phase
        op.accountGasLimits = bytes32((uint256(5_000_000) << 128) | uint256(3_000_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
    }

    function _pay() internal pure returns (bytes memory) {
        return abi.encodeCall(PQDelegate7702.execute, (RECIPIENT, 1, ""));
    }

    /// kind: 0 = ECDSA+PQ, 1 = ECDSA only, 2 = PQ only, 3 = ECDSA + PQ by the wrong key
    function _sign(PackedUserOperation memory op, uint8 kind) internal returns (PackedUserOperation memory) {
        bytes32 h = ep.getUserOpHash(op);
        bytes memory e = kind == 2 ? bytes("") : _ecdsa(h);
        bytes memory p = kind == 1 ? bytes("") : _pq(kind == 3 ? 1 : 0, h);
        op.signature = abi.encode(e, p);
        return op;
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        ep.handleOps(ops, BUNDLER);
    }

    function _vd(PackedUserOperation memory op) internal returns (uint256 r) {
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        r = acct.validateUserOp(op, h, 0);
    }

    function _toPQOnly() internal {
        _bind();
        _handle(_sign(_op(abi.encodeCall(PQDelegate7702.enablePQOnly, ())), 0));
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.PQ_ONLY), "setup: killswitch did not flip");
    }

    // ---- storage layout ----
    function test_D0_erc7201Slot() public {
        _bind();
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("pqwallet.delegate.v1")) - 1)) & ~bytes32(uint256(0xff));
        uint256 w = uint256(vm.load(eoa, slot));
        assertEq(uint8(w), uint8(PQDelegate7702.Mode.HYBRID), "D0 mode not at the ERC-7201 slot");
        assertEq(address(uint160(w >> 8)), address(v), "D0 verifier not packed after mode");
    }

    // ---- D1: binding the PQ key ----
    function test_D1_setPQKeyNeedsProof() public {
        IPQVerifier iv = IPQVerifier(address(v));
        bytes memory wrongDigestProof = _pq(0, keccak256("not the bind digest"));
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.BadProof.selector);
        acct.setPQKey(iv, pqKey, wrongDigestProof);

        // proof by a different PQ key than the one being bound
        bytes memory otherKeyProof = _pq(1, acct.proofDigest(false, iv, pqKey));
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.BadProof.selector);
        acct.setPQKey(iv, pqKey, otherKeyProof);

        // valid proof, but the caller is not the EOA itself
        bytes memory good = _pq(0, acct.proofDigest(false, iv, pqKey));
        vm.prank(address(0xBAD));
        vm.expectRevert(PQDelegate7702.NotSelf.selector);
        acct.setPQKey(iv, pqKey, good);

        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.UNSET), "D1 mode changed after failed binds");
    }

    function test_D1_proofDoesNotReplayAcrossAccounts() public {
        // a proof made for ANOTHER account's proof digest must fail here
        uint256 sk2 = uint256(keccak256("PQ-BENCH/v1/delegate/eoa-2"));
        address payable eoa2 = payable(vm.addr(sk2));
        vm.signAndAttachDelegation(address(impl), sk2);
        bytes memory proofForEoa2 = _pq(0, PQDelegate7702(eoa2).proofDigest(false, IPQVerifier(address(v)), pqKey));
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.BadProof.selector);
        acct.setPQKey(IPQVerifier(address(v)), pqKey, proofForEoa2);
    }

    // ---- D2 / D3: HYBRID ----
    function test_D2_hybridRejectsSingleFactor() public {
        _bind();
        assertEq(_vd(_sign(_op(_pay()), 1)), 1, "D2 ECDSA-only validated in HYBRID");
        assertEq(_vd(_sign(_op(_pay()), 2)), 1, "D2 PQ-only validated in HYBRID");
        assertEq(_vd(_sign(_op(_pay()), 3)), 1, "D2 wrong PQ key validated in HYBRID");
        PackedUserOperation memory op = _sign(_op(_pay()), 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        // direct ECDSA-authorised call (EOA's own tx) to execute is not allowed either
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.NotEntryPoint.selector);
        acct.execute(RECIPIENT, 1, "");
    }

    function test_D3_hybridBothFactorsExecutes() public {
        _bind();
        uint256 before = RECIPIENT.balance;
        _handle(_sign(_op(_pay()), 0));
        assertEq(RECIPIENT.balance, before + 1, "D3 hybrid op did not execute");
    }

    function test_D3_unsetRejectsEverything() public {
        assertEq(_vd(_sign(_op(_pay()), 0)), 1, "D3 UNSET account validated an op");
        assertEq(_vd(_sign(_op(_pay()), 1)), 1, "D3 UNSET account validated an ECDSA-only op");
    }

    function test_D3_unsetWithLeftoverBindingRejectsEverything() public {
        // UNSET must reject even when storage still holds an allow-listed verifier (e.g. left by an earlier delegate)
        _bind();
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("pqwallet.delegate.v1")) - 1)) & ~bytes32(uint256(0xff));
        vm.store(eoa, slot, bytes32(uint256(vm.load(eoa, slot)) & ~uint256(0xff)));
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.UNSET), "D3 setup: mode not UNSET");
        assertTrue(acct.isAllowedVerifierCodeHash(address(acct.pqVerifier()).codehash), "D3 setup: verifier not listed");
        assertEq(_vd(_sign(_op(_pay()), 1)), 1, "D3 UNSET (leftover binding) validated an ECDSA-only op");
        assertEq(_vd(_sign(_op(_pay()), 0)), 1, "D3 UNSET (leftover binding) validated a hybrid op");
    }

    function test_D3_malformedSignatureReturnsOne() public {
        _bind();
        PackedUserOperation memory op = _op(_pay());
        op.signature = hex"deadbeef";
        assertEq(_vd(op), 1, "garbage signature did not return SIG_VALIDATION_FAILED");
        op.signature = "";
        assertEq(_vd(op), 1, "empty signature did not return SIG_VALIDATION_FAILED");
    }

    // ---- D4 / D5: PQ_ONLY ----
    function test_D4_pqOnlyRejectsECDSA() public {
        _toPQOnly();
        assertEq(_vd(_sign(_op(_pay()), 1)), 1, "D4 ECDSA-only validated in PQ_ONLY");
        assertEq(_vd(_sign(_op(_pay()), 3)), 1, "D4 ECDSA + wrong PQ key validated in PQ_ONLY");
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.NotEntryPoint.selector);
        acct.execute(RECIPIENT, 1, "");
        uint256 before = RECIPIENT.balance;
        _handle(_sign(_op(_pay()), 2));
        assertEq(RECIPIENT.balance, before + 1, "D4 PQ-only op did not execute in PQ_ONLY");
    }

    function test_D5_killswitchIsOneWay() public {
        _toPQOnly();
        // the EOA key alone cannot re-bind or reset
        bytes memory proof = _pq(1, acct.proofDigest(false, IPQVerifier(address(v)), otherPqKey));
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQDelegate7702.WrongMode.selector, PQDelegate7702.Mode.PQ_ONLY));
        acct.setPQKey(IPQVerifier(address(v)), otherPqKey, proof);
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.NotEntryPoint.selector);
        acct.enablePQOnly();
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.PQ_ONLY), "D5 mode changed");
        assertEq(acct.pqKey(), pqKey, "D5 key changed");
    }

    function test_D5_hybridKeyCannotBeRotatedByECDSA() public {
        _bind();
        bytes memory proof = _pq(1, acct.proofDigest(false, IPQVerifier(address(v)), otherPqKey));
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQDelegate7702.WrongMode.selector, PQDelegate7702.Mode.HYBRID));
        acct.setPQKey(IPQVerifier(address(v)), otherPqKey, proof);
    }

    // ---- D6: storage survives re-delegation ----
    function test_D6_redelegationKeepsState() public {
        _toPQOnly();
        Dummy d = new Dummy();
        vm.signAndAttachDelegation(address(d), EOA_SK);
        assertEq(Dummy(eoa).hello(), 42, "D6 setup: dummy not attached");
        vm.signAndAttachDelegation(address(impl), EOA_SK);
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.PQ_ONLY), "D6 mode lost");
        assertEq(acct.pqKey(), pqKey, "D6 key lost");
    }

    // ---- D7: the documented protocol limit, asserted so the README sentence cannot go stale ----
    function test_D7_ecdsaKeyStillBypassesAfterKillswitch() public {
        _toPQOnly();
        // (a) a plain value transfer authorised only by the EOA key still works
        uint256 before = RECIPIENT.balance;
        vm.prank(eoa);
        (bool ok,) = RECIPIENT.call{value: 1}("");
        assertTrue(ok, "D7a plain transfer from the EOA failed");
        assertEq(RECIPIENT.balance, before + 1, "D7a balance");
        // (b) the EOA key can sign a new delegation, replacing this contract entirely
        Dummy d = new Dummy();
        vm.signAndAttachDelegation(address(d), EOA_SK);
        assertEq(Dummy(eoa).hello(), 42, "D7b re-delegation by the EOA key failed");
    }

    // ---- D8 (blind review M-1): the verifier's code is pinned at binding ----
    function test_D8_changedVerifierCodeIsRejected() public {
        _bind();
        assertEq(acct.verifierCodeHash(), address(v).codehash, "D8 codehash not recorded");
        // the verifier address now runs accept-everything code (an upgraded proxy, or an etched address)
        vm.etch(address(v), address(new AcceptAllVerifier()).code);
        PackedUserOperation memory op = _op(_pay());
        bytes32 h = ep.getUserOpHash(op);
        op.signature = abi.encode(_ecdsa(h), hex"00"); // garbage PQ part that accept-all code would pass
        assertEq(_vd(op), 1, "D8 op validated after the verifier code changed");
    }

    // ---- D9 (blind review M-1): rotation, authorised by the current factors plus a proof by the new key ----
    function _rotateOp(IPQVerifier nv, bytes memory nk, bytes memory proof, uint8 kind) internal returns (PackedUserOperation memory) {
        return _sign(_op(abi.encodeCall(PQDelegate7702.rotateKey, (nv, nk, proof))), kind);
    }

    function test_D9_rotateKeyHybrid() public {
        _bind();
        bytes memory proof = _pq(1, acct.proofDigest(true, IPQVerifier(address(v)), otherPqKey));
        _handle(_rotateOp(IPQVerifier(address(v)), otherPqKey, proof, 0));
        assertEq(acct.pqKey(), otherPqKey, "D9 key not rotated");
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.HYBRID), "D9 mode changed by rotation");
        // the old PQ key no longer validates; the new one does (kind 3 = signed by key 1)
        assertEq(_vd(_sign(_op(_pay()), 0)), 1, "D9 old key still valid after rotation");
        assertEq(_vd(_sign(_op(_pay()), 3)), 0, "D9 new key not valid after rotation");
    }

    function test_D9_rotateKeyPQOnly() public {
        _toPQOnly();
        bytes memory proof = _pq(1, acct.proofDigest(true, IPQVerifier(address(v)), otherPqKey));
        _handle(_rotateOp(IPQVerifier(address(v)), otherPqKey, proof, 2));
        assertEq(acct.pqKey(), otherPqKey, "D9 PQ_ONLY rotation failed");
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.PQ_ONLY), "D9 mode changed by rotation");
    }

    function test_D9_rotateNeedsEntryPointAndNewProof() public {
        _bind();
        bytes memory good = _pq(1, acct.proofDigest(true, IPQVerifier(address(v)), otherPqKey));
        // the EOA key alone (direct call) cannot rotate
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.NotEntryPoint.selector);
        acct.rotateKey(IPQVerifier(address(v)), otherPqKey, good);
        // a valid UserOp whose proof is NOT by the new key: the inner call must revert with BadProof (asserted via the
        // EntryPoint's revert-reason event, so an out-of-gas revert cannot make this pass)
        bytes memory badProof = _pq(0, acct.proofDigest(true, IPQVerifier(address(v)), otherPqKey));
        PackedUserOperation memory op1 = _rotateOp(IPQVerifier(address(v)), otherPqKey, badProof, 0);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(ep.getUserOpHash(op1), eoa, op1.nonce, abi.encodeWithSelector(PQDelegate7702.BadProof.selector));
        _handle(op1);
        assertEq(acct.pqKey(), pqKey, "D9 rotated with a proof by the wrong key");
        // rotating to an address without code fails with NoVerifierCode
        PackedUserOperation memory op2 = _rotateOp(IPQVerifier(address(0xdead)), otherPqKey, good, 0);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(ep.getUserOpHash(op2), eoa, op2.nonce, abi.encodeWithSelector(PQDelegate7702.NoVerifierCode.selector));
        _handle(op2);
        assertEq(address(acct.pqVerifier()), address(v), "D9 rotated to a code-less verifier");
    }

    function test_D9_rotateNotInUnset() public {
        bytes memory good = _pq(1, acct.proofDigest(true, IPQVerifier(address(v)), otherPqKey));
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(PQDelegate7702.WrongMode.selector, PQDelegate7702.Mode.UNSET));
        acct.rotateKey(IPQVerifier(address(v)), otherPqKey, good);
    }

    // ---- D10 (blind review L-1): documented limit. ecrecover-based permits still accept the EOA key in PQ_ONLY ----
    function test_D10_permitSignedByEcdsaKeyStillWorks() public {
        _toPQOnly();
        PermitToken t = new PermitToken();
        t.mint(eoa, 100 ether);
        address attacker = address(0xA77AC);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                eoa, attacker, 100 ether, t.nonces(eoa), deadline
            )
        );
        (uint8 pv, bytes32 r, bytes32 s) = vm.sign(EOA_SK, keccak256(abi.encodePacked("\x19\x01", t.DOMAIN_SEPARATOR(), structHash)));
        vm.startPrank(attacker);
        t.permit(eoa, attacker, 100 ether, deadline, pv, r, s);
        t.transferFrom(eoa, attacker, 100 ether);
        vm.stopPrank();
        assertEq(t.balanceOf(attacker), 100 ether, "D10 permit bypass no longer works: update README limit text");
    }

    // ---- D11 (blind review L-2): the delegated EOA can still receive ERC-721 / ERC-1155 ----
    function test_D11_receivesNFTs() public {
        NFT721 n = new NFT721();
        n.safeMint(eoa, 1);
        assertEq(n.ownerOf(1), eoa, "D11 ERC-721 safeMint failed");
        Multi1155 m = new Multi1155();
        m.mint(eoa, 7, 5);
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amts = new uint256[](2);
        ids[0] = 8; ids[1] = 9; amts[0] = 1; amts[1] = 2;
        m.mintBatch(eoa, ids, amts);
        assertEq(m.balanceOf(eoa, 7) + m.balanceOf(eoa, 9), 7, "D11 ERC-1155 receive failed");
        assertTrue(acct.supportsInterface(0x150b7a02) && acct.supportsInterface(0x4e2312e0) && acct.supportsInterface(0x01ffc9a7), "D11 ERC-165");
        assertFalse(acct.supportsInterface(0xffffffff), "D11 ERC-165 must reject 0xffffffff");
    }

    // ---- D12 (blind review L-3): PARTIAL ERC-7562 check of the validation frame, measured with state-diff recording ----
    // Covers: storage only in the account's own (associated) storage, no storage writes, no CREATE/SELFDESTRUCT,
    // no BALANCE, and code access only to addresses that have code (OP-041). It does NOT cover banned opcodes
    // (TIMESTAMP, NUMBER, GASPRICE, ...) or the GAS-before-CALL rule. Those come from bench/erc7562_static.sh
    // (static, over-approximate) and, ideally, geth's erc7562Tracer (not run yet).
    function _checkValidationAccesses(uint8 kind) internal {
        PackedUserOperation memory op = _sign(_op(_pay()), kind);
        bytes32 h = ep.getUserOpHash(op);
        vm.startStateDiffRecording();
        vm.prank(address(ep));
        uint256 vd = acct.validateUserOp(op, h, 0);
        VmSafe.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        assertEq(vd, 0, "D12 setup: op should validate");
        uint256 ownReads;
        bool sawKeyPointerRead;
        for (uint256 i; i < acc.length; i++) {
            if (acc[i].kind == VmSafe.AccountAccessKind.Extcodecopy && acc[i].account == address(bytes20(acct.pqKey()))) sawKeyPointerRead = true;
            ownReads += acc[i].storageAccesses.length;
            VmSafe.AccountAccessKind k = acc[i].kind;
            assertTrue(k != VmSafe.AccountAccessKind.Create && k != VmSafe.AccountAccessKind.SelfDestruct, "D12 CREATE/SELFDESTRUCT in validation");
            assertTrue(k != VmSafe.AccountAccessKind.Balance, "D12 BALANCE in validation");
            if (k == VmSafe.AccountAccessKind.Call || k == VmSafe.AccountAccessKind.StaticCall || k == VmSafe.AccountAccessKind.Extcodecopy
                || k == VmSafe.AccountAccessKind.Extcodesize) {
                address a = acc[i].account;
                bool precompile = uint160(a) <= 0x11 || a == address(0x100);
                assertTrue(precompile || a.code.length > 0, "D12 code access to an address without code (OP-041)");
            }
            for (uint256 j; j < acc[i].storageAccesses.length; j++) {
                VmSafe.StorageAccess memory sa = acc[i].storageAccesses[j];
                assertEq(sa.account, eoa, "D12 storage of another contract touched in validation");
                assertFalse(sa.isWrite, "D12 storage write in validation");
            }
        }
        // positive controls: the recording is not empty, and it sees what we know happens
        assertGt(ownReads, 0, "D12 control: no storage reads recorded at all");
        assertTrue(sawKeyPointerRead, "D12 control: verifier's EXTCODECOPY of the key pointer not recorded");
    }

    function test_D12_validationAccessesHybrid() public {
        _bind();
        _checkValidationAccesses(0);
    }

    function test_D12_validationAccessesPQOnly() public {
        _toPQOnly();
        _checkValidationAccesses(2);
    }

    // ---- D13 (blind review 2, M-1): only allow-listed verifier codehashes can be bound or rotated in ----
    function test_D13_onlyAllowListedVerifiers() public {
        AcceptAllVerifier aa = new AcceptAllVerifier(); // accepts ANY proof, so only the allow-list can stop it
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQDelegate7702.VerifierNotAllowed.selector, address(aa).codehash));
        acct.setPQKey(IPQVerifier(address(aa)), pqKey, hex"00");
        ZKNOX_falcon realButNotListed = new ZKNOX_falcon();
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQDelegate7702.VerifierNotAllowed.selector, address(realButNotListed).codehash));
        acct.setPQKey(IPQVerifier(address(realButNotListed)), pqKey, hex"00");
        // rotation into a non-listed verifier fails with the same reason
        _bind();
        PackedUserOperation memory op = _rotateOp(IPQVerifier(address(aa)), otherPqKey, hex"00", 0);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(op), eoa, op.nonce, abi.encodeWithSelector(PQDelegate7702.VerifierNotAllowed.selector, address(aa).codehash)
        );
        _handle(op);
        assertEq(address(acct.pqVerifier()), address(v), "D13 rotated into a non-listed verifier");
        assertFalse(acct.isAllowedVerifierCodeHash(bytes32(0)) || acct.isAllowedVerifierCodeHash(keccak256("")), "D13 empty hashes allowed");
    }

    // ---- D14 (blind review 2, L-1): an EIP-7702-delegated EOA is never a verifier ----
    function test_D14_delegatedEoaIsNotAVerifier() public {
        uint256 sk3 = uint256(keccak256("PQ-BENCH/v1/delegate/verifier-eoa"));
        address vEoa = vm.addr(sk3);
        vm.signAndAttachDelegation(address(v), sk3); // the EOA now "runs" the allow-listed verifier
        assertEq(vEoa.code.length, 23, "D14 setup: no delegation designator");
        vm.prank(eoa);
        vm.expectRevert(PQDelegate7702.DelegatedVerifier.selector);
        acct.setPQKey(IPQVerifier(vEoa), pqKey, hex"00");
    }

    // ---- D15 (blind review 2, I-1): proofs carry an epoch and a bind/rotate tag, so old proofs cannot be replayed ----
    function test_D15_oldProofsCannotBeReplayed() public {
        _bind(); // epoch 0 -> 1
        assertEq(acct.epoch(), 1, "D15 epoch after bind");
        // a perfectly valid rotate-back proof for key 0, captured at epoch 1
        bytes memory oldBackProof = _pq(0, acct.proofDigest(true, IPQVerifier(address(v)), pqKey));
        // a bind-tag proof for key 1 at epoch 1 (wrong operation)
        bytes memory bindTagProof = _pq(1, acct.proofDigest(false, IPQVerifier(address(v)), otherPqKey));
        PackedUserOperation memory opTag = _rotateOp(IPQVerifier(address(v)), otherPqKey, bindTagProof, 0);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(ep.getUserOpHash(opTag), eoa, opTag.nonce, abi.encodeWithSelector(PQDelegate7702.BadProof.selector));
        _handle(opTag);
        assertEq(acct.pqKey(), pqKey, "D15 bind-tag proof accepted for a rotation");
        // rotate 0 -> 1 properly (epoch 1 -> 2)
        _handle(_rotateOp(IPQVerifier(address(v)), otherPqKey, _pq(1, acct.proofDigest(true, IPQVerifier(address(v)), otherPqKey)), 0));
        assertEq(acct.pqKey(), otherPqKey, "D15 setup rotation failed");
        assertEq(acct.epoch(), 2, "D15 epoch after rotate");
        // replay the epoch-1 proof to rotate back to key 0: must fail
        PackedUserOperation memory opOld = _rotateOp(IPQVerifier(address(v)), pqKey, oldBackProof, 3);
        vm.expectEmit(true, true, false, true, address(ep));
        emit IEntryPoint.UserOperationRevertReason(ep.getUserOpHash(opOld), eoa, opOld.nonce, abi.encodeWithSelector(PQDelegate7702.BadProof.selector));
        _handle(opOld);
        assertEq(acct.pqKey(), otherPqKey, "D15 stale-epoch proof replayed");
        // a fresh proof at epoch 2 works (key 0 has to consent again)
        _handle(_rotateOp(IPQVerifier(address(v)), pqKey, _pq(0, acct.proofDigest(true, IPQVerifier(address(v)), pqKey)), 3));
        assertEq(acct.pqKey(), pqKey, "D15 fresh proof rejected");
    }

    // ---- D16: the allow-list is re-checked on EVERY UserOp (storage survives re-delegation) ----
    function test_D16_delistedVerifierFailsAfterRedelegation() public {
        _bind(); // bound under deployment A, which lists v
        assertEq(_vd(_sign(_op(_pay()), 0)), 0, "D16 control: valid under A");
        // deployment B does not list v (e.g. v was found forgeable): same storage, different immutables
        PQDelegate7702 implB = new PQDelegate7702(IEntryPoint(address(ep)), [keccak256("some other verifier"), bytes32(0), bytes32(0), bytes32(0)]);
        vm.signAndAttachDelegation(address(implB), EOA_SK);
        assertEq(_vd(_sign(_op(_pay()), 0)), 1, "D16 delisted verifier still validates after re-delegation");
        // back to A: works again (the binding itself is intact)
        vm.signAndAttachDelegation(address(impl), EOA_SK);
        assertEq(_vd(_sign(_op(_pay()), 0)), 0, "D16 binding lost after returning to A");
    }

    function test_D16_sleeperBindingIsNotLive() public {
        // an earlier (bad) delegate left a HYBRID binding to an accept-everything verifier in our namespace
        AcceptAllVerifier aa = new AcceptAllVerifier();
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("pqwallet.delegate.v1")) - 1)) & ~bytes32(uint256(0xff));
        vm.store(eoa, slot, bytes32((uint256(uint160(address(aa))) << 8) | uint256(uint8(PQDelegate7702.Mode.HYBRID))));
        vm.store(eoa, bytes32(uint256(slot) + 2), address(aa).codehash);
        assertEq(uint8(acct.mode()), uint8(PQDelegate7702.Mode.HYBRID), "D16 setup: sleeper not in place");
        assertEq(address(acct.pqVerifier()), address(aa), "D16 setup: verifier slot");
        PackedUserOperation memory op = _op(_pay());
        op.signature = abi.encode(_ecdsa(ep.getUserOpHash(op)), hex"00"); // garbage PQ part that accept-all would pass
        assertEq(_vd(op), 1, "D16 sleeper binding with a non-listed verifier validated");
    }

    // ---- gas ----
    function test_gas_delegate() public {
        _bind();
        PackedUserOperation memory op = _sign(_op(_pay()), 0);
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        uint256 g0 = gasleft();
        acct.validateUserOp(op, h, 0);
        uint256 hybrid = g0 - gasleft();

        _handle(_sign(_op(abi.encodeCall(PQDelegate7702.enablePQOnly, ())), 0));
        op = _sign(_op(_pay()), 2);
        h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        g0 = gasleft();
        acct.validateUserOp(op, h, 0);
        uint256 pqOnly = g0 - gasleft();

        string memory k = "delegate7702";
        vm.serializeString(k, "pq_scheme", "ethfalcon");
        vm.serializeUint(k, "validate_userop_cold_hybrid", hybrid);
        string memory j = vm.serializeUint(k, "validate_userop_cold_pq_only", pqOnly);
        vm.writeJson(j, "./bench/report/raw/delegate7702.json");
    }
}
