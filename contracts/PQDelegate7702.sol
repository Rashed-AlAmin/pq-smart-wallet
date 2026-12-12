// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.30;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IPQVerifier, PQVerifierResult} from "../bench/src/IPQVerifier.sol";

/// @title PQDelegate7702: opt-in post-quantum "killswitch" for an existing EOA (EIP-7702 delegate + ERC-4337 v0.7)
/// @notice RESEARCH DEMO, NOT AUDITED. Testnet only.
///
/// Lifecycle (one-way):
///   UNSET    -> the EOA sends a tx to itself calling setPQKey(verifier, key, proofSig). After that the account is HYBRID.
///   HYBRID   -> every UserOp needs BOTH an ECDSA signature by the EOA key AND a PQ signature over userOpHash.
///   PQ_ONLY  -> reached by a HYBRID UserOp that calls enablePQOnly(). After that UserOps need ONLY the PQ signature,
///               and nothing in this contract accepts the ECDSA key alone. There is no way back.
///
/// KNOWN LIMIT (asserted by gate cases D7 and D10, stated in README): the EOA's secp256k1 key still controls the
/// address at protocol level. Even in PQ_ONLY it can (a) send a plain transaction, (b) sign a new EIP-7702 delegation
/// that replaces this contract, and (c) sign OFF-CHAIN approvals that third-party contracts check with plain ecrecover.
/// EIP-2612 permits are the main case: anyone can submit one from their own address and then transferFrom the tokens.
/// A quantum attacker who recovers that key wins. Closing this needs a protocol change (EIP-7932 / EIP-8141 /
/// key deactivation). This contract shows the opt-in path and its gas cost, not full quantum safety.
///
/// What is guaranteed about the verifier:
///  - Only a verifier whose EXTCODEHASH is in this deployment's immutable ALLOW-LIST can be bound. The list is set in
///    the constructor and cannot change. It is meant for vetted builds whose bytecode contains no SLOAD, SSTORE,
///    TLOAD/TSTORE, CALL/STATICCALL/DELEGATECALL/CALLCODE or SELFDESTRUCT (checked by bench/verifier_purity.py), so
///    their behaviour depends only on their code, the input, and the code of the (immutable SSTORE2) key pointer.
///  - The hash is recorded at binding and re-checked on every UserOp, both against the bound hash and against THIS
///    deployment's allow-list. If the code changes, or the active deployment does not list it (e.g. after re-delegating
///    to a deployment that dropped it, or a binding left in storage by an earlier delegate), validation FAILS closed.
///    To move: re-delegate to a deployment that lists the old verifier, rotateKey to a listed one, then move.
///  - An EIP-7702-delegated EOA (code 0xef0100||target) is never accepted as a verifier.
///  - This contract does NOT check that the allow-list itself is correct. That is the deployer's (vetting) job.
/// rotateKey (EntryPoint only, so authorised by the CURRENT factors) moves to another allow-listed verifier and key,
/// with a fresh proof by the new key. Proofs carry an epoch that increments on every bind/rotate, plus a bind/rotate
/// tag, so an old proof can never be replayed.
/// Recovery: if validation becomes impossible (e.g. the PQ key is lost), the only way out is
/// the EOA key re-delegating, which is the same accepted EIP-7702 limit stated above. There is no in-contract recovery.
/// Storage: no build of this delegate has ever been deployed, so v1 has no legacy layout to
/// migrate and the namespace stays pqwallet.delegate.v1. Any future layout change must use a new namespace.
contract PQDelegate7702 is IAccount {
    enum Mode {
        UNSET,
        HYBRID,
        PQ_ONLY
    }

    /// @custom:storage-location erc7201:pqwallet.delegate.v1
    struct Layout {
        Mode mode;
        IPQVerifier verifier;
        bytes pqKey;
        bytes32 verifierCodeHash; // appended (never reorder: storage survives re-delegation)
        uint64 epoch; // appended: increments on every bind/rotate; part of every proof digest
    }

    // keccak256(abi.encode(uint256(keccak256("pqwallet.delegate.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant LAYOUT_SLOT = 0x13d7a65b60abf2ac939753bc3081e8b08507c8db711c69054eda5e39ca2ca400;
    bytes32 private constant BIND_TAG = keccak256("PQ-DELEGATE/v1/bind-key");
    bytes32 private constant ROTATE_TAG = keccak256("PQ-DELEGATE/v1/rotate-key");

    IEntryPoint public immutable entryPoint;
    // Immutable allow-list of vetted verifier EXTCODEHASHes (up to 4; unused entries are zero and never match code).
    bytes32 private immutable ALLOWED_0;
    bytes32 private immutable ALLOWED_1;
    bytes32 private immutable ALLOWED_2;
    bytes32 private immutable ALLOWED_3;

    event PQKeySet(address indexed verifier, bytes32 keyHash, bytes32 verifierCodeHash);
    event PQOnlyEnabled();

    error NotSelf();
    error NotEntryPoint();
    error WrongMode(Mode current);
    error BadProof();
    error NoVerifierCode();
    error DelegatedVerifier();
    error VerifierNotAllowed(bytes32 codehash);

    constructor(IEntryPoint ep, bytes32[4] memory allowedVerifierCodeHashes) {
        entryPoint = ep;
        ALLOWED_0 = allowedVerifierCodeHashes[0];
        ALLOWED_1 = allowedVerifierCodeHashes[1];
        ALLOWED_2 = allowedVerifierCodeHashes[2];
        ALLOWED_3 = allowedVerifierCodeHashes[3];
    }

    function isAllowedVerifierCodeHash(bytes32 h) public view returns (bool) {
        return h != bytes32(0) && h != keccak256("") && (h == ALLOWED_0 || h == ALLOWED_1 || h == ALLOWED_2 || h == ALLOWED_3);
    }

    function _l() private pure returns (Layout storage l) {
        bytes32 slot = LAYOUT_SLOT;
        assembly {
            l.slot := slot
        }
    }

    // ------------------------------------------------------------------ views
    function mode() external view returns (Mode) {
        return _l().mode;
    }

    function pqVerifier() external view returns (IPQVerifier) {
        return _l().verifier;
    }

    function pqKey() external view returns (bytes memory) {
        return _l().pqKey;
    }

    function verifierCodeHash() external view returns (bytes32) {
        return _l().verifierCodeHash;
    }

    function epoch() external view returns (uint64) {
        return _l().epoch;
    }

    /// The message the NEW PQ key signs to prove possession when it is bound (setPQKey) or rotated in (rotateKey).
    /// It binds the operation (bind vs rotate), the chain, the account, the verifier, the key hash and the CURRENT
    /// epoch, so a proof cannot be replayed onto another account, chain, key, operation or a later epoch.
    function proofDigest(bool rotate, IPQVerifier verifier, bytes calldata key) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                rotate ? ROTATE_TAG : BIND_TAG, block.chainid, address(this), address(verifier), keccak256(key), _l().epoch
            )
        );
    }

    // ------------------------------------------------------------------ setup (ECDSA via the EOA's own tx + PQ proof)
    /// Only the EOA itself, by sending a transaction to its own address, can call this, and only once.
    function setPQKey(IPQVerifier verifier, bytes calldata key, bytes calldata proofSig) external {
        if (msg.sender != address(this)) revert NotSelf();
        Layout storage l = _l();
        if (l.mode != Mode.UNSET) revert WrongMode(l.mode);
        _bindKey(l, false, verifier, key, proofSig);
        l.mode = Mode.HYBRID;
    }

    /// Replace the verifier and key. Reachable only as a UserOp's callData, so it is authorised by the CURRENT factors
    /// (ECDSA + current PQ key in HYBRID, current PQ key in PQ_ONLY), plus a proof of possession by the NEW key.
    /// The mode does not change.
    function rotateKey(IPQVerifier newVerifier, bytes calldata newKey, bytes calldata newProofSig) external {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        Layout storage l = _l();
        if (l.mode == Mode.UNSET) revert WrongMode(l.mode);
        _bindKey(l, true, newVerifier, newKey, newProofSig);
    }

    function _bindKey(Layout storage l, bool rotate, IPQVerifier verifier, bytes calldata key, bytes calldata proofSig)
        private
    {
        bytes memory code = address(verifier).code;
        if (code.length == 0) revert NoVerifierCode();
        if (code.length == 23 && bytes3(code) == 0xef0100) revert DelegatedVerifier(); // a 7702-delegated EOA is never a verifier
        bytes32 ch = address(verifier).codehash;
        if (!isAllowedVerifierCodeHash(ch)) revert VerifierNotAllowed(ch);
        if (!_pqValid(verifier, key, proofDigest(rotate, verifier, key), proofSig)) revert BadProof();
        l.verifier = verifier;
        l.pqKey = key;
        l.verifierCodeHash = ch;
        l.epoch += 1; // every earlier proof is now stale
        emit PQKeySet(address(verifier), keccak256(key), ch);
    }

    // ------------------------------------------------------------------ ERC-4337
    /// userOp.signature:
    ///   HYBRID  : abi.encode(bytes ecdsaSig65, bytes pqSig)
    ///   PQ_ONLY : abi.encode(bytes "", bytes pqSig). Any ECDSA part is ignored, so it can never help.
    /// A malformed signature, a verifier revert or a wrong signature all return SIG_VALIDATION_FAILED and never revert.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        validationData = _validate(userOp.signature, userOpHash);
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            ok; // EntryPoint checks the deposit itself
        }
    }

    function _validate(bytes calldata sig, bytes32 h) private view returns (uint256) {
        Layout storage l = _l();
        Mode m = l.mode;
        if (m == Mode.UNSET) return SIG_VALIDATION_FAILED;
        // the verifier's code must be exactly what was bound (EXTCODEHASH is allowed in ERC-7562 validation)
        if (address(l.verifier).codehash != l.verifierCodeHash) return SIG_VALIDATION_FAILED;
        // the bound verifier must ALSO be on THIS deployment's allow-list: storage survives re-delegation, so a binding
        // made under another deployment (or left by an earlier delegate) must not stay live if it isn't listed here
        if (!isAllowedVerifierCodeHash(l.verifierCodeHash)) return SIG_VALIDATION_FAILED;
        (bool decoded, bytes memory ecdsaSig, bytes memory pqSig) = _split(sig);
        if (!decoded) return SIG_VALIDATION_FAILED;
        if (m == Mode.HYBRID) {
            (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(h, ecdsaSig);
            if (err != ECDSA.RecoverError.NoError || rec != address(this)) return SIG_VALIDATION_FAILED;
        }
        return _pqValidMem(l.verifier, l.pqKey, h, pqSig) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    /// Decode abi.encode(bytes, bytes) without reverting on malformed input.
    function _split(bytes calldata sig) private view returns (bool, bytes memory, bytes memory) {
        (bool ok, bytes memory ret) = address(this).staticcall(abi.encodeCall(this.decodeSig, (sig)));
        if (!ok) return (false, "", "");
        (bytes memory a, bytes memory b) = abi.decode(ret, (bytes, bytes));
        return (true, a, b);
    }

    /// Helper for _split. Public only so it can be staticcalled; it is pure and has no effects.
    function decodeSig(bytes calldata sig) external pure returns (bytes memory, bytes memory) {
        return abi.decode(sig, (bytes, bytes));
    }

    function _pqValid(IPQVerifier v, bytes calldata key, bytes32 h, bytes calldata sig) private view returns (bool) {
        (bool ok, bytes memory ret) = address(v).staticcall(abi.encodeCall(IPQVerifier.verify, (key, h, sig)));
        return PQVerifierResult.isValid(ok, ret);
    }

    function _pqValidMem(IPQVerifier v, bytes memory key, bytes32 h, bytes memory sig) private view returns (bool) {
        (bool ok, bytes memory ret) = address(v).staticcall(abi.encodeCall(IPQVerifier.verify, (key, h, sig)));
        return PQVerifierResult.isValid(ok, ret);
    }

    // ------------------------------------------------------------------ actions (EntryPoint only)
    function execute(address dest, uint256 value, bytes calldata data) external {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        (bool ok, bytes memory ret) = dest.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    /// The killswitch. It can only be reached as a UserOp's callData, so in HYBRID it needs ECDSA + PQ. It is one-way.
    function enablePQOnly() external {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        Layout storage l = _l();
        if (l.mode != Mode.HYBRID) revert WrongMode(l.mode);
        l.mode = Mode.PQ_ONLY;
        emit PQOnlyEnabled();
    }

    // ------------------------------------------------------------------ token receiver hooks
    // Once delegated, the address has code, so safeTransferFrom of ERC-721/1155 would revert without these.
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 // ERC-165
            || id == 0x150b7a02 // ERC-721 receiver
            || id == 0x4e2312e0; // ERC-1155 receiver
    }

    receive() external payable {}
}
