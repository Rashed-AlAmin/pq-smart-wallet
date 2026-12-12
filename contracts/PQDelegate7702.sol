// SPDX-License-Identifier: MIT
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
/// Verifier pinning (blind review M-1): the verifier is the user's choice (no allow-list), but its EXTCODEHASH is
/// recorded at binding and checked on every UserOp, so a proxied or changed verifier makes validation FAIL, not pass.
/// rotateKey (EntryPoint only, so authorised by the CURRENT factors) moves to a new verifier and key with a fresh proof.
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
    }

    // keccak256(abi.encode(uint256(keccak256("pqwallet.delegate.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant LAYOUT_SLOT = 0x13d7a65b60abf2ac939753bc3081e8b08507c8db711c69054eda5e39ca2ca400;
    bytes32 private constant BIND_TAG = keccak256("PQ-DELEGATE/v1/bind-key");

    IEntryPoint public immutable entryPoint;

    event PQKeySet(address indexed verifier, bytes32 keyHash, bytes32 verifierCodeHash);
    event PQOnlyEnabled();

    error NotSelf();
    error NotEntryPoint();
    error WrongMode(Mode current);
    error BadProof();
    error NoVerifierCode();

    constructor(IEntryPoint ep) {
        entryPoint = ep;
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

    /// The message the PQ key signs to prove possession when it is bound to this account. Binding the chain, the
    /// account, the verifier and the key hash stops a proof from being replayed onto another account, chain or key.
    function bindDigest(IPQVerifier verifier, bytes calldata key) public view returns (bytes32) {
        return keccak256(abi.encode(BIND_TAG, block.chainid, address(this), address(verifier), keccak256(key)));
    }

    // ------------------------------------------------------------------ setup (ECDSA via the EOA's own tx + PQ proof)
    /// Only the EOA itself, by sending a transaction to its own address, can call this, and only once.
    function setPQKey(IPQVerifier verifier, bytes calldata key, bytes calldata proofSig) external {
        if (msg.sender != address(this)) revert NotSelf();
        Layout storage l = _l();
        if (l.mode != Mode.UNSET) revert WrongMode(l.mode);
        _bindKey(l, verifier, key, proofSig);
        l.mode = Mode.HYBRID;
    }

    /// Replace the verifier and key. Reachable only as a UserOp's callData, so it is authorised by the CURRENT factors
    /// (ECDSA + current PQ key in HYBRID, current PQ key in PQ_ONLY), plus a proof of possession by the NEW key.
    /// The mode does not change.
    function rotateKey(IPQVerifier newVerifier, bytes calldata newKey, bytes calldata newProofSig) external {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        Layout storage l = _l();
        if (l.mode == Mode.UNSET) revert WrongMode(l.mode);
        _bindKey(l, newVerifier, newKey, newProofSig);
    }

    function _bindKey(Layout storage l, IPQVerifier verifier, bytes calldata key, bytes calldata proofSig) private {
        bytes32 ch = address(verifier).codehash;
        if (address(verifier).code.length == 0) revert NoVerifierCode();
        if (!_pqValid(verifier, key, bindDigest(verifier, key), proofSig)) revert BadProof();
        l.verifier = verifier;
        l.pqKey = key;
        l.verifierCodeHash = ch;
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
        // M-1: the verifier's code must be exactly what was bound (EXTCODEHASH is allowed in ERC-7562 validation)
        if (address(l.verifier).codehash != l.verifierCodeHash) return SIG_VALIDATION_FAILED;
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

    // ------------------------------------------------------------------ token receiver hooks (blind review L-2)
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
