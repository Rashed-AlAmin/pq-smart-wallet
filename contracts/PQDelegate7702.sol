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
/// KNOWN LIMIT (asserted by gate case D7, stated in README): the EOA's secp256k1 key still controls the address at
/// protocol level. It can send a plain transaction or sign a new EIP-7702 delegation, and both bypass this contract.
/// A quantum attacker who recovers that key wins. Closing this needs a protocol change (EIP-7932 / EIP-8141 /
/// key deactivation). This contract shows the opt-in path and its gas cost, not full quantum safety.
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
    }

    // keccak256(abi.encode(uint256(keccak256("pqwallet.delegate.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant LAYOUT_SLOT = 0x13d7a65b60abf2ac939753bc3081e8b08507c8db711c69054eda5e39ca2ca400;
    bytes32 private constant BIND_TAG = keccak256("PQ-DELEGATE/v1/bind-key");

    IEntryPoint public immutable entryPoint;

    event PQKeySet(address indexed verifier, bytes32 keyHash);
    event PQOnlyEnabled();

    error NotSelf();
    error NotEntryPoint();
    error WrongMode(Mode current);
    error BadProof();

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
        if (!_pqValid(verifier, key, bindDigest(verifier, key), proofSig)) revert BadProof();
        l.verifier = verifier;
        l.pqKey = key;
        l.mode = Mode.HYBRID;
        emit PQKeySet(address(verifier), keccak256(key));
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

    receive() external payable {}
}
