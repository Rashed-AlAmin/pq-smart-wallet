# Blind review 1: contracts/PQDelegate7702.sol

Verdict: no critical or high findings. The lifecycle, binding and EntryPoint gating hold up against the stated threat model. The main residual risk is trust in the verifier, which is user-chosen, unpinned and unrecoverable (M-1). The other findings are low or info.

Scope: read `contracts/PQDelegate7702.sol` (169 lines) and `bench/src/IPQVerifier.sol`, plus excerpts of OZ 5.0.2 `ECDSA.tryRecover`, AA v0.7 `Helpers.sol` and `EntryPoint.sol` (getUserOpHash, AA24/AA96 checks, nonReentrant). I did not read tests, bench, README or any notes. I ran no builds or tests; the only command I ran was `cast index-erc7201`.

Evidence tags: **[measured]** means I checked it by running a command or reading the exact library line. **[inferred]** means it comes from reading the code and reasoning, without execution.

---

## Findings

### M-1 (medium): the verifier is an arbitrary, unpinned address; whoever controls its code fully controls the PQ factor, and it cannot be replaced
- **Location:** `setPQKey` L84-93 (`l.verifier = verifier`), `_validate` L122, `_pqValidMem` L143-146.
- **Issue:** any address is accepted as the verifier. Nothing pins its code (no EXTCODEHASH, no allow-list), and there is no rotation path. [inferred]
- **Exploit scenario:**
  1. A user binds through a wallet UI to a verifier that sits behind an upgradeable proxy, or to a "verifier" that ignores `key` and returns the magic value for anything. The bind proof passes because that verifier accepts it.
  2. In HYBRID, the PQ factor is now worth nothing. In PQ_ONLY, the proxy admin, or anyone if it is an always-true verifier, can sign UserOps that drain the account through `execute`. A quantum attacker is not needed.
  3. The reverse case: a sound verifier is later found buggy, or its code changes. The account cannot move to a new verifier, because `setPQKey` only runs in UNSET. The only escape is re-delegating with the ECDSA key, which is the key PQ_ONLY was meant to stop trusting.
- **Fix:** at bind time, store `verifier.codehash` and require it to be non-zero. In `_validate`, return FAILED when `address(l.verifier).codehash` differs (EXTCODEHASH of an address with code is allowed under ERC-7562). Alternatively, restrict binding to an immutable allow-list of known verifiers. Separately, consider a PQ-authorized `rotatePQKey(newVerifier, newKey, proofNew)`. It would run only through the EntryPoint, with the current PQ signature from validation plus a bind proof from the new key.

### L-1 (low): PQ_ONLY leaves ECDSA off-chain approvals valid, which is wider than the documented limit
- **Location:** contract-level NatSpec L20-23 (KNOWN LIMIT); the contract has no `isValidSignature`.
- **Issue:** the documented limit names only "a plain transaction or a new EIP-7702 delegation". Third-party contracts that verify with plain `ecrecover`, such as OZ `ERC20Permit` (EIP-2612), DAI-style permit and Uniswap-v2 LP permit, still accept a secp256k1 signature from the EOA. [inferred]
- **Exploit scenario:** an attacker who has recovered the ECDSA key signs `permit(owner = account, spender = attacker, max)` offline and submits it from their own address. The account needs no ETH, sends no transaction from the EOA, and nothing changes on the account. The attacker then calls `transferFrom` to drain those tokens. Verifiers that check code length first and then use ERC-1271 (Permit2, Seaport, Circle's USDC SignatureChecker) call into the delegated code and revert, because there is no `isValidSignature` and no fallback. Those verifiers are not affected.
- **Fix:** add this attack path to the KNOWN LIMIT text. Optionally implement ERC-1271 `isValidSignature` that requires the PQ signature in PQ_ONLY (and both signatures in HYBRID). That gives code-checking dapps a PQ-protected path. It cannot stop verifiers that only use `ecrecover`.

### L-2 (low): delegating removes the EOA's ability to receive token callbacks (availability)
- **Location:** the contract has only `receive()` (L168). It has no `fallback`, `onERC721Received`, `onERC1155Received` or `onERC1155BatchReceived`.
- **Issue:** once delegated, the address has code. [inferred]
- **Exploit/impact scenario:** `safeTransferFrom` of an ERC-721 or ERC-1155 to the account, which worked while it was a plain EOA, now reverts. ERC-1363 and ERC-777-style hooks fail the same way. Airdrops and marketplace payouts to the user's address fail.
- **Fix:** add the standard receiver hooks, which return their selectors, and an ERC-165 `supportsInterface`.

### L-3 (low): verifier calls during validation may break ERC-7562 bundler rules (availability) [inferred, not verified against the ETHFALCON/ETHDILITHIUM code]
- **Location:** `_validate` L122, `_pqValidMem` L143-146.
- **Issue:** ERC-7562 forbids an unstaked account's validation from reading storage of other contracts, with the account's own associated storage as the exception.
- **Scenario:** a PQ verifier that keeps precomputed tables in storage, or reads them with EXTCODECOPY from helper contracts, gets its UserOps rejected by public bundlers. If that happens in PQ_ONLY, the EntryPoint path works only through a private or self-run bundler.
- **Fix:** document which verifiers are stateless. Have the verifier take everything it needs from calldata, or stake the relevant entities.

### I-1 (info): no key rotation or recovery; losing the PQ key in PQ_ONLY disables the EntryPoint path for good
- **Location:** `setPQKey` L87 (UNSET only); `enablePQOnly` L160-166 (one-way).
- **Impact:** a lost PQ key leaves only the ECDSA plain-transaction path, which is the known-limit path. 7702 does not clear storage, so re-delegating to this same delegate never resets the mode. This is by design, but it should be stated. See M-1 for a rotation sketch.

### I-2 (info): the binding transaction can be griefed but not hijacked
- **Location:** `setPQKey` L85.
- **Issue:** if the user sends one self-sponsored type-4 transaction (authorization plus `setPQKey`), anyone can copy the signed authorization tuple into their own type-4 transaction first. The delegation then lands, and the EOA nonce moves, so the user's transaction becomes invalid and `setPQKey` never runs.
- **Result:** the account is delegated but still UNSET. Only the EOA can bind (`msg.sender == address(this)`), and UNSET validation always fails, so no third party can bind a key or execute. The user just resends `setPQKey`. [inferred]

### I-3 (info): signatures have no expiry
- **Location:** `_validate` returns only 0 or 1 (L115-122).
- **Issue:** a signed but unsubmitted UserOp stays valid until its nonce is used. If a signer hands one to a third party, it can be held back and submitted much later.
- **Fix:** optionally pack `validUntil`/`validAfter` (signed inside the payload) into the returned validationData.

### I-4 (info): gas cost of the stored key
- **Location:** `_validate` L122 copies `l.pqKey` from storage on every validation.
- **Cost:** a 1312-byte ML-DSA-44 key, for example, is about 41 cold SLOADs, roughly 86k gas, before verification starts. That number comes from arithmetic on the key size, not from a run. [inferred]
- **Fix:** store the key with SSTORE2 (read it with EXTCODECOPY) if that pattern is ERC-7562-acceptable, or store only `keccak256(key)` and pass the key in the signature, checking its hash.

### I-5 (info): ABI decoding of the signature is malleable; this has no impact
- **Location:** `decodeSig` L134-136, `_split` L126-131.
- **Issue:** Solidity's `abi.decode` accepts non-canonical encodings (arbitrary offsets, trailing bytes), so many `userOp.signature` byte strings decode to the same pair.
- **Why no impact:** `userOpHash` does not cover the signature, and the EntryPoint nonce stops replay. ECDSA is not malleable either: OZ 5.0.2 `tryRecover` accepts only 65-byte signatures and rejects high-s and v outside {27, 28}. [measured, read in lib]

### I-6 (info): binding domain and namespace notes
- `bindDigest` (L78-80) is not EIP-712, so hardware or PQ signers see an opaque hash. That is acceptable because only the EOA can submit it.
- The ERC-7201 id `pqwallet.delegate.v1` must never be reused with a different `Layout` in a later delegate version. Storage survives re-delegation, so a reordered struct would reinterpret `mode` and `verifier`.

---

## Areas checked with nothing found
- **Authorization bypass:** `execute` and `enablePQOnly` are EntryPoint-only. `setPQKey` is self-only and UNSET-only. Reaching `setPQKey` through `execute(self, …)` needs a validated op, which UNSET cannot produce, and in HYBRID/PQ_ONLY it reverts with `WrongMode`. `validateUserOp` is EntryPoint-only. [inferred]
- **Replay:**
  - Cross-chain: `bindDigest` includes `block.chainid`, and v0.7 `getUserOpHash` includes the EntryPoint and chainid [measured].
  - Cross-account: both digests include the account address.
  - Cross-verifier: `bindDigest` includes the verifier, and the verifier is fixed in storage.
  - Nonce: the EntryPoint enforces it.
  - A bind-proof signature cannot be reused as a UserOp signature without a hash collision.
- **Lifecycle:**
  - Mode is written only in `setPQKey` (UNSET→HYBRID) and `enablePQOnly` (HYBRID→PQ_ONLY).
  - There is no backward setter.
  - UNSET→PQ_ONLY is impossible.
  - Going backwards requires re-delegating with the ECDSA key, which is the known limit.
- **Re-initialization / front-running under 7702:** a fresh delegation is UNSET and only the EOA can bind it (see I-2). Delegating to address(0) and back keeps the storage, so the mode persists.
- **ERC-7201 slot:** `cast index-erc7201 "pqwallet.delegate.v1"` gives `0x13d7a65b…ca2ca400`, which matches L39. [measured]
- **EntryPoint trust:**
  - The return values are exactly 0 or 1.
  - EP v0.7 rejects aggregator == address(1) with AA96 and rejects a failed signature with AA24. [measured, EntryPoint.sol L222, L572]
  - The prefund is paid after validation, to `msg.sender` (the EntryPoint), and the result is ignored. That follows the standard pattern: the EntryPoint checks the deposit, and a failed validation reverts the whole `handleOps`, prefund included.
- **Reentrancy:** verifier calls and `decodeSig` are `staticcall`s. `execute` re-entry into this contract runs with `msg.sender = self`, so it fails the EntryPoint checks. EP `handleOps` is `nonReentrant`. [measured, L177/211]
- **ERC-7913 result handling:**
  - A revert, empty returndata (a verifier with no code), wrong length or dirty padding all count as invalid. `isValid` requires success, exactly 32 bytes and an exact match against the padded selector.
  - Precompiles used as the verifier cannot return that value: ecrecover's output has 12 leading zero bytes, and identity/sha256 outputs do not match.
- **Key length / canonicalization:** the binding commits to the exact key bytes, and validation uses the same stored bytes, so no substitution is possible. An empty or garbage key is possible only with a verifier that accepts it (see M-1).
- **Gas griefing:**
  - The verifier and decode `staticcall`s that fail or run out of gas return FAILED instead of reverting.
  - The account pays for its own signature size.
  - There is no unbounded loop.
- **Upgrade / selfdestruct:** there is no proxy, `delegatecall` or `selfdestruct`. `entryPoint` is immutable, so moving to EP v0.8 needs re-delegation (info). The verifier's code changing is covered by M-1.
- **Events:** `PQKeySet` (verifier, keyHash) and `PQOnlyEnabled` cover both transitions. Executions are visible through the EntryPoint's `UserOperationEvent`. Nothing missing that affects security.

Open question for the author: is the verifier meant to be any user-supplied contract, or a fixed allow-list? M-1's severity depends on the answer.
